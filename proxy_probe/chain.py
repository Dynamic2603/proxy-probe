from __future__ import annotations

import contextlib
import copy
import ipaddress
import json
import socket
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Self

if TYPE_CHECKING:
    from pathlib import Path

from .engines import alloc_port, clean_proxy_env, wait_port, xray_shorthand_to_v2ray
from .models import (
    LIVENESS_URL,
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_OK,
    STATE_ACTIVE,
    EngineType,
    Server,
    TcpProbeResult,
    Visibility,
)

DEFAULT_CHAIN_TOP: int = 5
CHAIN_OUTBOUND_TAG: str = "chain-proxy"


@dataclass(frozen=True, slots=True)
class BridgeConfig:
    engine: str
    config: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ChainedOutbound:
    outbound: dict[str, Any]
    extra_outbounds: list[dict[str, Any]]


def _drain_bridge_output(pipe: Any, buf: deque[str]) -> None:
    with contextlib.suppress(OSError, ValueError):
        for raw_line in iter(pipe.readline, b""):
            line = raw_line.decode("utf-8", errors="replace").strip()
            if line:
                buf.append(line)


def select_chain_proxies(
    servers: list[Server],
    top_n: int = DEFAULT_CHAIN_TOP,
    query: str | None = None,
) -> list[Server]:
    """Отбирает входные прокси-серверы для моста цепочки Stage 3 (SSOT).

    При наличии query ищет узел по 1-based индексу, host:port или подстроке имени.
    При автовыборе отбирает до top_n лучших прямых живых узлов sing-box (дедуплицированных
    по эндпоинту) для построения отказоустойчивой группы urltest.
    """
    alive_results = (RESULT_OK, RESULT_ALIVE, RESULT_BLOCK)
    if query and query.strip():
        q = query.strip()
        if q.isdigit():
            target_idx = int(q)
            for s in servers:
                if s.index == target_idx and s.import_obj:
                    return [s]
        q_lower = q.lower()
        matched = [
            s
            for s in servers
            if s.import_obj
            and (
                q_lower == s.host_port.lower()
                or q_lower in s.host_port.lower()
                or q_lower in s.name.lower()
                or q_lower in s.formatted_tag.lower()
            )
        ]
        if matched:
            matched.sort(
                key=lambda s: (
                    s.result == RESULT_OK,
                    s.result in alive_results,
                    s.score,
                    -(s.latency_ms if s.latency_ms > 0 else 999999),
                ),
                reverse=True,
            )
            first_match, *_ = matched
            return [first_match]
        return []

    direct_alive = [
        s
        for s in servers
        if s.result in alive_results
        and not s.via_chain
        and s.import_obj
        and str(s.import_obj.get("type") or s.import_obj.get("protocol") or "").strip().lower() != "wireguard"
    ]
    if not direct_alive:
        return []

    def _rank_key(srv: Server) -> tuple[int, int, int, int, int, int, int]:
        state_prio = 1 if srv.state == STATE_ACTIVE else 0
        ok_prio = 2 if srv.result == RESULT_OK else (1 if srv.result == RESULT_ALIVE else 0)
        fresh_prio = 0 if getattr(srv, "from_cache", False) else 1
        lat_prio = -(srv.latency_ms if srv.latency_ms > 0 else 999999)
        public_prio = 1 if srv.has_visibility(Visibility.PUBLIC) else 0
        return (state_prio, ok_prio, fresh_prio, srv.score, lat_prio, public_prio, -srv.index)

    def _pick_unique_singbox(candidates: list[Server]) -> list[Server]:
        ordered = sorted(candidates, key=_rank_key, reverse=True)
        selected: list[Server] = []
        seen_hosts: set[str] = set()
        seen_ips: set[str] = set()
        for s in ordered:
            h_key = s.host_port.lower()
            ip_key = (s.ip_out or "").strip().lower()
            if h_key in seen_hosts or (ip_key and ip_key in seen_ips):
                continue
            seen_hosts.add(h_key)
            if ip_key:
                seen_ips.add(ip_key)
            selected.append(s)
            if len(selected) >= max(1, top_n):
                break
        return selected

    healthy_active = [s for s in direct_alive if s.state == STATE_ACTIVE and s.result != RESULT_BLOCK]
    sb_active_ok = [s for s in healthy_active if s.engine == EngineType.SINGBOX and s.result == RESULT_OK]
    if sb_active_ok:
        return _pick_unique_singbox(sb_active_ok)

    xr_active_ok = [s for s in healthy_active if s.engine == EngineType.XRAY and s.result == RESULT_OK]
    if xr_active_ok:
        xr_active_ok.sort(key=_rank_key, reverse=True)
        best_xr, *_ = xr_active_ok
        return [best_xr]

    active_pool = healthy_active or [s for s in direct_alive if s.state == STATE_ACTIVE] or direct_alive
    sb_candidates = [s for s in active_pool if s.engine == EngineType.SINGBOX]
    if sb_candidates:
        return _pick_unique_singbox(sb_candidates)

    xr_candidates = [s for s in active_pool if s.engine == EngineType.XRAY]
    if xr_candidates:
        xr_candidates.sort(key=_rank_key, reverse=True)
        best_xr, *_ = xr_candidates
        return [best_xr]
    return []


def build_chain_bridge_config(proxies: list[Server], listen_port: int) -> BridgeConfig:
    """Формирует конфигурацию локального SOCKS5-моста (sing-box urltest или Xray)."""
    if not proxies:
        raise ValueError("Список прокси для моста цепочки пуст")

    sb_proxies = [s for s in proxies if s.engine == EngineType.SINGBOX]
    if not sb_proxies:
        first_xr, *_ = proxies
        xr_out = xray_shorthand_to_v2ray(first_xr.import_obj)
        xr_out["tag"] = "chain-exit"
        if (
            isinstance(ss := xr_out.get("streamSettings"), dict)
            and isinstance(sockopt := ss.get("sockopt"), dict)
        ):
            sockopt.pop("dialerProxy", None)
        cfg_xr: dict[str, Any] = {
            "log": {"loglevel": "error", "access": ""},
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": listen_port,
                    "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": True},
                }
            ],
            "outbounds": [xr_out],
            "routing": {"domainStrategy": "AsIs", "rules": []},
        }
        return BridgeConfig(engine=EngineType.XRAY, config=cfg_xr)

    outbounds: list[dict[str, Any]] = []
    endpoints: list[dict[str, Any]] = []
    member_tags: list[str] = []
    for idx, srv in enumerate(sb_proxies, 1):
        tag = f"chain-{idx}"
        ob = copy.deepcopy(srv.import_obj)
        ob["tag"] = tag
        ob.pop("detour", None)
        if str(ob.get("type") or "").strip().lower() == "wireguard":
            raw_peers = ob.get("peers")
            if isinstance(raw_peers, list):
                for peer in raw_peers:
                    if isinstance(peer, dict) and not peer.get("allowed_ips"):
                        peer["allowed_ips"] = ["0.0.0.0/0", "::/0"]
            endpoints.append(ob)
        else:
            outbounds.append(ob)
        member_tags.append(tag)

    if len(member_tags) > 1:
        urltest_ob: dict[str, Any] = {
            "type": "urltest",
            "tag": "chain-auto",
            "outbounds": member_tags,
            "url": LIVENESS_URL,
            "interval": "30s",
            "tolerance": 50,
        }
        outbounds.insert(0, urltest_ob)
        final_tag = "chain-auto"
    else:
        (final_tag,) = member_tags

    outbounds.append({"type": "direct", "tag": "direct"})
    cfg_sb: dict[str, Any] = {
        "log": {"level": "error"},
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": listen_port,
            }
        ],
        "outbounds": outbounds,
        "route": {"final": final_tag},
    }
    if endpoints:
        cfg_sb["endpoints"] = endpoints
    return BridgeConfig(engine=EngineType.SINGBOX, config=cfg_sb)


def apply_chain_detour(
    import_obj: dict[str, Any],
    is_xray: bool,
    chain_port: int,
) -> ChainedOutbound:
    """Подключает целевой профиль к локальному SOCKS5-мосту цепочки (detour / dialerProxy)."""
    patched = copy.deepcopy(import_obj)
    if is_xray:
        ss = patched.setdefault("streamSettings", {})
        if not isinstance(ss, dict):
            ss = {}
            patched["streamSettings"] = ss
        sockopt = ss.setdefault("sockopt", {})
        if not isinstance(sockopt, dict):
            sockopt = {}
            ss["sockopt"] = sockopt
        sockopt["dialerProxy"] = CHAIN_OUTBOUND_TAG
        extra: list[dict[str, Any]] = [
            {
                "protocol": "socks",
                "tag": CHAIN_OUTBOUND_TAG,
                "settings": {"servers": [{"address": "127.0.0.1", "port": chain_port}]},
            }
        ]
        return ChainedOutbound(outbound=patched, extra_outbounds=extra)

    patched["detour"] = CHAIN_OUTBOUND_TAG
    extra = [
        {
            "type": "socks",
            "tag": CHAIN_OUTBOUND_TAG,
            "server": "127.0.0.1",
            "server_port": chain_port,
        }
    ]
    return ChainedOutbound(outbound=patched, extra_outbounds=extra)


def _encode_socks5_target(host: str, port: int) -> bytes:
    clean_host = host.strip().strip("[]")
    port_bytes = port.to_bytes(2, "big")
    try:
        ip_obj = ipaddress.ip_address(clean_host)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return b"\x05\x01\x00\x01" + ip_obj.packed + port_bytes
        return b"\x05\x01\x00\x04" + ip_obj.packed + port_bytes
    except ValueError:
        host_bytes = clean_host.encode("idna")
        return b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + port_bytes


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("соединение закрыто мостом")
        buf.extend(chunk)
    return bytes(buf)


def probe_tcp_via_socks5(
    host: str,
    port: int,
    socks_port: int,
    timeout: float = 2.5,
) -> TcpProbeResult:
    """Проверяет TCP-доступность (host, port) через локальный SOCKS5-мост (RFC 1928)."""
    t0 = time.perf_counter()
    try:
        req_bytes = _encode_socks5_target(host, port)
    except (ValueError, UnicodeError) as exc:
        return TcpProbeResult(alive=False, latency_ms=0, note=f"chain tcp: некорректный адрес ({exc})")

    try:
        with socket.create_connection(("127.0.0.1", socks_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            greeting = _recv_exact(sock, 2)
            ver, method = greeting
            if ver != 5 or method != 0:
                return TcpProbeResult(alive=False, latency_ms=0, note="chain tcp: сбой рукопожатия SOCKS5")

            sock.sendall(req_bytes)
            resp_hdr = _recv_exact(sock, 4)
            _r_ver, rep, _rsv, atyp = resp_hdr
            if atyp == 1:
                _recv_exact(sock, 6)
            elif atyp == 4:
                _recv_exact(sock, 18)
            elif atyp == 3:
                (domain_len,) = _recv_exact(sock, 1)
                _recv_exact(sock, domain_len + 2)

            if rep == 0:
                latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
                return TcpProbeResult(alive=True, latency_ms=latency_ms, note="")
            return TcpProbeResult(alive=False, latency_ms=0, note=f"chain tcp: отказ прокси (код {rep})")
    except TimeoutError:
        return TcpProbeResult(alive=False, latency_ms=0, note="chain tcp: таймаут через цепочку")
    except (OSError, EOFError) as exc:
        return TcpProbeResult(alive=False, latency_ms=0, note=f"chain tcp: сбой соединения ({exc})")


class ChainBridge:
    """Контекстный менеджер локального in-memory SOCKS5-моста для Stage 3."""

    def __init__(
        self,
        proxies: list[Server],
        sb_exe: Path,
        xr_exe: Path,
        port: int | None = None,
        start_timeout: float = 12.0,
    ) -> None:
        if not proxies:
            raise ValueError("ChainBridge требует хотя бы один живой прокси-сервер")
        self.proxies = list(proxies)
        self.sb_exe = sb_exe
        self.xr_exe = xr_exe
        self.port = port or alloc_port()
        self.start_timeout = start_timeout
        self._proc: subprocess.Popen[bytes] | None = None
        self._drain_thread: threading.Thread | None = None
        self._logs: deque[str] = deque(maxlen=30)

    def __enter__(self) -> Self:
        bridge_cfg = build_chain_bridge_config(self.proxies, self.port)
        if bridge_cfg.engine == EngineType.XRAY:
            cmd = [str(self.xr_exe), "run", "-c", "stdin:"]
        else:
            cmd = [str(self.sb_exe), "run", "-c", "stdin"]

        cfg_bytes = json.dumps(bridge_cfg.config, ensure_ascii=False).encode("utf-8")
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=clean_proxy_env(),
        )
        if self._proc.stdin is not None:
            self._proc.stdin.write(cfg_bytes)
            self._proc.stdin.close()
        if self._proc.stdout is not None:
            self._drain_thread = threading.Thread(
                target=_drain_bridge_output,
                args=(self._proc.stdout, self._logs),
                daemon=True,
            )
            self._drain_thread.start()

        if not wait_port(self.port, self._proc, timeout=self.start_timeout):
            err_tail = "\n".join(self._logs).strip()[:200]
            self.close()
            raise RuntimeError(f"Мост цепочки не поднял порт {self.port}: {err_tail}")
        return self

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except (OSError, subprocess.SubprocessError):
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    proc.wait(timeout=5)
            if proc.stdout is not None:
                with contextlib.suppress(OSError):
                    proc.stdout.close()
        if self._drain_thread is not None and self._drain_thread.is_alive():
            self._drain_thread.join(timeout=0.2)

    def __exit__(self, *_args: object) -> None:
        self.close()
