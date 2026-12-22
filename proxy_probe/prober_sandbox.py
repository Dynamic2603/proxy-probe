"""Запуск in-memory песочниц sing-box/Xray и общие утилиты таймаутов (вынесено из prober.py)."""

from __future__ import annotations

import contextlib
import json
import subprocess
import threading
from collections import deque
from typing import Any

from .chain import apply_chain_detour
from .engines import (
    build_singbox_config,
    build_xray_config,
    clean_proxy_env,
    wait_port,
    xray_shorthand_to_v2ray,
)
from .models import (
    ProbeTimeouts,
)
from .parsers import extract_host_port


def _drain_output(pipe: Any, buf: deque[str]) -> None:
    with contextlib.suppress(OSError, ValueError):
        for raw_line in iter(pipe.readline, b""):
            line = raw_line.decode("utf-8", errors="replace").strip()
            if line:
                buf.append(line)


def _is_cancelled(stop_event: threading.Event | None) -> bool:
    return stop_event is not None and stop_event.is_set()


def _normalize_timeouts(timeouts: ProbeTimeouts | dict[str, float] | None) -> ProbeTimeouts:
    if isinstance(timeouts, ProbeTimeouts):
        return timeouts
    if isinstance(timeouts, dict):
        return ProbeTimeouts(
            start=float(timeouts.get("start", 12.0)),
            preflight=float(timeouts.get("preflight", 5.0)),
            payload=float(timeouts.get("payload", 8.0)),
            geo_precheck=float(timeouts.get("geo_precheck", 8.0)),
            probe=float(timeouts.get("probe", 60.0)),
            geo=float(timeouts.get("geo", 8.0)),
            web_check=float(timeouts.get("web_check", 3.5)),
        )
    return ProbeTimeouts()


def scale_chain_timeouts(timeouts: ProbeTimeouts, *, via_chain: bool) -> ProbeTimeouts:
    """Масштабирует сетевые таймауты для двойной цепочки Stage 3, не замедляя прямой Stage 1."""
    if not via_chain:
        return timeouts
    return ProbeTimeouts(
        start=timeouts.start,
        preflight=max(timeouts.preflight * 2.0, 12.0),
        payload=max(timeouts.payload * 2.0, 12.0),
        geo_precheck=max(timeouts.geo_precheck * 2.5, 20.0),
        probe=timeouts.probe,
        geo=max(timeouts.geo * 1.5, 12.0),
        web_check=timeouts.web_check,
    )


def _format_engine_tail(buf: deque[str] | None, limit: int = 5) -> str:
    if not buf:
        return ""
    for _ in range(2):
        with contextlib.suppress(RuntimeError):
            return " | ".join(list(buf)[-limit:])
    return ""


@contextlib.contextmanager
def sandbox_engine(
    engine_bin: str,
    is_xray: bool,
    import_obj: dict[str, Any],
    port: int,
    start_timeout: float,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
    extra_outbounds: list[dict[str, Any]] | None = None,
    chain_port: int | None = None,
    log_buffer: deque[str] | None = None,
) -> Any:
    target_obj = import_obj
    combined_extra = list(extra_outbounds) if extra_outbounds else []
    if chain_port is not None:
        chained = apply_chain_detour(import_obj, is_xray=is_xray, chain_port=chain_port)
        target_obj = chained.outbound
        combined_extra.extend(chained.extra_outbounds)

    if is_xray:
        test_out = xray_shorthand_to_v2ray(target_obj)
        cfg = build_xray_config(test_out, port, extra_outbounds=combined_extra or None)
        cmd = [engine_bin, "run", "-c", "stdin:"]
    else:
        cfg = build_singbox_config(target_obj, port, extra_outbounds=combined_extra or None)
        cmd = [engine_bin, "run", "-c", "stdin"]

    cfg_bytes = json.dumps(cfg, ensure_ascii=False).encode("utf-8")
    active_log_buffer = log_buffer if log_buffer is not None else deque(maxlen=30)
    drain_thread: threading.Thread | None = None
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=clean_proxy_env(),
        )
        if proc.stdin is not None:
            proc.stdin.write(cfg_bytes)
            proc.stdin.close()
        if proc.stdout is not None:
            drain_thread = threading.Thread(
                target=_drain_output,
                args=(proc.stdout, active_log_buffer),
                daemon=True,
            )
            drain_thread.start()
        if registry is not None:
            registry.register(proc)

        if _is_cancelled(stop_event):
            yield False, "проверка отменена"
            return

        if not wait_port(port, proc, start_timeout, stop_event=stop_event):
            if _is_cancelled(stop_event):
                yield False, "проверка отменена"
            else:
                note = "\n".join(active_log_buffer).strip()
                yield False, f"движок не поднял порт: {note[:200]}"
            return

        yield True, ""
    except OSError as e:
        yield False, f"движок не запустился: {e}"
    finally:
        if proc is not None:
            if registry is not None:
                registry.unregister(proc)
            if stop_event is not None and stop_event.is_set():
                with contextlib.suppress(OSError):
                    proc.kill()
            else:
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
            if drain_thread is not None and drain_thread.is_alive():
                drain_thread.join(timeout=0.2)


def _is_cloudflare_worker_host(host: str) -> bool:
    clean = host.strip().lower().rstrip(".")
    return bool(clean) and (clean in _CF_WORKER_DOMAINS or clean.endswith(_CF_WORKER_SUFFIXES))


def _is_cloudflare_worker_proxy(import_obj: dict[str, Any], org: str) -> bool:
    """Определяет прокси на базе Cloudflare Workers/Pages (кроме WireGuard/WARP)."""
    ptype = str(import_obj.get("type") or import_obj.get("protocol") or "").strip().lower()
    if ptype == "wireguard":
        return False
    if "cloudflare" in (org or "").strip().lower():
        return True

    hosts: list[str] = []
    if server_host := extract_host_port(import_obj).host:
        hosts.append(server_host)
    if isinstance(tls := import_obj.get("tls"), dict) and (sn := tls.get("server_name")):
        hosts.append(str(sn))
    if isinstance(tr := import_obj.get("transport"), dict):
        tr_host = tr.get("host")
        if isinstance(tr_host, str):
            hosts.append(tr_host)
        elif isinstance(tr_host, list):
            hosts.extend(str(item) for item in tr_host if isinstance(item, str))
        if isinstance(headers := tr.get("headers"), dict):
            hosts.extend(str(v) for k, v in headers.items() if str(k).lower() == "host" and isinstance(v, str))
    if isinstance(ss := import_obj.get("streamSettings"), dict):
        hosts.extend(
            str(sn)
            for sk in ("tlsSettings", "realitySettings")
            if isinstance(sub := ss.get(sk), dict) and (sn := sub.get("serverName"))
        )
        for tk in ("wsSettings", "xhttpSettings", "httpSettings"):
            if isinstance(sub := ss.get(tk), dict):
                if isinstance(th := sub.get("host"), str):
                    hosts.append(th)
                if isinstance(headers := sub.get("headers"), dict):
                    hosts.extend(str(v) for k, v in headers.items() if str(k).lower() == "host" and isinstance(v, str))

    return any(_is_cloudflare_worker_host(h) for h in hosts)

_CF_WORKER_SUFFIXES: tuple[str, ...] = (".workers.dev", ".pages.dev")
_CF_WORKER_DOMAINS: frozenset[str] = frozenset({"workers.dev", "pages.dev"})


class ProcessRegistry:
    """Потокобезопасный реестр запущенных процессов для немедленной остановки."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._procs: set[subprocess.Popen[Any]] = set()

    def register(self, proc: subprocess.Popen[Any]) -> None:
        with self._lock:
            self._procs.add(proc)

    def unregister(self, proc: subprocess.Popen[Any]) -> None:
        with self._lock:
            self._procs.discard(proc)

    def kill_all(self) -> None:
        with self._lock:
            procs = list(self._procs)
            self._procs.clear()
        for p in procs:
            with contextlib.suppress(OSError):
                p.kill()

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._procs)
