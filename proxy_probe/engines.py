from __future__ import annotations

import base64
import binascii
import copy
import re
import socket
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import subprocess
    import threading

    from .models import BatchSandboxItem


from .engines_base import (
    _MAX_PORT,
    _MIN_PORT,
    _PLATFORM_SPECS,
    _PROXY_ENV_KEYS,
    DEFAULT_SINGBOX_VERSION,
    DEFAULT_XRAY_VERSION,
    SINGBOX_FORK_TAG,
    SINGBOX_REPO,
    XRAY_REPO,
    DownloadedEngine,
    HostArch,
    HostOS,
    PlatformEngineSpec,
    _download_and_verify_archive,
    _download_engine,
    _download_single_engine,
    _extract_binary,
    _is_port_free,
    _next_port,
    _port_lock,
    _resolve_asset_url,
    alloc_port,
    app_bin_dir,
    clean_proxy_env,
    compute_file_sha256,
    default_data_dir,
    detect_platform_engine_spec,
    download_file,
    ensure_binaries,
    extract_sha256_from_text,
    fetch_upstream_sha256,
    project_root,
    verify_file_against_upstream,
    verify_file_hash,
)

SUPPORTED_SINGBOX_SS_METHODS: frozenset[str] = frozenset({
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
    "plain",
})
SUPPORTED_SINGBOX_UTLS_FINGERPRINTS: frozenset[str] = frozenset({
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
})
_RE_HEX_SHORT_ID = re.compile(r"^[0-9a-fA-F]{0,16}$")
_RE_BAD_PERCENT = re.compile(r"%(?![0-9a-fA-F]{2})")


def _validate_reality_fields(pbk: str, sid: str) -> str | None:
    if not pbk:
        return "пустой Reality public_key"
    pad = "=" * ((-len(pbk)) % 4)
    try:
        raw_key = base64.urlsafe_b64decode(pbk + pad)
        if len(raw_key) != 32:
            return "некорректная длина Reality public_key"
    except (binascii.Error, ValueError):
        return "некорректный base64 в Reality public_key"
    if sid and not _RE_HEX_SHORT_ID.match(sid):
        return "некорректный hex в Reality short_id"
    return None


def validate_outbound_config(outbound: dict[str, Any], is_xray: bool = False) -> str | None:
    """Проверяет аутбаунд на наличие параметров, вызывающих фатальный сбой старта sing-box/Xray."""
    if not isinstance(outbound, dict) or not outbound:
        return None

    raw_port = outbound.get("server_port")
    if raw_port is None and isinstance(sett := outbound.get("settings"), dict):
        raw_port = sett.get("port")
    if raw_port is not None:
        try:
            port_val = int(raw_port)
            if not (0 < port_val <= 65535):
                return f"порт вне диапазона ({port_val})"
        except (TypeError, ValueError):
            return "некорректный порт"

    if is_xray:
        if isinstance(ss := outbound.get("streamSettings"), dict):
            sec = str(ss.get("security") or "").strip().lower()
            if sec == "reality" and isinstance(rs := ss.get("realitySettings"), dict):
                pbk = str(rs.get("publicKey") or rs.get("password") or "").strip()
                sid = str(rs.get("shortId") or rs.get("short_id") or "").strip()
                if err := _validate_reality_fields(pbk, sid):
                    return err
        return None

    ptype = str(outbound.get("type") or "").strip().lower()
    if ptype == "shadowsocks":
        method = str(outbound.get("method") or "").strip().lower()
        if method and method not in SUPPORTED_SINGBOX_SS_METHODS:
            return f"неподдерживаемый шифр Shadowsocks ({method})"
    elif ptype == "wireguard":
        if not str(outbound.get("private_key") or "").strip():
            return "пустой private_key WireGuard"
        addr = outbound.get("address")
        if not isinstance(addr, list) or not any(str(x or "").strip() for x in addr):
            return "отсутствует локальный address WireGuard"
        peers = outbound.get("peers")
        if not isinstance(peers, list) or not peers:
            return "отсутствуют peers WireGuard"
        for idx, peer in enumerate(peers):
            if not isinstance(peer, dict):
                return f"некорректный peer[{idx}] WireGuard"
            if not str(peer.get("address") or "").strip():
                return f"отсутствует address у peer[{idx}] WireGuard"
            if not str(peer.get("public_key") or "").strip():
                return f"отсутствует public_key у peer[{idx}] WireGuard"
            try:
                pport = int(peer.get("port") or 0)
            except (TypeError, ValueError):
                return f"некорректный порт у peer[{idx}] WireGuard"
            if not (0 < pport <= 65535):
                return f"порт peer[{idx}] WireGuard вне диапазона ({pport})"

    if isinstance(tls := outbound.get("tls"), dict):
        utls = tls.get("utls")
        if isinstance(utls, dict) and utls.get("enabled", True) is not False:
            fp = str(utls.get("fingerprint") or "").strip().lower()
            if fp and fp not in SUPPORTED_SINGBOX_UTLS_FINGERPRINTS:
                return f"неподдерживаемый uTLS fingerprint ({fp})"
        reality = tls.get("reality")
        if isinstance(reality, dict) and reality.get("enabled"):
            pbk = str(reality.get("public_key") or "").strip()
            sid = str(reality.get("short_id") or "").strip()
            if err := _validate_reality_fields(pbk, sid):
                return err

    if isinstance(tr := outbound.get("transport"), dict) and str(tr.get("type") or "").strip().lower() == "ws":
        raw_path = tr.get("path")
        if isinstance(raw_path, str) and raw_path:
            if (
                any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_path)
                or "\\" in raw_path
                or raw_path.startswith(":")
                or _RE_BAD_PERCENT.search(raw_path)
            ):
                return "некорректный path WebSocket"
            try:
                parsed_ws = urllib.parse.urlsplit(raw_path)
                if parsed_ws.scheme and not parsed_ws.netloc and not raw_path.startswith("/"):
                    return "некорректный URL path WebSocket"
            except ValueError:
                return "некорректный path WebSocket"
    return None











































_DEFAULT_WG_ALLOWED_IPS: list[str] = ["0.0.0.0/0", "::/0"]


@dataclass(frozen=True, slots=True)
class PreparedSingboxEntry:
    is_endpoint: bool
    entry: dict[str, Any]


def _prepare_singbox_entry(outbound: dict[str, Any], tag: str) -> PreparedSingboxEntry:
    """Нормализует запись sing-box: WireGuard/AWG -> endpoints с allowed_ips, остальные -> outbounds."""
    entry = copy.deepcopy(outbound)
    entry["tag"] = tag
    if str(entry.get("type") or "").strip().lower() == "wireguard":
        raw_peers = entry.get("peers")
        if isinstance(raw_peers, list):
            for peer in raw_peers:
                if isinstance(peer, dict) and not peer.get("allowed_ips"):
                    peer["allowed_ips"] = list(_DEFAULT_WG_ALLOWED_IPS)
        return PreparedSingboxEntry(is_endpoint=True, entry=entry)
    return PreparedSingboxEntry(is_endpoint=False, entry=entry)


def _assemble_singbox_config(
    inbounds: list[dict[str, Any]],
    outbounds: list[dict[str, Any]],
    endpoints: list[dict[str, Any]],
    route: dict[str, Any],
    log_path: str = "",
    extra_outbounds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Собирает итоговый JSON-конфиг sing-box (SSOT для одиночного и пакетного режимов)."""
    all_outbounds = list(outbounds)
    all_endpoints = list(endpoints)
    if extra_outbounds:
        all_outbounds.extend(copy.deepcopy(extra) for extra in extra_outbounds)
    all_outbounds.append({"type": "direct", "tag": "direct"})
    cfg: dict[str, Any] = {
        "log": {"level": "error", "output": log_path} if log_path else {"level": "error"},
        "inbounds": inbounds,
        "outbounds": all_outbounds,
        "route": route,
    }
    if all_endpoints:
        cfg["endpoints"] = all_endpoints
    return cfg


def build_singbox_config(
    outbound: dict[str, Any],
    port: int,
    log_path: str = "",
    extra_outbounds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    prepared = _prepare_singbox_entry(outbound, "probe")
    endpoints = [prepared.entry] if prepared.is_endpoint else []
    outbounds = [] if prepared.is_endpoint else [prepared.entry]
    return _assemble_singbox_config(
        inbounds=[{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
        outbounds=outbounds,
        endpoints=endpoints,
        route={"final": "probe"},
        log_path=log_path,
        extra_outbounds=extra_outbounds,
    )


def build_xray_config(
    outbound: dict[str, Any],
    port: int,
    log_path: str = "",
    extra_outbounds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    outbounds = [outbound]
    if extra_outbounds:
        outbounds.extend(extra_outbounds)
    return {
        "log": (
            {"loglevel": "error", "access": "", "error": log_path}
            if log_path
            else {"loglevel": "error", "access": ""}
        ),
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "http"}],
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": []},
    }


def build_singbox_batch_config(
    items: list[BatchSandboxItem],
    extra_outbounds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Формирует мультипортовую конфигурацию sing-box для пакетной проверки пачки серверов."""
    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = []
    endpoints: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        in_tag = f"in-{idx}"
        out_tag = f"probe-{idx}"
        inbounds.append(
            {
                "type": "mixed",
                "tag": in_tag,
                "listen": "127.0.0.1",
                "listen_port": item.port,
            }
        )
        prepared = _prepare_singbox_entry(item.outbound, out_tag)
        if prepared.is_endpoint:
            endpoints.append(prepared.entry)
        else:
            outbounds.append(prepared.entry)
        rules.append({"inbound": [in_tag], "outbound": out_tag})

    return _assemble_singbox_config(
        inbounds=inbounds,
        outbounds=outbounds,
        endpoints=endpoints,
        route={"rules": rules, "final": "direct"},
        extra_outbounds=extra_outbounds,
    )


def build_xray_batch_config(
    items: list[BatchSandboxItem],
    extra_outbounds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Формирует мультипортовую конфигурацию Xray для пакетной проверки пачки серверов."""
    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        in_tag = f"in-{idx}"
        out_tag = f"probe-{idx}"
        inbounds.append(
            {
                "listen": "127.0.0.1",
                "port": item.port,
                "protocol": "http",
                "tag": in_tag,
            }
        )
        ob = xray_shorthand_to_v2ray(item.outbound)
        ob["tag"] = out_tag
        outbounds.append(ob)
        rules.append(
            {
                "type": "field",
                "inboundTag": [in_tag],
                "outboundTag": out_tag,
            }
        )

    if extra_outbounds:
        outbounds.extend(extra_outbounds)
    return {
        "log": {"loglevel": "error", "access": ""},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def xray_shorthand_to_v2ray(o: dict[str, Any]) -> dict[str, Any]:
    s = o.get("settings")
    if isinstance(s, dict) and ("vnext" in s or "servers" in s):
        out = copy.deepcopy(o)
        out["tag"] = "probe"
        return out
    s = s or {}
    ss = dict(o.get("streamSettings", {}))
    net = ss.get("network", "tcp")
    sec = ss.get("security") or "none"
    addr = s.get("address") or ""
    port = int(s.get("port") or 0)
    user = {
        "id": s.get("id", ""),
        "encryption": s.get("encryption", "none"),
        "flow": s.get("flow", ""),
    }
    ss["network"] = "tcp" if net in ("raw", "none") else net
    ss["security"] = sec
    if net == "xhttp":
        xh = dict(ss.get("xhttpSettings") or {})
        xh.setdefault("path", "/")
        ss["xhttpSettings"] = xh
    if sec == "tls":
        ts = dict(ss.get("tlsSettings") or {})
        ts.setdefault("serverName", addr)
        ss["tlsSettings"] = ts
    elif sec == "reality":
        rs = ss.get("realitySettings") or {}
        rs2: dict[str, Any] = {
            "serverName": rs.get("serverName") or addr,
            "fingerprint": rs.get("fingerprint") or "",
            "publicKey": rs.get("password") or rs.get("publicKey") or "",
            "spiderX": rs.get("spiderX") or "/",
        }
        if sid := (rs.get("shortId") or rs.get("short_id")):
            rs2["shortId"] = sid
        ss["realitySettings"] = rs2
    return {
        "protocol": "vless",
        "tag": "probe",
        "settings": {"vnext": [{"address": addr, "port": port, "users": [user]}]},
        "streamSettings": ss,
    }


def wait_port(
    port: int,
    proc: subprocess.Popen | None,
    timeout: float = 12.0,
    stop_event: threading.Event | None = None,
) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if stop_event is not None and stop_event.is_set():
            return False
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return True
        except OSError:
            pass
        if stop_event is not None and stop_event.is_set():
            return False
        time.sleep(0.02)
    return False

__all__ = [
    "DEFAULT_SINGBOX_VERSION",
    "DEFAULT_XRAY_VERSION",
    "SINGBOX_FORK_TAG",
    "SINGBOX_REPO",
    "SUPPORTED_SINGBOX_SS_METHODS",
    "SUPPORTED_SINGBOX_UTLS_FINGERPRINTS",
    "XRAY_REPO",
    "_DEFAULT_WG_ALLOWED_IPS",
    "_MAX_PORT",
    "_MIN_PORT",
    "_PLATFORM_SPECS",
    "_PROXY_ENV_KEYS",
    "_RE_BAD_PERCENT",
    "_RE_HEX_SHORT_ID",
    "DownloadedEngine",
    "HostArch",
    "HostOS",
    "PlatformEngineSpec",
    "PreparedSingboxEntry",
    "_assemble_singbox_config",
    "_download_and_verify_archive",
    "_download_engine",
    "_download_single_engine",
    "_extract_binary",
    "_is_port_free",
    "_next_port",
    "_port_lock",
    "_prepare_singbox_entry",
    "_resolve_asset_url",
    "_validate_reality_fields",
    "alloc_port",
    "app_bin_dir",
    "build_singbox_batch_config",
    "build_singbox_config",
    "build_xray_batch_config",
    "build_xray_config",
    "clean_proxy_env",
    "compute_file_sha256",
    "default_data_dir",
    "detect_platform_engine_spec",
    "download_file",
    "ensure_binaries",
    "extract_sha256_from_text",
    "fetch_upstream_sha256",
    "project_root",
    "validate_outbound_config",
    "verify_file_against_upstream",
    "verify_file_hash",
    "wait_port",
    "xray_shorthand_to_v2ray",
]
