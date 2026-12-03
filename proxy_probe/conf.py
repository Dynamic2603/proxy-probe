"""Загрузчик и парсер локальных WireGuard / AmneziaWG .conf файлов из папки conf/."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .engines import project_root, validate_outbound_config
from .models import EngineType, Server
from .parsers import extract_host_port


@dataclass(frozen=True, slots=True)
class ConfLoadResult:
    servers: list[Server]
    warnings: list[str]

LOCAL_CONF_GROUP_ID = -1
LOCAL_CONF_DIR_ENV = "PROXY_PROBE_CONF_DIR"

_DEFAULT_ALLOWED_IPS: list[str] = ["0.0.0.0/0", "::/0"]

_AWG_INT_KEYS: dict[str, str] = {
    "jc": "jc",
    "jmin": "jmin",
    "jmax": "jmax",
    "s1": "s1",
    "s2": "s2",
    "s3": "s3",
    "s4": "s4",
}

_AWG_STR_KEYS: dict[str, str] = {
    "h1": "h1",
    "h2": "h2",
    "h3": "h3",
    "h4": "h4",
    "i1": "i1",
    "i2": "i2",
    "i3": "i3",
    "i4": "i4",
    "i5": "i5",
    "headerprotectionkey": "header_protection_key",
    "header_protection_key": "header_protection_key",
}

_AWG_RANGE_KEYS: dict[str, str] = {
    "contentpaddingaddition": "content_padding_addition",
    "content_padding_addition": "content_padding_addition",
    "rekeyaftertime": "rekey_after_time",
    "rekey_after_time": "rekey_after_time",
    "rekeytimeout": "rekey_timeout",
    "rekey_timeout": "rekey_timeout",
    "rejectaftertime": "reject_after_time",
    "reject_after_time": "reject_after_time",
    "keepalivetimeout": "keepalive_timeout",
    "keepalive_timeout": "keepalive_timeout",
    "maxhandshakeattempts": "max_handshake_attempts",
    "max_handshake_attempts": "max_handshake_attempts",
}

_AWG_BOOL_KEYS: dict[str, str] = {
    "randomtrailers": "random_trailers",
    "random_trailers": "random_trailers",
    "disablecookies": "disable_cookies",
    "disable_cookies": "disable_cookies",
}


def default_conf_dir(custom_dir: Path | str | None = None) -> Path:
    """Возвращает каталог локальных .conf файлов (по умолчанию conf/ в корне проекта) и создаёт его."""
    import os

    if custom_dir:
        p = Path(custom_dir).resolve()
    else:
        env_dir = os.environ.get(LOCAL_CONF_DIR_ENV)
        p = Path(env_dir).resolve() if env_dir else project_root() / "conf"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _parse_bool(val: str) -> bool:
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _split_csv(val: str) -> list[str]:
    return [part.strip() for part in val.split(",") if part.strip()]


def _normalize_cidr(raw: str) -> str:
    addr = raw.strip()
    if "/" in addr:
        return addr
    return f"{addr}/128" if ":" in addr else f"{addr}/32"


def _split_host_port(endpoint: str) -> tuple[str, int]:
    ep = endpoint.strip()
    if not ep:
        return "", 0
    if ep.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", ep)
        if not m:
            return "", 0
        return m.group(1).strip(), int(m.group(2))
    host, sep, port_str = ep.rpartition(":")
    if not sep or not host or not port_str.isdigit():
        return "", 0
    return host.strip(), int(port_str)


def _parse_reserved(val: str) -> list[int] | None:
    cleaned = val.strip().strip("[]")
    if not cleaned:
        return None
    if "," in cleaned:
        parts = [p.strip() for p in cleaned.split(",") if p.strip()]
        if len(parts) == 3 and all(p.isdigit() for p in parts):
            nums = [int(p) for p in parts]
            if all(0 <= n <= 255 for n in nums):
                return nums
        return None
    try:
        raw = base64.b64decode(cleaned)
        if len(raw) >= 3:
            return [int(b) for b in raw[:3]]
    except Exception:
        return None
    return None


def _parse_keepalive(val: str) -> int | str | None:
    s = val.strip()
    if not s:
        return None
    if s.isdigit():
        n = int(s)
        return n if n > 0 else None
    return s


def _parse_awg_field(key_low: str, val: str, awg: dict[str, Any]) -> None:
    if key_low in _AWG_INT_KEYS:
        if val.lstrip("-").isdigit():
            n = int(val)
            if n != 0:
                awg[_AWG_INT_KEYS[key_low]] = n
    elif key_low in _AWG_STR_KEYS:
        if val:
            awg[_AWG_STR_KEYS[key_low]] = val
    elif key_low in _AWG_RANGE_KEYS:
        if val:
            awg[_AWG_RANGE_KEYS[key_low]] = int(val) if val.isdigit() else val
    elif key_low in _AWG_BOOL_KEYS and _parse_bool(val):
        awg[_AWG_BOOL_KEYS[key_low]] = True


def _build_peer_dict(raw_peer: dict[str, str]) -> dict[str, Any] | None:
    pub_key = raw_peer.get("publickey", "").strip()
    host, port = _split_host_port(raw_peer.get("endpoint", ""))
    if not pub_key or not host or not (0 < port <= 65535):
        return None

    allowed_raw = raw_peer.get("allowedips", "")
    allowed_ips = [_normalize_cidr(x) for x in _split_csv(allowed_raw)] if allowed_raw else list(_DEFAULT_ALLOWED_IPS)

    peer: dict[str, Any] = {
        "address": host,
        "port": port,
        "public_key": pub_key,
        "allowed_ips": allowed_ips or list(_DEFAULT_ALLOWED_IPS),
    }
    if psk := raw_peer.get("presharedkey", "").strip():
        peer["pre_shared_key"] = psk
    if (
        ka_raw := (raw_peer.get("persistentkeepalive") or raw_peer.get("persistentkeepaliveinterval") or "")
    ) and (ka := _parse_keepalive(ka_raw)) is not None:
        peer["persistent_keepalive_interval"] = ka
    if (res_raw := raw_peer.get("reserved", "")) and (res := _parse_reserved(res_raw)) is not None:
        peer["reserved"] = res
    return peer


def parse_wireguard_conf(text: str, *, name: str = "") -> dict[str, Any] | None:
    """Преобразует INI-конфиг WireGuard / AmneziaWG (.conf) в outbound sing-box."""
    section = ""
    iface: dict[str, str] = {}
    raw_peers: list[dict[str, str]] = []
    current_peer: dict[str, str] | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec_name = line[1:-1].strip().lower()
            section = sec_name
            if sec_name == "peer":
                current_peer = {}
                raw_peers.append(current_peer)
            else:
                current_peer = None
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        k_low = key.strip().lower()
        v_clean = val.strip()
        if section == "interface":
            iface[k_low] = v_clean
        elif section == "peer" and current_peer is not None:
            current_peer[k_low] = v_clean

    private_key = iface.get("privatekey", "").strip()
    addr_raw = iface.get("address", "")
    addresses = [_normalize_cidr(x) for x in _split_csv(addr_raw)]
    if not private_key or not addresses:
        return None

    peers = [peer for rp in raw_peers if (peer := _build_peer_dict(rp)) is not None]
    if not peers:
        return None

    first_peer, *_ = peers
    ob: dict[str, Any] = {
        "type": "wireguard",
        "tag": name or f"WG {first_peer['address']}:{first_peer['port']}",
        "address": addresses,
        "private_key": private_key,
        "peers": peers,
    }
    if (mtu_raw := iface.get("mtu", "").strip()).isdigit() and int(mtu_raw) > 0:
        ob["mtu"] = int(mtu_raw)

    awg: dict[str, Any] = {}
    for k_low, v_clean in iface.items():
        _parse_awg_field(k_low, v_clean, awg)
    if awg:
        ob["amnezia_wg"] = awg

    return ob


def load_conf_servers(
    conf_dir: Path,
    *,
    group_id: int = LOCAL_CONF_GROUP_ID,
    group_name: str = "",
) -> ConfLoadResult:
    """Сканирует папку с .conf файлами и возвращает ConfLoadResult(servers, warnings)."""
    if not conf_dir.is_dir():
        return ConfLoadResult(servers=[], warnings=[])

    gname = group_name or f"Локальные .conf ({conf_dir.name}/)"
    servers: list[Server] = []
    warnings: list[str] = []

    for fpath in sorted(conf_dir.glob("*.conf"), key=lambda p: p.name.lower()):
        try:
            text = fpath.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            warnings.append(f"Не удалось прочитать {fpath.name}: {exc}")
            continue

        ob = parse_wireguard_conf(text, name=fpath.stem)
        if ob is None:
            warnings.append(f"Файл {fpath.name} не распознан как WireGuard/AWG .conf")
            continue

        if cfg_err := validate_outbound_config(ob, is_xray=False):
            warnings.append(f"Некорректный конфиг {fpath.name}: {cfg_err}")
            continue

        hp = extract_host_port(ob)
        if not hp.host or hp.port <= 0:
            warnings.append(f"В {fpath.name} отсутствует корректный Endpoint")
            continue

        servers.append(
            Server(
                group_id=group_id,
                group_name=gname,
                name=fpath.stem,
                engine=EngineType.SINGBOX,
                server=hp.host,
                server_port=hp.port,
                import_obj=ob,
                source="fresh",
            )
        )

    return ConfLoadResult(servers=servers, warnings=warnings)


__all__ = [
    "LOCAL_CONF_DIR_ENV",
    "LOCAL_CONF_GROUP_ID",
    "ConfLoadResult",
    "default_conf_dir",
    "load_conf_servers",
    "parse_wireguard_conf",
]
