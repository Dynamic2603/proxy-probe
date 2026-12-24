from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from enum import StrEnum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path


def extract_outbound_sni(import_obj: dict[str, Any] | None) -> str:
    """Извлекает SNI / serverName из конфигурации sing-box или Xray (SSOT)."""
    if not import_obj or not isinstance(import_obj, dict):
        return ""
    tls = import_obj.get("tls")
    if isinstance(tls, dict) and (sn := tls.get("server_name")):
        return str(sn).strip()
    ss = import_obj.get("streamSettings")
    if isinstance(ss, dict):
        for sk in ("tlsSettings", "realitySettings"):
            sub = ss.get(sk)
            if isinstance(sub, dict) and (sn := sub.get("serverName")):
                return str(sn).strip()
    return ""


class ProbeResult(StrEnum):
    OK = "AGY-OK"
    ALIVE = "ALIVE"
    BLOCK = "AGY-BLOCK"
    DEAD = "DEAD"
    UNKNOWN = "UNKNOWN"


class LifecycleState(StrEnum):
    ACTIVE = "ACTIVE"
    DEGRADED = "DEGRADED"
    DEAD = "DEAD"


class WebStatus(StrEnum):
    OK = "ok"
    CAPTCHA = "captcha"
    BLOCKED = "blocked"


class EngineType(StrEnum):
    SINGBOX = "sing-box"
    XRAY = "xray"


class Stage2Mode(StrEnum):
    AGY = "agy"
    TOKENLESS = "tokenless"
    API_KEY = "api-key"  # pragma: allowlist secret


class Visibility(StrEnum):
    PRIVATE = "private"
    PUBLIC = "public"


def normalize_visibilities(
    raw: Any,
    *,
    default: Visibility = Visibility.PRIVATE,
) -> tuple[Visibility, ...]:
    """Нормализует набор уровней видимости в канонический кортеж (private, public)."""
    if isinstance(raw, (Visibility, str)):
        items: list[Any] = [raw]
    elif isinstance(raw, (list, tuple, set, frozenset)):
        items = list(raw)
    else:
        return (default,)

    found: set[Visibility] = set()
    for item in items:
        if isinstance(item, Visibility):
            found.add(item)
        elif isinstance(item, str) and item.strip():
            with contextlib_suppress_value_error(item):
                found.add(Visibility(item.strip().lower()))

    if not found:
        return (default,)
    ordered = tuple(v for v in (Visibility.PRIVATE, Visibility.PUBLIC) if v in found)
    return ordered or (default,)


def contextlib_suppress_value_error(_item: Any) -> Any:
    import contextlib

    return contextlib.suppress(ValueError)


class GeminiGeoStatus(StrEnum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    CAPTCHA = "captcha"
    INDETERMINATE = "indeterminate"


RESULT_OK: str = ProbeResult.OK
RESULT_ALIVE: str = ProbeResult.ALIVE
RESULT_BLOCK: str = ProbeResult.BLOCK
RESULT_DEAD: str = ProbeResult.DEAD
RESULT_UNKNOWN: str = ProbeResult.UNKNOWN

LIVENESS_URL = "http://www.gstatic.com/generate_204"
# Опора на https://github.com/DanielLavrushin/tspu-docs (коммит 14df465899d48e0e0a0fd4f792b8a278b8102f2a,
# обзор 2026-12-11): обрыв по счёту объёма привязан к сети назначения и зависит от оператора/региона
# (~16 КБ; ~8 пакетов в мобильной сети, где режутся адреса семи хостингов); с 10-12.11.2026 затронут и UDP.
# Порог 64 КБ (Accept-Encoding: identity) с запасом отсеивает такие туннели на Stage 1 до запуска agy.
# Stage 1 измеряет один канал (канал процесса pxp) и не гарантирует
# проходимость списков в мобильных сетях и у других операторов.
PAYLOAD_CHECK_URLS: tuple[str, ...] = (
    "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js",
    "https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js",
)
PAYLOAD_CHECK_MIN_BYTES: int = 65536
GEMINI_APP_URL = "https://gemini.google.com/app?hl=en"
GEMINI_POLICIES_URL = "https://policies.google.com/terms?hl=en-US"
GEMINI_MODELS_LIST_URL = "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1"
BANNED_GEMINI_ALPHA3: frozenset[str] = frozenset({
    "RUS",
    "BLR",
    "CHN",
    "HKG",
    "MAC",
    "IRN",
    "PRK",
    "SYR",
    "CUB",
})
OK_DIRECT_FILENAME = "proxy-ok-direct.txt"
OK_CHAIN_FILENAME = "proxy-ok-chain.txt"
ALIVE_DIRECT_FILENAME = "proxy-alive-direct.txt"
ALIVE_CHAIN_FILENAME = "proxy-alive-chain.txt"
WEB_CHECK_URL = "https://gemini.google.com"
WEB_STATUS_OK: str = WebStatus.OK
WEB_STATUS_CAPTCHA: str = WebStatus.CAPTCHA
WEB_STATUS_BLOCKED: str = WebStatus.BLOCKED

STATE_ACTIVE: str = LifecycleState.ACTIVE
STATE_DEGRADED: str = LifecycleState.DEGRADED
STATE_DEAD: str = LifecycleState.DEAD
MAX_CONSECUTIVE_FAILS = 3

TERMINAL_FAILURES = {RESULT_BLOCK}


def is_exportable(result: str, state: str = STATE_ACTIVE, *, was_agy_ok: bool = True) -> bool:
    """SSOT-критерий доступности сервера для экспорта в proxy-ok.txt.

    В подписку экспортируются только реально живые на момент проверки серверы AGY-OK.
    """
    _ = (state, was_agy_ok)
    return result == RESULT_OK


def is_alive_exportable(result: str, state: str = STATE_ACTIVE) -> bool:
    """SSOT-критерий доступности живого туннеля для экспорта в proxy-alive.txt."""
    _ = state
    return result in (RESULT_OK, RESULT_ALIVE, RESULT_BLOCK)


DEFAULT_TTLS = {
    RESULT_OK: 3 * 86400,
    RESULT_ALIVE: 3 * 86400,
    RESULT_BLOCK: 3 * 86400,
    RESULT_DEAD: 86400,
}
RESULT_PRIORITIES = {
    RESULT_BLOCK: 4,
    RESULT_OK: 3,
    RESULT_ALIVE: 2,
    RESULT_DEAD: 1,
    RESULT_UNKNOWN: 0,
}

FINGERPRINT_PRIORITIES: dict[str, int] = {
    "chrome": 10,
    "firefox": 8,
    "safari": 7,
    "edge": 6,
    "ios": 5,
    "android": 4,
    "qq": 2,
}

BLOCK_MARKERS = ["User location is not supported"]
DEAD_PATTERNS = [
    "connection refused",
    "i/o timeout",
    "dial tcp",
    "proxy connect",
    "EOF",
    "tls: handshake",
    "tls: bad certificate",
    "tls: failed to verify",
    "tls: first record does not look like a TLS handshake",
    "context deadline exceeded",
    "cannot connect",
    "no route",
    "unreachable",
    "forcibly closed",
    "connection reset",
]
UNKNOWN_PATTERNS = [
    "401",
    "403",
    "429",
    "RESOURCE_EXHAUSTED",
    "quota",
    "rate limit",
    "permission denied",
    "invalid_grant",
    "invalid_token",
    "unauthorized",
    "consent",
    "INVALID_ARGUMENT",
    "FAILED_PRECONDITION",
    "UNAUTHENTICATED",
    "token expired",
]

QUOTA_EXHAUSTED_MARKERS: list[str] = [
    "individual quota reached",
]

_RE_RESETS_IN = re.compile(r"Resets in\s+([0-9a-zA-Z]+)", re.IGNORECASE)


@dataclasses.dataclass(frozen=True)
class QuotaInfo:
    is_exhausted: bool
    reset_after: str = ""

    @property
    def clean_note(self) -> str:
        if not self.is_exhausted:
            return ""
        if self.reset_after:
            return f"лимит квоты agy (сброс через {self.reset_after})"
        return "лимит квоты agy"


def parse_quota_info(text: str) -> QuotaInfo:
    if not text:
        return QuotaInfo(is_exhausted=False)
    lower = text.lower()
    is_exhausted = any(m.lower() in lower for m in QUOTA_EXHAUSTED_MARKERS)
    reset_after = ""
    if m := _RE_RESETS_IN.search(text):
        reset_after = m.group(1).strip()
    return QuotaInfo(is_exhausted=is_exhausted, reset_after=reset_after)


def country_code_to_emoji(code: str) -> str:
    """Преобразует 2-буквенный ISO код страны (напр. 'DE') в флаг emoji (🇩🇪)."""
    code = (code or "").strip().upper()
    if len(code) == 2 and code.isalpha():
        return "".join(chr(ord(ch) - ord("A") + 0x1F1E6) for ch in code)
    return ""


def first_dict(items: Any) -> dict[str, Any] | None:
    """Возвращает первый элемент списка, являющийся словарём, или None."""
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict):
                return item
    return None


def normalize_org_name(org: str) -> str:
    """Нормализует пробелы в названии организации/провайдера."""
    raw = str(org or "").strip()
    return " ".join(raw.split()) if raw else ""


def _short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _wireguard_cred_parts(obj: dict[str, Any]) -> list[str]:
    """Формирует несекретные компоненты идентичности WireGuard / AmneziaWG (SSOT)."""
    parts: list[str] = []
    if pk := str(obj.get("private_key") or "").strip():
        parts.append(f"wgpk={_short_hash(pk)}")
    if isinstance(addrs := obj.get("address"), list) and addrs:
        norm_addrs = ",".join(sorted(str(x).strip() for x in addrs if str(x).strip()))
        if norm_addrs:
            parts.append(f"wgaddr={norm_addrs}")
    if isinstance(peers := obj.get("peers"), list) and peers:
        peer_sigs: list[str] = []
        for peer in peers:
            if not isinstance(peer, dict):
                continue
            p_addr = str(peer.get("address") or "").strip()
            p_port = str(peer.get("port") or "").strip()
            p_pub = str(peer.get("public_key") or "").strip()
            p_psk = str(peer.get("pre_shared_key") or "").strip()
            p_res = peer.get("reserved")
            peer_sigs.append(f"{p_addr}:{p_port}:{p_pub}:{p_psk}:{p_res or ''}")
        if peer_sigs:
            parts.append(f"wgpeers={_short_hash('|'.join(sorted(peer_sigs)))}")
    if isinstance(awg := obj.get("amnezia_wg"), dict) and awg:
        canonical_awg = json.dumps(awg, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        parts.append(f"awg={_short_hash(canonical_awg)}")
    return parts


@dataclasses.dataclass(frozen=True, slots=True)
class ConfigParts:
    proto: str
    host: str
    port: str
    cred: str
    sni: str
    reality_pk: str
    fp: str
    flow: str
    alpn_str: str
    path: str

    def as_config_identity(self) -> str:
        return (
            f"{self.proto}:{self.host}:{self.port}:{self.cred}:{self.sni}:"
            f"{self.reality_pk}:{self.fp}:{self.flow}:{self.alpn_str}:{self.path}"
        )

    def as_endpoint_identity(self) -> str:
        return (
            f"{self.proto}:{self.host}:{self.port}:{self.cred}:{self.sni}:"
            f"{self.reality_pk}:{self.flow}:{self.alpn_str}:{self.path}"
        )


@dataclasses.dataclass(frozen=True, slots=True)
class HostPort:
    host: str
    port: int


@dataclasses.dataclass(frozen=True, slots=True)
class OutboundEntry:
    engine: str
    outbound: dict[str, Any]


@dataclasses.dataclass(frozen=True, slots=True)
class BatchSandboxItem:
    port: int
    outbound: dict[str, Any]


@dataclasses.dataclass(frozen=True, slots=True)
class ThroneGroup:
    id: int
    name: str
    url: str = ""
    visibility: Visibility = Visibility.PRIVATE
    headers: tuple[tuple[str, str], ...] = ()


@dataclasses.dataclass(frozen=True, slots=True)
class ThroneVersions:
    singbox: str
    xray: str


@dataclasses.dataclass(frozen=True, slots=True)
class EngineBinaries:
    singbox: Path
    xray: Path


@dataclasses.dataclass(frozen=True, slots=True)
class GeoLocation:
    country: str = ""
    ip_out: str = ""
    country_code: str = ""
    city: str = ""
    org: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class IngressGeo:
    country_code: str = ""
    ip: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class TcpProbeResult:
    alive: bool
    latency_ms: int = 0
    note: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class HttpTunnelResponse:
    status_code: int
    body: str = ""
    headers: dict[str, str] = dataclasses.field(default_factory=dict)
    final_url: str = ""
    error: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class PayloadCheckResult:
    ok: bool
    bytes_read: int = 0
    detail: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class GeoCheckResult:
    blocked: bool
    reason: str = ""
    status: GeminiGeoStatus = GeminiGeoStatus.INDETERMINATE
    region: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class WebProbeResult:
    status: str
    detail: str = ""


@dataclasses.dataclass(frozen=True, slots=True)
class AgyCliResult:
    output: str
    returncode: int


@dataclasses.dataclass(frozen=True, slots=True)
class AgyHealthStatus:
    healthy: bool
    quota_info: QuotaInfo


@dataclasses.dataclass(frozen=True, slots=True)
class ProbeTimeouts:
    start: float = 12.0
    preflight: float = 5.0
    payload: float = 8.0
    geo_precheck: float = 8.0
    probe: float = 60.0
    geo: float = 8.0
    web_check: float = 3.5


@dataclasses.dataclass(frozen=True, slots=True)
class ProbeOutcome:
    result: str = RESULT_DEAD
    note: str = ""
    latency_ms: int = 0
    country: str = ""
    ip_out: str = ""
    country_code: str = ""
    city: str = ""
    org: str = ""
    web_status: str = ""
    ingress_country_code: str = ""
    ingress_ip: str = ""
    via_chain: bool = False


@dataclasses.dataclass(frozen=True, order=True, slots=True)
class ExportRank:
    state_weight: int
    direct_weight: int
    score: int
    lat_weight: int
    source_weight: int
    fp_rank: int
    neg_index: int
