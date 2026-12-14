from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from enum import StrEnum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path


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
# Опора на https://github.com/DanielLavrushin/tspu-docs (коммит 964e6c4ad99dae10b7696e0c2a76fe94429d44e0,
# обзор 2026-11-18): обрыв TCP на зарубежных хостингах ТСПУ срабатывает на ~16-33 КБ (~25 пакетов).
# Порог 64 КБ (Accept-Encoding: identity) отсеивает такие туннели на Stage 1 до запуска agy.
PAYLOAD_CHECK_URLS: tuple[str, ...] = (
    "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js",
    "https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js",
)
PAYLOAD_CHECK_MIN_BYTES: int = 65536
GEMINI_APP_URL = "https://gemini.google.com/app?hl=en"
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


@dataclasses.dataclass
class Server:
    group_id: int
    group_name: str
    name: str
    engine: str  # EngineType.SINGBOX | EngineType.XRAY
    server: str
    server_port: int
    import_obj: dict[str, Any]
    source: str  # "fresh" | "db" | "cache"
    index: int = 0
    result: str = ""
    country: str = ""
    ip_out: str = ""
    latency_ms: int = 0
    note: str = ""
    country_code: str = ""
    city: str = ""
    org: str = ""
    score: int = 0
    state: str = STATE_ACTIVE
    consecutive_fails: int = 0
    web_status: str = ""
    ingress_country_code: str = ""
    ingress_ip: str = ""
    via_chain: bool = False
    was_agy_ok: bool = True
    from_cache: bool = False
    visibilities: tuple[Visibility, ...] = (Visibility.PRIVATE,)
    _config_identity: str | None = dataclasses.field(default=None, repr=False, compare=False)

    def has_visibility(self, vis: Visibility) -> bool:
        """Возвращает True, если сервер принадлежит указанной категории видимости."""
        return vis in self.visibilities
    _endpoint_identity: str | None = dataclasses.field(default=None, repr=False, compare=False)
    _cache_key: str | None = dataclasses.field(default=None, repr=False, compare=False)
    _sni: str | None = dataclasses.field(default=None, repr=False, compare=False)
    _fingerprint: str | None = dataclasses.field(default=None, repr=False, compare=False)
    _is_tcp_protocol: bool | None = dataclasses.field(default=None, repr=False, compare=False)

    def apply_outcome(self, outcome: ProbeOutcome) -> None:
        """Применяет типизированный результат проверки ProbeOutcome к серверу (SSOT)."""
        self.result = outcome.result
        if outcome.country:
            self.country = outcome.country
        if outcome.ip_out:
            self.ip_out = outcome.ip_out
        if outcome.country_code:
            self.country_code = outcome.country_code
        if outcome.city:
            self.city = outcome.city
        if outcome.org:
            self.org = outcome.org
        if outcome.latency_ms > 0 or not self.latency_ms:
            self.latency_ms = outcome.latency_ms
        self.note = outcome.note
        if outcome.web_status:
            self.web_status = outcome.web_status
        if outcome.ingress_country_code:
            self.ingress_country_code = outcome.ingress_country_code
        if outcome.ingress_ip:
            self.ingress_ip = outcome.ingress_ip
        self.via_chain = outcome.via_chain

    @property
    def is_exportable(self) -> bool:
        """SSOT-критерий: доступен ли узел для выгрузки в proxy-ok.txt."""
        return is_exportable(self.result, self.state, was_agy_ok=self.was_agy_ok)

    @property
    def is_alive_exportable(self) -> bool:
        """SSOT-критерий: доступен ли узел для выгрузки в proxy-alive.txt."""
        return is_alive_exportable(self.result, self.state)

    @property
    def score_badge(self) -> str:
        """Формирует бейдж скора и статуса с суффиксом-эмодзи (сохраняя алфавитную сортировку)."""
        badge = ""
        if self.state == STATE_ACTIVE:
            badge = f"[{self.score}⭐]" if self.score >= 90 else (f"[{self.score}]" if self.score > 0 else "")
        elif self.state == STATE_DEGRADED:
            badge = f"[{self.score}⚠️]"

        if self.web_status == WEB_STATUS_CAPTCHA:
            badge = f"{badge}[captcha]" if badge else "[captcha]"
        return badge

    @property
    def route_geo(self) -> str:
        """Формирует географическую цепочку узла: '{in_flag} {in_code} ➔ {main_geo}' при различии стран."""
        out_code = (self.country_code or "").strip().upper()
        flag = country_code_to_emoji(out_code)
        loc_parts: list[str] = []
        if out_code:
            loc_parts.append(out_code)
        if self.city:
            loc_parts.append(self.city)
        loc_str = ", ".join(loc_parts)

        main_geo = f"{flag} {loc_str}".strip() if (flag or loc_str) else ""
        if not main_geo and self.country:
            main_geo = self.country

        in_code = (self.ingress_country_code or "").strip().upper()
        # Показываем маршрут ➔ только если страна входа отличается от страны выхода
        if in_code and (self.server != self.ip_out) and in_code != out_code:
            in_flag = country_code_to_emoji(in_code)
            in_str = f"{in_flag} {in_code}".strip()
            return f"{in_str} ➔ {main_geo}" if main_geo else in_str

        return main_geo

    @property
    def host_port(self) -> str:
        return f"{self.server}:{self.server_port}"

    @property
    def is_tcp_protocol(self) -> bool:
        """Определяет, использует ли узел транспорт TCP (False для чистого UDP: Hysteria 2, WireGuard, TUIC)."""
        if self._is_tcp_protocol is not None:
            return self._is_tcp_protocol
        if not self.import_obj or not isinstance(self.import_obj, dict):
            self._is_tcp_protocol = True
            return True
        proto = str(self.import_obj.get("type") or self.import_obj.get("protocol") or "").strip().lower()
        res = proto not in ("hysteria2", "tuic", "wireguard")
        self._is_tcp_protocol = res
        return res

    @property
    def sni(self) -> str:
        """Извлекает SNI / serverName из конфигурации (sing-box или Xray)."""
        if self._sni is not None:
            return self._sni
        res = ""
        if self.import_obj and isinstance(self.import_obj, dict):
            obj = self.import_obj
            tls = obj.get("tls")
            if isinstance(tls, dict) and (sn := tls.get("server_name")):
                res = str(sn).strip()
            elif isinstance(ss := obj.get("streamSettings"), dict):
                for sk in ("tlsSettings", "realitySettings"):
                    sub = ss.get(sk)
                    if isinstance(sub, dict) and (sn := sub.get("serverName")):
                        res = str(sn).strip()
                        break
        self._sni = res
        return res

    @property
    def fingerprint(self) -> str:
        """Извлекает uTLS fingerprint из конфигурации (sing-box или Xray)."""
        if self._fingerprint is not None:
            return self._fingerprint
        res = ""
        if self.import_obj and isinstance(self.import_obj, dict):
            obj = self.import_obj
            tls = obj.get("tls")
            if isinstance(tls, dict):
                utls = tls.get("utls")
                if isinstance(utls, dict) and (f := utls.get("fingerprint")):
                    res = str(f).strip().lower()
            if not res and isinstance(ss := obj.get("streamSettings"), dict):
                for sk in ("tlsSettings", "realitySettings"):
                    sub = ss.get(sk)
                    if isinstance(sub, dict) and (f := sub.get("fingerprint")):
                        res = str(f).strip().lower()
                        break
        self._fingerprint = res
        return res

    def format_tag(
        self,
        *,
        include_score: bool = True,
        include_private_badge: bool = False,
    ) -> str:
        """Формирует каноническое имя узла с опциональными бейджами скора и приватности."""
        main_geo = self.route_geo
        org_str = normalize_org_name(self.org)

        parts: list[str] = []
        if main_geo:
            parts.append(main_geo)

        if org_str:
            parts.append(org_str)

        head = " | ".join(parts) if parts else (self.host_port if self.server else "proxy")

        extra_parts: list[str] = []
        if self.sni:
            extra_parts.append(f"sni: {self.sni}")
        if self.fingerprint:
            extra_parts.append(f"fp: {self.fingerprint}")

        if extra_parts:
            head = f"{head} ({', '.join(extra_parts)})"

        if include_score:
            badge = self.score_badge
            if badge:
                head = f"{badge} {head}"

        if include_private_badge and self.has_visibility(Visibility.PRIVATE):
            head = f"[🔒] {head}"

        return head

    @property
    def formatted_tag(self) -> str:
        """Формирует полностью собственное каноническое имя узла со скором (SSOT)."""
        return self.format_tag(include_score=True)

    def _parse_config_parts(self) -> ConfigParts:
        """Парсит нормализованные компоненты конфигурации (SSOT)."""
        if not self.import_obj or not isinstance(self.import_obj, dict):
            return ConfigParts(
                proto="unknown",
                host=str(self.server),
                port=str(self.server_port),
                cred="",
                sni="",
                reality_pk="",
                fp="",
                flow="",
                alpn_str="",
                path="",
            )

        obj = self.import_obj
        proto = str(obj.get("type") or obj.get("protocol") or "").strip().lower()

        raw_settings = obj.get("settings")
        s: dict[str, Any] = raw_settings if isinstance(raw_settings, dict) else {}
        user_obj: dict[str, Any] = {}
        if first_vnext := first_dict(s.get("vnext")):
            if first_user := first_dict(first_vnext.get("users")):
                user_obj = first_user
        elif first_srv := first_dict(s.get("servers")):
            user_obj = first_srv

        uuid = obj.get("uuid") or s.get("id") or user_obj.get("id") or user_obj.get("uuid")

        cred_parts: list[str] = []
        if uuid:
            cred_parts.append(f"uuid={uuid}")
        if pwd := (obj.get("password") or s.get("password") or user_obj.get("password")):
            cred_parts.append(f"pwd={pwd}")
        if method := (obj.get("method") or s.get("method") or user_obj.get("method")):
            cred_parts.append(f"method={method}")
        if proto == "wireguard":
            cred_parts.extend(_wireguard_cred_parts(obj))
        cred = ";".join(sorted(cred_parts))

        raw_flow = str(obj.get("flow") or s.get("flow") or user_obj.get("flow") or "").strip()
        flow = "xtls-rprx-vision" if "vision" in raw_flow.lower() else raw_flow

        sni = self.sni
        fp = self.fingerprint
        reality_pk = ""
        alpn_str = ""

        tls = obj.get("tls")
        if isinstance(tls, dict):
            reality = tls.get("reality")
            if isinstance(reality, dict) and (pk := reality.get("public_key")):
                reality_pk = str(pk).strip()
            if "alpn" in tls:
                raw_alpn = tls.get("alpn")
                if isinstance(raw_alpn, list):
                    alpn_str = ",".join(sorted(str(x) for x in raw_alpn))
                elif raw_alpn:
                    alpn_str = str(raw_alpn).strip()

        ss = obj.get("streamSettings")
        if isinstance(ss, dict):
            for sk in ("tlsSettings", "realitySettings"):
                sub = ss.get(sk)
                if isinstance(sub, dict):
                    if not reality_pk and (pk := (sub.get("publicKey") or sub.get("password"))):
                        reality_pk = str(pk).strip()
                    if not alpn_str and "alpn" in sub:
                        raw_alpn = sub.get("alpn")
                        if isinstance(raw_alpn, list):
                            alpn_str = ",".join(sorted(str(x) for x in raw_alpn))
                        elif raw_alpn:
                            alpn_str = str(raw_alpn).strip()

        path = ""
        tr = obj.get("transport")
        if isinstance(tr, dict) and (p := tr.get("path")):
            path = str(p).strip()
        elif isinstance(ss, dict):
            for t_key in ("wsSettings", "xhttpSettings", "httpSettings", "grpcSettings"):
                sub = ss.get(t_key)
                if isinstance(sub, dict):
                    p = sub.get("path") or sub.get("serviceName")
                    if p and not path:
                        path = str(p).strip()

        return ConfigParts(
            proto=proto,
            host=str(self.server),
            port=str(self.server_port),
            cred=cred,
            sni=sni,
            reality_pk=reality_pk,
            fp=fp,
            flow=flow,
            alpn_str=alpn_str,
            path=path,
        )

    @property
    def config_identity(self) -> str:
        """Канонический идентификатор конфигурации узла (SSOT).

        Нормализует диалекты Xray и sing-box в единый канонический ключ:
        protocol : host : port : cred : sni : reality_pk : fingerprint : flow : alpn : path
        """
        if self._config_identity is not None:
            return self._config_identity
        res = self._parse_config_parts().as_config_identity()
        self._config_identity = res
        return res

    @property
    def endpoint_identity(self) -> str:
        """Канонический идентификатор эндпоинта/сервиса без учета отпечатка uTLS (SSOT).

        Нормализует диалекты Xray и sing-box в единый ключ сервиса:
        protocol : host : port : cred : sni : reality_pk : flow : alpn : path
        """
        if self._endpoint_identity is not None:
            return self._endpoint_identity
        res = self._parse_config_parts().as_endpoint_identity()
        self._endpoint_identity = res
        return res

    @property
    def export_rank(self) -> ExportRank:
        """Критерий сравнительной ценности узла при экспорте в подписку (SSOT).

        Иерархия (от более важных к менее важным):
        1. Состояние: ACTIVE (1) строго выше DEGRADED (0).
        2. Прямой доступ: прямое подключение без Zapret (1) предпочтительнее требующего Zapret (0).
        3. Скор надежности (0..100): стабильные узлы выше (score).
        4. Задержка: меньший пинг предпочтительнее (-latency_ms).
        5. Свежесть источника: живая проверка (fresh/db = 1) предпочтительнее исторического кэша (cache = 0).
        6. Вес TLS-отпечатка: популярные браузерные отпечатки (Chrome > Firefox > ...) выше экзотических.
        7. Порядок подписки: сохранение оригинальной позиции (-index).
        """
        state_weight = 1 if self.state == STATE_ACTIVE else 0
        direct_weight = 0 if self.via_chain else 1
        lat_weight = -self.latency_ms if self.latency_ms > 0 else -999999
        source_weight = 0 if self.source == "cache" else 1
        fp_name = (self.fingerprint or "").strip().lower()
        fp_rank = FINGERPRINT_PRIORITIES.get(fp_name, 1 if fp_name else 0)
        return ExportRank(
            state_weight=state_weight,
            direct_weight=direct_weight,
            score=self.score,
            lat_weight=lat_weight,
            source_weight=source_weight,
            fp_rank=fp_rank,
            neg_index=-self.index,
        )

    @property
    def cache_key(self) -> str:
        if self._cache_key is not None:
            return self._cache_key
        h = hashlib.sha256(self.config_identity.encode("utf-8")).hexdigest()[:8]
        res = f"{self.server}:{self.server_port}:{self.engine}:{h}"
        self._cache_key = res
        return res
