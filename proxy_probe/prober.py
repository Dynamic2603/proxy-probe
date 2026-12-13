from __future__ import annotations

import concurrent.futures
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

from curl_cffi import requests as cffi_requests
from loguru import logger

from .chain import apply_chain_detour
from .engines import (
    alloc_port,
    build_singbox_batch_config,
    build_singbox_config,
    build_xray_batch_config,
    build_xray_config,
    clean_proxy_env,
    validate_outbound_config,
    wait_port,
    xray_shorthand_to_v2ray,
)
from .ip_lookup import IpLookupError, lookup_ip_info
from .models import (
    BANNED_GEMINI_ALPHA3,
    BLOCK_MARKERS,
    DEAD_PATTERNS,
    GEMINI_APP_URL,
    GEMINI_MODELS_LIST_URL,
    LIVENESS_URL,
    PAYLOAD_CHECK_MIN_BYTES,
    PAYLOAD_CHECK_URLS,
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    RESULT_UNKNOWN,
    UNKNOWN_PATTERNS,
    WEB_CHECK_URL,
    WEB_STATUS_BLOCKED,
    WEB_STATUS_CAPTCHA,
    WEB_STATUS_OK,
    AgyCliResult,
    AgyHealthStatus,
    BatchSandboxItem,
    GeminiGeoStatus,
    GeoCheckResult,
    GeoLocation,
    HttpTunnelResponse,
    IngressGeo,
    PayloadCheckResult,
    ProbeOutcome,
    ProbeTimeouts,
    QuotaInfo,
    Stage2Mode,
    TcpProbeResult,
    WebProbeResult,
    parse_quota_info,
)
from .parsers import USER_AGENT, extract_host_port

PREFLIGHT_URL = LIVENESS_URL
AGY_PROMPT = "Reply with only the word OK"
AGY_PRINT_TIMEOUT_DEFAULT = "60s"


class QuotaCircuitBreaker:
    """Потокобезопасный автомат аварийного отключения при исчерпании глобальной квоты."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason: str = ""

    def trip(self, reason: str = "") -> None:
        with self._lock:
            if not self._event.is_set():
                self._reason = reason or "квота agy исчерпана"
                self._event.set()

    @property
    def is_tripped(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        with self._lock:
            return self._reason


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


def find_agy_bin() -> str:
    env_bin = os.environ.get("AGY_BIN")
    if env_bin and Path(env_bin).is_file():
        return str(Path(env_bin).resolve())
    for name in ("agy", "agy.exe"):
        w = shutil.which(name)
        if w:
            return str(Path(w).resolve())
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidate = Path(local_app) / "agy" / "bin" / "agy.exe"
        if candidate.is_file():
            return str(candidate.resolve())
    home_candidate = Path.home() / "AppData" / "Local" / "agy" / "bin" / "agy.exe"
    if home_candidate.is_file():
        return str(home_candidate.resolve())
    return "agy"


@cache
def get_default_agy_bin() -> str:
    return find_agy_bin()


FLASH_PREFERENCE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"flash.*low", re.IGNORECASE),
    re.compile(r"flash.*medium", re.IGNORECASE),
    re.compile(r"flash", re.IGNORECASE),
    re.compile(r"hydrogen.*low", re.IGNORECASE),
    re.compile(r"hydrogen.*medium", re.IGNORECASE),
    re.compile(r"hydrogen", re.IGNORECASE),
]


def resolve_lightest_flash_model(model_names: list[str]) -> str | None:
    """Выбирает наиболее экономичную модель (приоритет: flash -> hydrogen, low -> medium -> любая)."""
    for pat in FLASH_PREFERENCE_PATTERNS:
        for name in model_names:
            if pat.search(name):
                return name
    return None


def _query_agy_models_cli(agy_bin: str) -> list[str]:
    try:
        proc = subprocess.run(
            [agy_bin, "models"],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            names: list[str] = []
            for raw_line in proc.stdout.splitlines():
                line = raw_line.strip()
                if not line or line.lower().startswith("fetching"):
                    continue
                parts = line.split()
                if parts:
                    first_part, *_ = parts
                    names.append(first_part)
            return names
    except (OSError, subprocess.SubprocessError):
        pass
    return []


def detect_best_agy_model(agy_bin: str, cache: Any = None) -> str | None:
    """Определяет наилучшую легковесную модель через 'agy models' с поддержкой кэша метаданных (P.7)."""
    env_model = os.environ.get("AGY_MODEL")
    if env_model:
        return env_model.strip()

    if cache is not None:
        with contextlib.suppress(TypeError, ValueError):
            cached_model = cache.get_meta("best_model")
            saved_at = float(cache.get_meta("best_model_saved_at", 0))
            if cached_model and isinstance(cached_model, str) and (time.time() - saved_at < 86400):
                return cached_model

    names = _query_agy_models_cli(agy_bin)
    matched = resolve_lightest_flash_model(names)

    if matched and cache is not None:
        with contextlib.suppress(OSError, TypeError, ValueError):
            cache.set_meta("best_model", matched)
            cache.set_meta("best_model_saved_at", time.time())
            cache.save()
    return matched


def check_agy_health(
    agy_bin: str,
    model: str | None = None,
    timeout: float = 15.0,
) -> AgyHealthStatus:
    """Быстрая проверка доступности квоты agy перед запуском пула."""
    cmd = [
        agy_bin,
        "-p",
        AGY_PROMPT,
        "--print-timeout",
        "10s",
        "--disable-slash-commands",
        "--output-format",
        "text",
    ]
    if model:
        cmd.extend(["--model", model])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
        quota_info = parse_quota_info(combined)
        if quota_info.is_exhausted:
            return AgyHealthStatus(healthy=False, quota_info=quota_info)
        return AgyHealthStatus(healthy=True, quota_info=quota_info)
    except (OSError, subprocess.SubprocessError):
        return AgyHealthStatus(healthy=True, quota_info=QuotaInfo(is_exhausted=False))


def classify_agy(out: str, rc: int) -> str:
    out_lower = out.lower()
    if any(m.lower() in out_lower for m in BLOCK_MARKERS):
        return RESULT_BLOCK
    for p in UNKNOWN_PATTERNS:
        if p.lower() in out_lower:
            return RESULT_UNKNOWN
    for p in DEAD_PATTERNS:
        p_lower = p.lower()
        if p_lower == "eof":
            if re.search(r"\beof\b", out_lower):
                return RESULT_DEAD
        elif p_lower in out_lower:
            return RESULT_DEAD
    if rc < 0:
        return RESULT_DEAD
    if rc != 0 or not out.strip():
        return RESULT_UNKNOWN
    return RESULT_OK


def agy_probe(
    port: int,
    agy_bin: str,
    print_timeout: str,
    total_timeout: float,
    model: str | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
) -> AgyCliResult:
    if stop_event is not None and stop_event.is_set():
        return AgyCliResult(output="", returncode=-1)
    env = dict(os.environ)
    proxy_url = f"http://127.0.0.1:{port}"
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[key] = proxy_url
    for key in ("NO_PROXY", "no_proxy"):
        env[key] = ""
    cmd = [
        agy_bin,
        "-p",
        AGY_PROMPT,
        "--print-timeout",
        print_timeout,
        "--disable-slash-commands",
        "--output-format",
        "text",
    ]
    if model:
        cmd.extend(["--model", model])
    with tempfile.TemporaryDirectory(prefix="pxp_probe_", ignore_cleanup_errors=True) as cwd:
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=cwd,
                env=env,
            )
            if registry is not None:
                registry.register(proc)
            try:
                comm_pair = proc.communicate(timeout=total_timeout)
                stdout_data, stderr_data = comm_pair
                if stop_event is not None and stop_event.is_set():
                    return AgyCliResult(output="", returncode=-1)
                out_txt = stdout_data.decode("utf-8", errors="replace").strip() if stdout_data else ""
                err_txt = stderr_data.decode("utf-8", errors="replace").strip() if stderr_data else ""
                combined = f"{out_txt}\n{err_txt}" if out_txt and err_txt else (out_txt or err_txt)
                return AgyCliResult(output=combined, returncode=proc.returncode)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    proc.communicate()
                return AgyCliResult(output="", returncode=-1)
            finally:
                if registry is not None:
                    registry.unregister(proc)
        except OSError as e:
            return AgyCliResult(output=str(e), returncode=-2)


def probe_tcp_port(host: str, port: int, timeout: float = 1.5) -> TcpProbeResult:
    """Проверяет доступность удалённого хоста по L4 TCP (3-way handshake)."""
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
            return TcpProbeResult(alive=True, latency_ms=latency_ms, note="")
    except TimeoutError:
        return TcpProbeResult(alive=False, latency_ms=0, note="tcp: таймаут соединения (хост не отвечает)")
    except ConnectionRefusedError:
        return TcpProbeResult(alive=False, latency_ms=0, note="tcp: соединение сброшено (порт закрыт)")
    except socket.gaierror:
        return TcpProbeResult(alive=False, latency_ms=0, note="tcp: ошибка разрешения доменного имени (DNS)")
    except OSError as e:
        err_msg = str(e.strerror or e).strip()
        return TcpProbeResult(alive=False, latency_ms=0, note=f"tcp: ошибка сокета ({err_msg})")


def batch_probe_tcp(
    endpoints: set[tuple[str, int]],
    timeout: float = 1.5,
    max_workers: int = 100,
    stop_event: threading.Event | None = None,
    progress_callback: Callable[[int, int], Any] | None = None,
) -> dict[tuple[str, int], TcpProbeResult]:
    """Параллельно проверяет доступность уникальных TCP-эндпоинтов (L4 TCP handshake)."""
    results: dict[tuple[str, int], TcpProbeResult] = {}
    if not endpoints:
        return results

    total = len(endpoints)
    completed = 0
    workers = min(max_workers, max(1, total))

    def _probe_one(host: str, port: int) -> TcpProbeResult:
        return probe_tcp_port(host, port, timeout=timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_ep = {
            executor.submit(_probe_one, host, port): (host, port)
            for host, port in endpoints
        }
        for future in concurrent.futures.as_completed(future_to_ep):
            if stop_event is not None and stop_event.is_set():
                for f in future_to_ep:
                    f.cancel()
                break
            ep = future_to_ep[future]
            try:
                results[ep] = future.result()
            except Exception as e:
                results[ep] = TcpProbeResult(alive=False, latency_ms=0, note=f"tcp: внутренняя ошибка ({e})")
            completed += 1
            if progress_callback:
                progress_callback(completed, total)

    if stop_event is not None and stop_event.is_set():
        for ep in endpoints:
            if ep not in results:
                results[ep] = TcpProbeResult(alive=False, latency_ms=0, note="проверка отменена")

    return results


def fetch_geo_for_ip(ip: str, timeout: float = 4.0) -> GeoLocation:
    """Запрашивает гео-данные для egress IP по цепочке зеркал (ipwho.is -> ipapi.co -> whois.ru)."""
    cleaned = (ip or "").strip()
    if not cleaned or cleaned.startswith("127.") or cleaned in ("localhost", "::1"):
        return GeoLocation()
    try:
        return lookup_ip_info(ip=cleaned, timeout=timeout, user_agent=USER_AGENT).to_geo_location()
    except IpLookupError:
        return GeoLocation()


_INGRESS_GEO_CACHE: dict[str, IngressGeo] = {}
_INGRESS_GEO_LOCK = threading.Lock()


def resolve_host_ip(host: str) -> str:
    """Резолвит доменное имя в IPv4-адрес. Если host уже IP, возвращает его."""
    h = (host or "").strip()
    if not h:
        return ""
    try:
        socket.inet_aton(h)
    except OSError:
        pass
    else:
        return h
    try:
        return socket.gethostbyname(h)
    except OSError:
        return ""


def resolve_ingress_country(host: str, timeout: float = 3.0) -> IngressGeo:
    """Возвращает IngressGeo(country_code, ip) для точки входа с потокобезопасной мемоизацией."""
    h = (host or "").strip()
    if not h:
        return IngressGeo()
    with _INGRESS_GEO_LOCK:
        if h in _INGRESS_GEO_CACHE:
            return _INGRESS_GEO_CACHE[h]

    ip = resolve_host_ip(h)
    if not ip or ip.startswith("127.") or ip == "localhost":
        empty_geo = IngressGeo(country_code="", ip=ip)
        with _INGRESS_GEO_LOCK:
            _INGRESS_GEO_CACHE[h] = empty_geo
        return empty_geo

    with _INGRESS_GEO_LOCK:
        if ip in _INGRESS_GEO_CACHE:
            res = _INGRESS_GEO_CACHE[ip]
            _INGRESS_GEO_CACHE[h] = res
            return res

    geo = fetch_geo_for_ip(ip, timeout=timeout)
    org_lower = (geo.org or "").strip().lower()
    code = "" if "cloudflare" in org_lower else (geo.country_code or "").strip().upper()
    resolved = IngressGeo(country_code=code, ip=ip)
    with _INGRESS_GEO_LOCK:
        _INGRESS_GEO_CACHE[h] = resolved
        _INGRESS_GEO_CACHE[ip] = resolved
    return resolved


def fetch_geo(port: int, timeout: float = 8.0) -> GeoLocation:
    """Запрашивает гео-данные egress-IP прокси по цепочке зеркал (ipwho.is -> ipapi.co -> whois.ru)."""
    proxy_url = f"http://127.0.0.1:{port}"
    handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    opener = urllib.request.build_opener(handler)
    try:
        return lookup_ip_info(ip=None, timeout=timeout, opener=opener, user_agent=USER_AGENT).to_geo_location()
    except IpLookupError:
        return GeoLocation()


def enrich_cached_ok_geo(cache: Any, max_workers: int = 10) -> int:
    """Обогащает записи кэша AGY-OK/ALIVE недостающими полями (country_code, city, org) по ip_out."""
    if not cache or not getattr(cache, "entries", None):
        return 0
    needed_ips: set[str] = set()
    for rec in cache.entries.values():
        if (
            rec.get("result") in (RESULT_OK, RESULT_ALIVE)
            and rec.get("ip_out")
            and (not rec.get("country_code") or not rec.get("org"))
        ):
            ip = str(rec.get("ip_out")).strip()
            if ip and not ip.startswith("127."):
                needed_ips.add(ip)

    if not needed_ips:
        return 0

    ip_results: dict[str, GeoLocation] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(needed_ips))) as ex:
        future_to_ip = {ex.submit(fetch_geo_for_ip, ip): ip for ip in needed_ips}
        for fut in concurrent.futures.as_completed(future_to_ip):
            ip = future_to_ip[fut]
            with contextlib.suppress(Exception):
                geo = fut.result()
                if geo.country or geo.country_code:
                    ip_results[ip] = geo

    if ip_results:
        updated = cache.enrich_geo_from_ips(ip_results)
        if updated > 0:
            cache.save()
        return updated
    return 0


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Предотвращает автоматический переход по редиректам для инспекции заголовков."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def tunnel_http_request(
    port: int,
    url: str,
    timeout: float = 4.0,
    headers: dict[str, str] | None = None,
    follow_redirects: bool = True,
) -> HttpTunnelResponse:
    """Выполняет HTTP(S) запрос через локальный прокси-порт туннеля (SSOT/DRY)."""
    proxy_url = f"http://127.0.0.1:{port}"
    proxy_handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    handlers: list[Any] = [proxy_handler]
    if not follow_redirects:
        handlers.append(NoRedirectHandler())
    opener = urllib.request.build_opener(*handlers)

    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)

    try:
        with opener.open(req, timeout=timeout) as resp:
            code = int(getattr(resp, "status", getattr(resp, "code", 200)))
            raw = resp.read(65536)
            body = raw.decode("utf-8", errors="replace")
            resp_headers = {k.lower(): str(v) for k, v in resp.headers.items()}
            return HttpTunnelResponse(status_code=code, body=body, headers=resp_headers)
    except urllib.error.HTTPError as e:
        code = int(e.code)
        try:
            raw = e.read(65536)
            body = raw.decode("utf-8", errors="replace")
        except OSError:
            body = ""
        resp_headers = {k.lower(): str(v) for k, v in e.headers.items()} if e.headers is not None else {}
        return HttpTunnelResponse(status_code=code, body=body, headers=resp_headers)
    except (OSError, urllib.error.URLError, ValueError):
        return HttpTunnelResponse(status_code=0, body="", headers={})


def preflight_check(port: int, timeout: float = 4.0) -> bool:
    """Проверяет прохождение трафика через прокси-туннель по LIVENESS_URL (gstatic.com/generate_204)."""
    resp = tunnel_http_request(port, PREFLIGHT_URL, timeout=timeout)
    return resp.status_code in (200, 204)


def payload_check(
    port: int,
    timeout: float = 8.0,
    min_bytes: int = PAYLOAD_CHECK_MIN_BYTES,
    urls: tuple[str, ...] = PAYLOAD_CHECK_URLS,
) -> PayloadCheckResult:
    """Проверяет передачу >= min_bytes несжатых данных через туннель (защита от ~16 КБ обрыва ТСПУ)."""
    proxy_url = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    last_bytes = 0
    last_detail = "пустой список URL"

    for url in urls:
        req = urllib.request.Request(url, headers=headers)
        bytes_read = 0
        try:
            with opener.open(req, timeout=timeout) as resp:
                code = int(getattr(resp, "status", getattr(resp, "code", 200)))
                if code != 200:
                    last_detail = f"http {code}"
                    continue
                while bytes_read < min_bytes:
                    chunk = resp.read(16384)
                    if not chunk:
                        break
                    bytes_read += len(chunk)
        except urllib.error.HTTPError as exc:
            last_detail = f"http {exc.code}"
            continue
        except (OSError, urllib.error.URLError, ValueError) as exc:
            last_bytes = max(last_bytes, bytes_read)
            last_detail = str(exc) or "ошибка сети"
            continue

        if bytes_read >= min_bytes:
            return PayloadCheckResult(ok=True, bytes_read=bytes_read)
        last_bytes = max(last_bytes, bytes_read)
        last_detail = f"преждевременный EOF ({bytes_read} Б)"

    return PayloadCheckResult(ok=False, bytes_read=last_bytes, detail=last_detail)


_RE_GEMINI_REGION = re.compile(r',2,1,200,"([A-Z]{3})"')


def parse_gemini_app_response(
    status_code: int,
    final_url: str,
    body: str,
    error: str = "",
) -> GeoCheckResult:
    """Разбирает ответ https://gemini.google.com/app?hl=en по внутреннему региону Google."""
    if status_code == 0:
        reason = error.strip()[:120] if error.strip() else "connection failed"
        return GeoCheckResult(
            blocked=False,
            reason=reason,
            status=GeminiGeoStatus.INDETERMINATE,
        )

    url_lower = final_url.lower()
    body_lower = body.lower()
    if (
        status_code == 429
        or "/sorry/" in url_lower
        or "unusual traffic from your computer network" in body_lower
    ):
        return GeoCheckResult(
            blocked=False,
            reason="captcha (google.com/sorry)",
            status=GeminiGeoStatus.CAPTCHA,
        )

    if "consent.google." in url_lower or url_lower.startswith("https://consent."):
        return GeoCheckResult(
            blocked=False,
            reason="consent page",
            status=GeminiGeoStatus.INDETERMINATE,
        )

    if match := _RE_GEMINI_REGION.search(body):
        region_code = match.group(1).upper()
        if region_code in BANNED_GEMINI_ALPHA3:
            return GeoCheckResult(
                blocked=True,
                reason=f"регион {region_code}",
                status=GeminiGeoStatus.BLOCKED,
                region=region_code,
            )
        return GeoCheckResult(
            blocked=False,
            reason=f"регион {region_code}",
            status=GeminiGeoStatus.ALLOWED,
            region=region_code,
        )

    if status_code == 403 or "user location is not supported" in body_lower:
        return GeoCheckResult(
            blocked=True,
            reason="403 Forbidden" if status_code == 403 else "unsupported location",
            status=GeminiGeoStatus.BLOCKED,
        )

    return GeoCheckResult(
        blocked=False,
        reason=f"регион не определён (http {status_code})",
        status=GeminiGeoStatus.INDETERMINATE,
    )


def fetch_gemini_chrome_utls(port: int, timeout: float = 8.0) -> HttpTunnelResponse:
    """Выполняет запрос к gemini.google.com с Chrome TLS-отпечатком через прокси-туннель."""
    proxy_url = f"http://127.0.0.1:{port}"
    try:
        resp = cffi_requests.get(
            GEMINI_APP_URL,
            impersonate="chrome",
            headers={
                "Cookie": "SOCS=CAI",
                "Accept-Language": "en-US,en;q=0.9",
            },
            proxies={"http": proxy_url, "https": proxy_url},
            timeout=timeout,
            allow_redirects=True,
        )
        resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
        return HttpTunnelResponse(
            status_code=int(resp.status_code),
            body=str(resp.text or ""),
            headers=resp_headers,
            final_url=str(resp.url or GEMINI_APP_URL),
        )
    except (cffi_requests.RequestsError, OSError, ValueError) as exc:
        return HttpTunnelResponse(status_code=0, body="", headers={}, error=str(exc))


class IpGeoCheckCache:
    """Потокобезопасный SingleFlight-кэш geo_precheck по ip_out на время одного прогона."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._results: dict[str, GeoCheckResult] = {}
        self._inflight: dict[str, threading.Event] = {}

    def get_or_probe(self, ip_out: str, probe_fn: Callable[[], GeoCheckResult]) -> GeoCheckResult:
        clean_ip = ip_out.strip()
        if not clean_ip:
            return probe_fn()

        with self._lock:
            if clean_ip in self._results:
                return self._results[clean_ip]
            if inflight_event := self._inflight.get(clean_ip):
                is_leader = False
                event = inflight_event
            else:
                event = threading.Event()
                self._inflight[clean_ip] = event
                is_leader = True

        if not is_leader:
            event.wait()
            with self._lock:
                cached = self._results.get(clean_ip)
            if cached is not None:
                return cached
            return probe_fn()

        try:
            result = probe_fn()
        except Exception:
            with self._lock:
                self._inflight.pop(clean_ip, None)
            event.set()
            raise

        with self._lock:
            if result.status != GeminiGeoStatus.INDETERMINATE:
                self._results[clean_ip] = result
            self._inflight.pop(clean_ip, None)
        event.set()
        return result


def geo_precheck(port: int, timeout: float = 8.0) -> GeoCheckResult:
    """Проверяет геоблок и внутренний регион Google через gemini.google.com (Chrome TLS)."""
    resp = fetch_gemini_chrome_utls(port, timeout=timeout)
    return parse_gemini_app_response(
        status_code=resp.status_code,
        final_url=resp.final_url,
        body=resp.body,
        error=resp.error,
    )


def parse_gemini_models_response(
    status_code: int,
    body: str,
    error: str = "",
) -> GeoCheckResult:
    """Разбирает ответ GET /v1beta/models?pageSize=1 по наличию геоблока Google."""
    if status_code == 0:
        reason = error.strip()[:120] if error.strip() else "connection failed"
        return GeoCheckResult(
            blocked=False,
            reason=reason,
            status=GeminiGeoStatus.INDETERMINATE,
        )

    if status_code == 200:
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            return GeoCheckResult(
                blocked=False,
                reason="некорректный JSON (http 200)",
                status=GeminiGeoStatus.INDETERMINATE,
            )
        if isinstance(data, dict) and isinstance(data.get("models", []), list) and "error" not in data:
            return GeoCheckResult(
                blocked=False,
                reason="api-key (200)",
                status=GeminiGeoStatus.ALLOWED,
            )
        return GeoCheckResult(
            blocked=False,
            reason="неожиданный ответ models.list",
            status=GeminiGeoStatus.INDETERMINATE,
        )

    body_lower = body.lower()
    err_status = ""
    err_msg = ""
    if body.strip():
        with contextlib.suppress(json.JSONDecodeError, TypeError, AttributeError):
            parsed = json.loads(body)
            if isinstance(parsed, dict) and isinstance(err := parsed.get("error"), dict):
                err_status = str(err.get("status") or "").strip().upper()
                err_msg = str(err.get("message") or "").strip()

    if err_status == "FAILED_PRECONDITION" or "user location is not supported" in body_lower:
        return GeoCheckResult(
            blocked=True,
            reason=err_msg[:120] or "User location is not supported",
            status=GeminiGeoStatus.BLOCKED,
        )

    if status_code == 429 or err_status == "RESOURCE_EXHAUSTED":
        return GeoCheckResult(
            blocked=False,
            reason="rate limit (http 429)",
            status=GeminiGeoStatus.INDETERMINATE,
        )

    if status_code in (400, 401, 403):
        tag = err_status or f"http {status_code}"
        return GeoCheckResult(
            blocked=False,
            reason=f"api-key ошибка ({tag})",
            status=GeminiGeoStatus.INDETERMINATE,
        )

    return GeoCheckResult(
        blocked=False,
        reason=f"api-key http {status_code}",
        status=GeminiGeoStatus.INDETERMINATE,
    )


def fetch_gemini_models_chrome_utls(
    port: int,
    api_key: str,
    timeout: float = 8.0,
) -> HttpTunnelResponse:
    """Выполняет запрос GET /v1beta/models?pageSize=1 с Chrome TLS через прокси-туннель."""
    clean_key = api_key.strip()
    if not clean_key:
        return HttpTunnelResponse(status_code=0, body="", headers={}, error="missing api key")
    proxy_url = f"http://127.0.0.1:{port}"
    try:
        resp = cffi_requests.get(
            GEMINI_MODELS_LIST_URL,
            impersonate="chrome",
            headers={"x-goog-api-key": clean_key},
            proxies={"http": proxy_url, "https": proxy_url},
            timeout=timeout,
            allow_redirects=False,
        )
        resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
        return HttpTunnelResponse(
            status_code=int(resp.status_code),
            body=str(resp.text or ""),
            headers=resp_headers,
            final_url=str(resp.url or GEMINI_MODELS_LIST_URL),
        )
    except (cffi_requests.RequestsError, OSError, ValueError) as exc:
        err_msg = str(exc).replace(clean_key, "***")
        return HttpTunnelResponse(status_code=0, body="", headers={}, error=err_msg)


def api_key_geo_check(
    port: int,
    api_key: str,
    timeout: float = 8.0,
) -> GeoCheckResult:
    """Проверяет геоблок Google через GET /v1beta/models?pageSize=1 с API-ключом."""
    resp = fetch_gemini_models_chrome_utls(port, api_key, timeout=timeout)
    return parse_gemini_models_response(
        status_code=resp.status_code,
        body=resp.body,
        error=resp.error,
    )


def web_probe(port: int, timeout: float = 3.5) -> WebProbeResult:
    """Проверяет веб-доступность gemini.google.com и выявляет капчу Google."""
    resp = tunnel_http_request(
        port,
        WEB_CHECK_URL,
        timeout=timeout,
        headers={"Accept-Language": "en-US,en;q=0.9"},
        follow_redirects=True,
    )
    if resp.status_code == 0:
        return WebProbeResult(status="", detail="connection failed")
    if resp.status_code == 403:
        return WebProbeResult(status=WEB_STATUS_BLOCKED, detail="403 Forbidden")

    location = resp.headers.get("location", "").lower()
    body_lower = resp.body.lower()
    if "sorry/index" in location or "unusual traffic from your computer network" in body_lower:
        return WebProbeResult(status=WEB_STATUS_CAPTCHA, detail="google.com/sorry")

    if resp.status_code in (200, 302, 303):
        return WebProbeResult(status=WEB_STATUS_OK, detail=f"{resp.status_code} OK")

    return WebProbeResult(status="", detail=f"http {resp.status_code}")


def _drain_output(pipe: Any, buf: deque[str]) -> None:
    with contextlib.suppress(OSError, ValueError):
        for raw_line in iter(pipe.readline, b""):
            line = raw_line.decode("utf-8", errors="replace").strip()
            if line:
                buf.append(line)


def _format_agy_note(atext: str, arc: int, probe_timeout: float) -> str:
    raw_text = " ".join((atext or "").strip().split())
    if arc == -1:
        return f"таймаут agy ({probe_timeout:.0f}с)"
    if arc == -2:
        return f"ошибка запуска agy: {raw_text}"
    if raw_text:
        return raw_text[:250]
    if arc != 0:
        return f"rc={arc} (нет вывода)"
    return ""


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


_CF_WORKER_SUFFIXES: tuple[str, ...] = (".workers.dev", ".pages.dev")
_CF_WORKER_DOMAINS: frozenset[str] = frozenset({"workers.dev", "pages.dev"})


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


def _probe_open_liveness_port(
    port: int,
    import_obj: dict[str, Any],
    tm: ProbeTimeouts,
    stop_event: threading.Event | None,
    via_chain: bool,
    *,
    use_geo_precheck: bool = False,
    use_payload_check: bool = True,
    stage2_mode: Stage2Mode = Stage2Mode.AGY,
    geo_cache: IpGeoCheckCache | None = None,
    engine_logs: deque[str] | None = None,
    gemini_api_key: str = "",
) -> ProbeOutcome:
    """Проверяет открытый порт песочницы: generate_204, payload >= 64 КБ, гео и (опционально) geo_precheck."""
    if _is_cancelled(stop_event):
        return ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=via_chain)

    tm = scale_chain_timeouts(tm, via_chain=via_chain)
    t_pf0 = time.perf_counter()
    if not preflight_check(port, timeout=tm.preflight):
        lat_ms = int((time.perf_counter() - t_pf0) * 1000)
        logger.bind(
            stage="liveness",
            via_chain=via_chain,
            latency_ms=lat_ms,
            engine_tail=_format_engine_tail(engine_logs),
        ).debug("Сбой preflight туннеля")
        return ProbeOutcome(
            result=RESULT_DEAD,
            latency_ms=lat_ms,
            note="preflight: туннель не пропускает трафик",
            via_chain=via_chain,
        )
    tunnel_latency_ms = max(1, int((time.perf_counter() - t_pf0) * 1000))

    if use_payload_check:
        if _is_cancelled(stop_event):
            return ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=via_chain)
        pl = payload_check(port, timeout=tm.payload)
        if not pl.ok:
            got_kb = pl.bytes_read // 1024
            need_kb = PAYLOAD_CHECK_MIN_BYTES // 1024
            logger.bind(
                stage="liveness",
                via_chain=via_chain,
                bytes_read=pl.bytes_read,
                detail=pl.detail,
                engine_tail=_format_engine_tail(engine_logs),
            ).debug("Обрыв payload туннеля")
            return ProbeOutcome(
                result=RESULT_DEAD,
                latency_ms=tunnel_latency_ms,
                note=f"preflight: обрыв payload ({got_kb}/{need_kb} КБ: {pl.detail})",
                via_chain=via_chain,
            )

    if _is_cancelled(stop_event):
        return ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=via_chain)

    geo_res = fetch_geo(port, tm.geo)
    ingress_country_code = ""
    ingress_ip = ""
    server_host = extract_host_port(import_obj).host.strip()
    if server_host and geo_res.ip_out and server_host != geo_res.ip_out:
        ingress_geo = resolve_ingress_country(server_host, timeout=2.5)
        ingress_country_code = ingress_geo.country_code
        ingress_ip = ingress_geo.ip

    if use_geo_precheck or stage2_mode == Stage2Mode.API_KEY:
        if (
            stage2_mode in (Stage2Mode.TOKENLESS, Stage2Mode.API_KEY)
            and _is_cloudflare_worker_proxy(import_obj, geo_res.org)
        ):
            logger.bind(
                stage=stage2_mode.value,
                ip_out=geo_res.ip_out,
                org=geo_res.org,
                via_chain=via_chain,
            ).debug("Пропуск AGY-OK для Cloudflare Workers/Pages")
            return ProbeOutcome(
                result=RESULT_ALIVE,
                note="туннель жив (нестабильный egress Cloudflare Workers/Pages)",
                latency_ms=tunnel_latency_ms,
                country=geo_res.country,
                ip_out=geo_res.ip_out,
                country_code=geo_res.country_code,
                city=geo_res.city,
                org=geo_res.org,
                ingress_country_code=ingress_country_code,
                ingress_ip=ingress_ip,
                via_chain=via_chain,
            )

        if stage2_mode == Stage2Mode.API_KEY:
            if geo_cache is not None and geo_res.ip_out:
                pre = geo_cache.get_or_probe(
                    geo_res.ip_out,
                    lambda: api_key_geo_check(port, gemini_api_key, tm.geo_precheck),
                )
            else:
                pre = api_key_geo_check(port, gemini_api_key, tm.geo_precheck)
        elif geo_cache is not None and geo_res.ip_out:
            pre = geo_cache.get_or_probe(
                geo_res.ip_out,
                lambda: geo_precheck(port, tm.geo_precheck),
            )
        else:
            pre = geo_precheck(port, tm.geo_precheck)

        if pre.status == GeminiGeoStatus.BLOCKED or pre.blocked:
            block_tag = "api-key" if stage2_mode == Stage2Mode.API_KEY else "быстрый precheck"
            logger.bind(
                stage=stage2_mode.value if stage2_mode == Stage2Mode.API_KEY else "geo_precheck",
                ip_out=geo_res.ip_out,
                region=pre.region,
                reason=pre.reason,
                via_chain=via_chain,
            ).debug("Геоблок Gemini на precheck")
            return ProbeOutcome(
                result=RESULT_BLOCK,
                note=f"геоблок ({block_tag}: {pre.reason})",
                latency_ms=tunnel_latency_ms,
                country=geo_res.country,
                ip_out=geo_res.ip_out,
                country_code=geo_res.country_code,
                city=geo_res.city,
                org=geo_res.org,
                web_status=WEB_STATUS_BLOCKED,
                ingress_country_code=ingress_country_code,
                ingress_ip=ingress_ip,
                via_chain=via_chain,
            )

        if stage2_mode in (Stage2Mode.TOKENLESS, Stage2Mode.API_KEY):
            logger.bind(
                stage=stage2_mode.value,
                ip_out=geo_res.ip_out,
                region=pre.region,
                status=pre.status.value,
                via_chain=via_chain,
            ).debug("Результат Stage 2 проверки")
            if pre.status == GeminiGeoStatus.ALLOWED:
                if stage2_mode == Stage2Mode.API_KEY:
                    ok_label = geo_res.country_code or "OK"
                    ok_note = f"gemini-api ({ok_label}) [chain]" if via_chain else f"gemini-api ({ok_label})"
                else:
                    ok_note = (
                        f"gemini-utls ({pre.region}) [chain]"
                        if via_chain
                        else f"gemini-utls ({pre.region})"
                    )
                return ProbeOutcome(
                    result=RESULT_OK,
                    note=ok_note,
                    latency_ms=tunnel_latency_ms,
                    country=geo_res.country,
                    ip_out=geo_res.ip_out,
                    country_code=geo_res.country_code,
                    city=geo_res.city,
                    org=geo_res.org,
                    ingress_country_code=ingress_country_code,
                    ingress_ip=ingress_ip,
                    via_chain=via_chain,
                )
            if pre.status == GeminiGeoStatus.CAPTCHA:
                return ProbeOutcome(
                    result=RESULT_ALIVE,
                    note="туннель жив (gemini captcha)",
                    latency_ms=tunnel_latency_ms,
                    country=geo_res.country,
                    ip_out=geo_res.ip_out,
                    country_code=geo_res.country_code,
                    city=geo_res.city,
                    org=geo_res.org,
                    web_status=WEB_STATUS_CAPTCHA,
                    ingress_country_code=ingress_country_code,
                    ingress_ip=ingress_ip,
                    via_chain=via_chain,
                )
            return ProbeOutcome(
                result=RESULT_ALIVE,
                note=f"туннель жив ({pre.reason})",
                latency_ms=tunnel_latency_ms,
                country=geo_res.country,
                ip_out=geo_res.ip_out,
                country_code=geo_res.country_code,
                city=geo_res.city,
                org=geo_res.org,
                ingress_country_code=ingress_country_code,
                ingress_ip=ingress_ip,
                via_chain=via_chain,
            )

    note = "жив через цепочку [chain]" if via_chain else "туннель жив (gstatic 204)"
    return ProbeOutcome(
        result=RESULT_ALIVE,
        note=note,
        latency_ms=tunnel_latency_ms,
        country=geo_res.country,
        ip_out=geo_res.ip_out,
        country_code=geo_res.country_code,
        city=geo_res.city,
        org=geo_res.org,
        ingress_country_code=ingress_country_code,
        ingress_ip=ingress_ip,
        via_chain=via_chain,
    )


def run_liveness_probe(
    engine_bin: str,
    is_xray: bool,
    import_obj: dict[str, Any],
    port: int,
    timeouts: ProbeTimeouts | dict[str, float] | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
    extra_outbounds: list[dict[str, Any]] | None = None,
    chain_port: int | None = None,
    use_payload_check: bool = True,
    use_geo_precheck: bool = False,
    stage2_mode: Stage2Mode = Stage2Mode.AGY,
    geo_cache: IpGeoCheckCache | None = None,
    gemini_api_key: str = "",
) -> ProbeOutcome:
    """Stage 1 / Stage 3a: проверяет одиночный туннель по LIVENESS_URL, payload >= 64 КБ и гео."""
    via_chain = chain_port is not None
    if _is_cancelled(stop_event):
        return ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=via_chain)

    tm = _normalize_timeouts(timeouts)
    eng_logs: deque[str] = deque(maxlen=30)
    with sandbox_engine(
        engine_bin=engine_bin,
        is_xray=is_xray,
        import_obj=import_obj,
        port=port,
        start_timeout=tm.start,
        stop_event=stop_event,
        registry=registry,
        extra_outbounds=extra_outbounds,
        chain_port=chain_port,
        log_buffer=eng_logs,
    ) as sandbox_state:
        started, err_note = sandbox_state
        if not started:
            return ProbeOutcome(result=RESULT_DEAD, note=err_note, via_chain=via_chain)
        return _probe_open_liveness_port(
            port,
            import_obj,
            tm,
            stop_event,
            via_chain,
            use_geo_precheck=use_geo_precheck,
            use_payload_check=use_payload_check,
            stage2_mode=stage2_mode,
            geo_cache=geo_cache,
            engine_logs=eng_logs,
            gemini_api_key=gemini_api_key,
        )


def run_liveness_batch(
    engine_bin: str,
    is_xray: bool,
    import_objs: list[dict[str, Any]],
    timeouts: ProbeTimeouts | dict[str, float] | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
    chain_port: int | None = None,
    max_workers: int = 64,
    use_geo_precheck: bool = False,
    use_payload_check: bool = True,
    stage2_mode: Stage2Mode = Stage2Mode.AGY,
    geo_cache: IpGeoCheckCache | None = None,
    gemini_api_key: str = "",
    max_per_host: int = 2,
) -> list[ProbeOutcome]:
    """Пакетно проверяет пачку профилей в одном процессе sing-box/Xray с предвалидацией и автобисекцией."""
    if not import_objs:
        return []
    via_chain = chain_port is not None
    if _is_cancelled(stop_event):
        return [
            ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=via_chain)
            for _ in import_objs
        ]

    outcomes: list[ProbeOutcome] = [
        ProbeOutcome(result=RESULT_DEAD, via_chain=via_chain) for _ in import_objs
    ]
    valid_indices: list[int] = []
    valid_objs: list[dict[str, Any]] = []
    for idx, obj in enumerate(import_objs):
        if cfg_err := validate_outbound_config(obj, is_xray=is_xray):
            logger.bind(stage="liveness", reason=cfg_err, via_chain=via_chain).debug(
                "Профиль отклонён предвалидацией"
            )
            outcomes[idx] = ProbeOutcome(
                result=RESULT_DEAD,
                note=f"движок не поднял порт: {cfg_err}",
                via_chain=via_chain,
            )
        else:
            valid_indices.append(idx)
            valid_objs.append(obj)

    if not valid_objs:
        return outcomes

    tm = _normalize_timeouts(timeouts)
    batch_items: list[BatchSandboxItem] = []
    extra_outbounds: list[dict[str, Any]] | None = None
    for obj in valid_objs:
        if chain_port is not None:
            chained = apply_chain_detour(obj, is_xray=is_xray, chain_port=chain_port)
            target_obj = chained.outbound
            if extra_outbounds is None:
                extra_outbounds = list(chained.extra_outbounds)
        else:
            target_obj = obj
        batch_items.append(BatchSandboxItem(port=alloc_port(), outbound=target_obj))

    if is_xray:
        cfg = build_xray_batch_config(batch_items, extra_outbounds=extra_outbounds)
        cmd = [engine_bin, "run", "-c", "stdin:"]
    else:
        cfg = build_singbox_batch_config(batch_items, extra_outbounds=extra_outbounds)
        cmd = [engine_bin, "run", "-c", "stdin"]

    cfg_bytes = json.dumps(cfg, ensure_ascii=False).encode("utf-8")
    log_buffer: deque[str] = deque(maxlen=30)
    drain_thread: threading.Thread | None = None
    proc: subprocess.Popen[bytes] | None = None
    started = False
    err_note = ""

    try:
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
                    args=(proc.stdout, log_buffer),
                    daemon=True,
                )
                drain_thread.start()
            if registry is not None:
                registry.register(proc)

            first_item, *_ = batch_items
            if wait_port(first_item.port, proc, tm.start, stop_event=stop_event):
                started = True
            elif _is_cancelled(stop_event):
                err_note = "проверка отменена"
            else:
                raw_log = "\n".join(log_buffer).strip()
                err_note = f"движок не поднял порт: {raw_log[:200]}"
        except OSError as exc:
            err_note = f"движок не запустился: {exc}"

        if started:
            workers = max(1, len(batch_items), min(max_workers, len(batch_items)))
            host_semaphores: dict[str, threading.Semaphore] = {}

            def _probe_batch_item(
                item_port: int,
                orig_obj: dict[str, Any],
                host_sem: threading.Semaphore | None,
            ) -> ProbeOutcome:
                with host_sem if host_sem is not None else contextlib.nullcontext():
                    return _probe_open_liveness_port(
                        item_port,
                        orig_obj,
                        tm,
                        stop_event,
                        via_chain,
                        use_geo_precheck=use_geo_precheck,
                        use_payload_check=use_payload_check,
                        stage2_mode=stage2_mode,
                        geo_cache=geo_cache,
                        engine_logs=log_buffer,
                        gemini_api_key=gemini_api_key,
                    )

            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                fut_to_orig_idx: dict[concurrent.futures.Future[ProbeOutcome], int] = {}
                for orig_idx, item, orig_obj in zip(valid_indices, batch_items, valid_objs, strict=True):
                    host_key = extract_host_port(orig_obj).host.strip().lower()
                    host_sem: threading.Semaphore | None = None
                    if max_per_host > 0 and host_key:
                        host_sem = host_semaphores.get(host_key)
                        if host_sem is None:
                            host_sem = threading.Semaphore(max_per_host)
                            host_semaphores[host_key] = host_sem
                    fut = ex.submit(_probe_batch_item, item.port, orig_obj, host_sem)
                    fut_to_orig_idx[fut] = orig_idx
                for fut in concurrent.futures.as_completed(fut_to_orig_idx):
                    orig_idx = fut_to_orig_idx[fut]
                    try:
                        outcomes[orig_idx] = fut.result()
                    except Exception as exc:
                        outcomes[orig_idx] = ProbeOutcome(
                            result=RESULT_DEAD,
                            note=f"ошибка: {exc}",
                            via_chain=via_chain,
                        )
            return outcomes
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

    if _is_cancelled(stop_event) or len(valid_objs) == 1:
        for orig_idx in valid_indices:
            outcomes[orig_idx] = ProbeOutcome(result=RESULT_DEAD, note=err_note, via_chain=via_chain)
        return outcomes

    logger.bind(
        stage="liveness",
        batch_size=len(valid_objs),
        via_chain=via_chain,
        error=err_note,
    ).debug("Сбой старта пачки, запуск бисекции")
    mid = len(valid_objs) // 2
    left_res = run_liveness_batch(
        engine_bin=engine_bin,
        is_xray=is_xray,
        import_objs=valid_objs[:mid],
        timeouts=tm,
        stop_event=stop_event,
        registry=registry,
        chain_port=chain_port,
        max_workers=max_workers,
        use_geo_precheck=use_geo_precheck,
        use_payload_check=use_payload_check,
        stage2_mode=stage2_mode,
        geo_cache=geo_cache,
        gemini_api_key=gemini_api_key,
        max_per_host=max_per_host,
    )
    right_res = run_liveness_batch(
        engine_bin=engine_bin,
        is_xray=is_xray,
        import_objs=valid_objs[mid:],
        timeouts=tm,
        stop_event=stop_event,
        registry=registry,
        chain_port=chain_port,
        max_workers=max_workers,
        use_geo_precheck=use_geo_precheck,
        use_payload_check=use_payload_check,
        stage2_mode=stage2_mode,
        geo_cache=geo_cache,
        gemini_api_key=gemini_api_key,
        max_per_host=max_per_host,
    )
    for orig_idx, sub_out in zip(valid_indices, left_res + right_res, strict=True):
        outcomes[orig_idx] = sub_out
    return outcomes


def _probe_agy_on_open_port(
    port: int,
    base_outcome: ProbeOutcome,
    tm: ProbeTimeouts,
    resolved_agy_bin: str,
    print_timeout: str,
    agy_model: str | None,
    agy_semaphore: threading.Semaphore | None,
    circuit_breaker: QuotaCircuitBreaker | None,
    stop_event: threading.Event | None,
    registry: ProcessRegistry | None,
    use_geo_precheck: bool,
    check_web: bool,
    geo_cache: IpGeoCheckCache | None = None,
) -> ProbeOutcome:
    tm = scale_chain_timeouts(tm, via_chain=base_outcome.via_chain)
    if use_geo_precheck:
        if geo_cache is not None and base_outcome.ip_out:
            pre = geo_cache.get_or_probe(
                base_outcome.ip_out,
                lambda: geo_precheck(port, tm.geo_precheck),
            )
        else:
            pre = geo_precheck(port, tm.geo_precheck)
        if pre.status == GeminiGeoStatus.BLOCKED or pre.blocked:
            return ProbeOutcome(
                result=RESULT_BLOCK,
                note=f"геоблок (быстрый precheck: {pre.reason})",
                latency_ms=base_outcome.latency_ms,
                country=base_outcome.country,
                ip_out=base_outcome.ip_out,
                country_code=base_outcome.country_code,
                city=base_outcome.city,
                org=base_outcome.org,
                web_status=WEB_STATUS_BLOCKED,
                ingress_country_code=base_outcome.ingress_country_code,
                ingress_ip=base_outcome.ingress_ip,
                via_chain=base_outcome.via_chain,
            )

    if circuit_breaker is not None and circuit_breaker.is_tripped:
        return ProbeOutcome(
            result=RESULT_ALIVE,
            note="пропущено (квота agy исчерпана)",
            latency_ms=base_outcome.latency_ms,
            country=base_outcome.country,
            ip_out=base_outcome.ip_out,
            country_code=base_outcome.country_code,
            city=base_outcome.city,
            org=base_outcome.org,
            ingress_country_code=base_outcome.ingress_country_code,
            ingress_ip=base_outcome.ingress_ip,
            via_chain=base_outcome.via_chain,
        )

    try:
        if agy_semaphore is not None:
            with agy_semaphore:
                cli_res = agy_probe(
                    port,
                    resolved_agy_bin,
                    print_timeout,
                    tm.probe,
                    model=agy_model,
                    stop_event=stop_event,
                    registry=registry,
                )
        else:
            cli_res = agy_probe(
                port,
                resolved_agy_bin,
                print_timeout,
                tm.probe,
                model=agy_model,
                stop_event=stop_event,
                registry=registry,
            )
    except Exception as e:
        logger.bind(stage="agy", ip_out=base_outcome.ip_out, error=str(e)).warning("Ошибка запуска agy")
        return ProbeOutcome(
            result=RESULT_ALIVE,
            note=f"agy: {e}"[:160],
            latency_ms=base_outcome.latency_ms,
            country=base_outcome.country,
            ip_out=base_outcome.ip_out,
            country_code=base_outcome.country_code,
            city=base_outcome.city,
            org=base_outcome.org,
            ingress_country_code=base_outcome.ingress_country_code,
            ingress_ip=base_outcome.ingress_ip,
            via_chain=base_outcome.via_chain,
        )

    if _is_cancelled(stop_event):
        return ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=base_outcome.via_chain)

    quota_info = parse_quota_info(cli_res.output or "")
    if quota_info.is_exhausted:
        if circuit_breaker is not None:
            circuit_breaker.trip(quota_info.clean_note)
        result: str = RESULT_ALIVE
        note = quota_info.clean_note
        logger.bind(stage="agy", reset_after=quota_info.reset_after).warning("Исчерпана квота agy")
    else:
        classified = classify_agy(cli_res.output or "", cli_res.returncode)
        result = classified if classified in (RESULT_OK, RESULT_BLOCK) else RESULT_ALIVE
        note = _format_agy_note(cli_res.output or "", cli_res.returncode, tm.probe)
        logger.bind(
            stage="agy",
            result=result,
            ip_out=base_outcome.ip_out,
            via_chain=base_outcome.via_chain,
            note=note,
        ).debug("Результат agy-проверки")

    web_status = ""
    if check_web and result == RESULT_OK:
        w_res = web_probe(port, tm.web_check)
        web_status = w_res.status
        if web_status == WEB_STATUS_CAPTCHA:
            note = f"{note} [captcha]".strip() if note else "captcha (google.com/sorry)"

    return ProbeOutcome(
        result=result,
        note=note,
        latency_ms=base_outcome.latency_ms,
        country=base_outcome.country,
        ip_out=base_outcome.ip_out,
        country_code=base_outcome.country_code,
        city=base_outcome.city,
        org=base_outcome.org,
        web_status=web_status,
        ingress_country_code=base_outcome.ingress_country_code,
        ingress_ip=base_outcome.ingress_ip,
        via_chain=base_outcome.via_chain,
    )


def run_agy_probe(
    engine_bin: str,
    is_xray: bool,
    import_obj: dict[str, Any],
    port: int,
    base_outcome: ProbeOutcome | None = None,
    timeouts: ProbeTimeouts | dict[str, float] | None = None,
    agy_bin: str | None = None,
    print_timeout: str = AGY_PRINT_TIMEOUT_DEFAULT,
    agy_model: str | None = None,
    agy_semaphore: threading.Semaphore | None = None,
    circuit_breaker: QuotaCircuitBreaker | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
    use_geo_precheck: bool = True,
    check_web: bool = False,
    extra_outbounds: list[dict[str, Any]] | None = None,
    chain_port: int | None = None,
    geo_cache: IpGeoCheckCache | None = None,
) -> ProbeOutcome:
    """Stage 2 / Stage 3c: проверяет живой прокси-сервер на доступность Gemini API (agy)."""
    via_chain = chain_port is not None or (base_outcome.via_chain if base_outcome else False)
    base = base_outcome or ProbeOutcome(result=RESULT_ALIVE, via_chain=via_chain)
    if _is_cancelled(stop_event):
        return ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=via_chain)

    tm = _normalize_timeouts(timeouts)
    resolved_agy_bin = agy_bin or get_default_agy_bin()
    with sandbox_engine(
        engine_bin=engine_bin,
        is_xray=is_xray,
        import_obj=import_obj,
        port=port,
        start_timeout=tm.start,
        stop_event=stop_event,
        registry=registry,
        extra_outbounds=extra_outbounds,
        chain_port=chain_port,
    ) as sandbox_state:
        started, err_note = sandbox_state
        if not started:
            return ProbeOutcome(
                result=RESULT_ALIVE,
                note=err_note,
                latency_ms=base.latency_ms,
                country=base.country,
                ip_out=base.ip_out,
                country_code=base.country_code,
                city=base.city,
                org=base.org,
                ingress_country_code=base.ingress_country_code,
                ingress_ip=base.ingress_ip,
                via_chain=via_chain,
            )

        return _probe_agy_on_open_port(
            port=port,
            base_outcome=base,
            tm=tm,
            resolved_agy_bin=resolved_agy_bin,
            print_timeout=print_timeout,
            agy_model=agy_model,
            agy_semaphore=agy_semaphore,
            circuit_breaker=circuit_breaker,
            stop_event=stop_event,
            registry=registry,
            use_geo_precheck=use_geo_precheck,
            check_web=check_web,
            geo_cache=geo_cache,
        )


def run_probe(
    engine_bin: str,
    is_xray: bool,
    import_obj: dict[str, Any],
    port: int,
    timeouts: ProbeTimeouts | dict[str, float] | None = None,
    agy_bin: str | None = None,
    print_timeout: str = AGY_PRINT_TIMEOUT_DEFAULT,
    agy_model: str | None = None,
    agy_semaphore: threading.Semaphore | None = None,
    circuit_breaker: QuotaCircuitBreaker | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
    use_geo_precheck: bool = True,
    check_web: bool = False,
    extra_outbounds: list[dict[str, Any]] | None = None,
    chain_port: int | None = None,
    use_payload_check: bool = True,
) -> ProbeOutcome:
    """Выполняет комбинированную проверку (Liveness + AGY) в рамках одного запуска песочницы."""
    via_chain = chain_port is not None
    if _is_cancelled(stop_event):
        return ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=via_chain)

    tm = _normalize_timeouts(timeouts)
    resolved_agy_bin = agy_bin or get_default_agy_bin()
    eng_logs: deque[str] = deque(maxlen=30)
    with sandbox_engine(
        engine_bin=engine_bin,
        is_xray=is_xray,
        import_obj=import_obj,
        port=port,
        start_timeout=tm.start,
        stop_event=stop_event,
        registry=registry,
        extra_outbounds=extra_outbounds,
        chain_port=chain_port,
        log_buffer=eng_logs,
    ) as sandbox_state:
        started, err_note = sandbox_state
        if not started:
            return ProbeOutcome(result=RESULT_DEAD, note=err_note, via_chain=via_chain)

        base = _probe_open_liveness_port(
            port,
            import_obj,
            tm,
            stop_event,
            via_chain,
            use_payload_check=use_payload_check,
            engine_logs=eng_logs,
        )
        if base.result != RESULT_ALIVE:
            return base
        return _probe_agy_on_open_port(
            port=port,
            base_outcome=base,
            tm=tm,
            resolved_agy_bin=resolved_agy_bin,
            print_timeout=print_timeout,
            agy_model=agy_model,
            agy_semaphore=agy_semaphore,
            circuit_breaker=circuit_breaker,
            stop_event=stop_event,
            registry=registry,
            use_geo_precheck=use_geo_precheck,
            check_web=check_web,
        )
