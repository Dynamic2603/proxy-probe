"""HTTP/TLS-пробы, гео-проверки и кэш по выходному IP (вынесено из prober.py)."""

from __future__ import annotations

import concurrent.futures
import contextlib
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

from curl_cffi import requests as cffi_requests

from .ip_lookup import IpLookupError, lookup_ip_info
from .models import (
    BANNED_GEMINI_ALPHA3,
    GEMINI_APP_URL,
    GEMINI_MODELS_LIST_URL,
    LIVENESS_URL,
    PAYLOAD_CHECK_MIN_BYTES,
    PAYLOAD_CHECK_URLS,
    RESULT_ALIVE,
    RESULT_OK,
    WEB_CHECK_URL,
    WEB_STATUS_BLOCKED,
    WEB_STATUS_CAPTCHA,
    WEB_STATUS_OK,
    GeminiGeoStatus,
    GeoCheckResult,
    GeoLocation,
    HttpTunnelResponse,
    IngressGeo,
    PayloadCheckResult,
    TcpProbeResult,
    WebProbeResult,
)
from .parsers import USER_AGENT

PREFLIGHT_URL = LIVENESS_URL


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
