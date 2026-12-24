"""Google geo-проверки (gemini.google.com, policies.google.com, models.list) и кэш по IP."""

from __future__ import annotations

import contextlib
import json
import re
import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

from curl_cffi import requests as cffi_requests

from .models import (
    BANNED_GEMINI_ALPHA3,
    GEMINI_APP_URL,
    GEMINI_MODELS_LIST_URL,
    GEMINI_POLICIES_URL,
    GeminiGeoStatus,
    GeoCheckResult,
    HttpTunnelResponse,
)

_RE_GEMINI_REGION = re.compile(r',2,1,200,"([A-Z]{3})"')
_RE_POLICIES_REGION = re.compile(r'\d,\d,200,"([A-Z]{3})"')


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
    """Потокобезопасный SingleFlight-кэш geo-проверок по ключу (ip_out / namespace:ip_out)."""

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


def parse_policies_terms_response(
    status_code: int,
    final_url: str,
    body: str,
    error: str = "",
) -> GeoCheckResult:
    """Разбирает ответ https://policies.google.com/terms?hl=en-US по внутреннему региону Google."""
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

    if match := _RE_POLICIES_REGION.search(body):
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

    if status_code == 403:
        return GeoCheckResult(
            blocked=True,
            reason="403 Forbidden",
            status=GeminiGeoStatus.BLOCKED,
        )

    return GeoCheckResult(
        blocked=False,
        reason=f"policies регион не определён (http {status_code})",
        status=GeminiGeoStatus.INDETERMINATE,
    )


def fetch_policies_chrome_utls(port: int, timeout: float = 8.0) -> HttpTunnelResponse:
    """Выполняет запрос к policies.google.com/terms без Cookie с Chrome TLS через прокси-туннель."""
    proxy_url = f"http://127.0.0.1:{port}"
    try:
        resp = cffi_requests.get(
            GEMINI_POLICIES_URL,
            impersonate="chrome",
            headers={"Accept-Language": "en-US,en;q=0.9"},
            proxies={"http": proxy_url, "https": proxy_url},
            timeout=timeout,
            allow_redirects=True,
        )
        resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
        return HttpTunnelResponse(
            status_code=int(resp.status_code),
            body=str(resp.text or ""),
            headers=resp_headers,
            final_url=str(resp.url or GEMINI_POLICIES_URL),
        )
    except (cffi_requests.RequestsError, OSError, ValueError) as exc:
        return HttpTunnelResponse(status_code=0, body="", headers={}, error=str(exc))


def policies_geo_check(port: int, timeout: float = 8.0) -> GeoCheckResult:
    """Проверяет внутренний регион Google через policies.google.com/terms?hl=en-US (без Cookie)."""
    resp = fetch_policies_chrome_utls(port, timeout=timeout)
    return parse_policies_terms_response(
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


__all__ = [
    "_RE_GEMINI_REGION",
    "_RE_POLICIES_REGION",
    "IpGeoCheckCache",
    "api_key_geo_check",
    "fetch_gemini_chrome_utls",
    "fetch_gemini_models_chrome_utls",
    "fetch_policies_chrome_utls",
    "geo_precheck",
    "parse_gemini_app_response",
    "parse_gemini_models_response",
    "parse_policies_terms_response",
    "policies_geo_check",
]
