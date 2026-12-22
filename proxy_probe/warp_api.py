"""Регистрация Cloudflare WARP и bootstrap через живые прокси (вынесено из warp.py)."""

from __future__ import annotations

import base64
import dataclasses
import datetime
import json
import operator
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import threading

from loguru import logger

from .cache import ResultCache, default_cache_path, server_from_cache_entry
from .engines import alloc_port, project_root
from .models import (
    ALIVE_CHAIN_FILENAME,
    ALIVE_DIRECT_FILENAME,
    OK_CHAIN_FILENAME,
    OK_DIRECT_FILENAME,
    RESULT_ALIVE,
    RESULT_OK,
    EngineBinaries,
    EngineType,
    ProbeTimeouts,
    Server,
)
from .parsers import parse_subscription
from .prober import ProcessRegistry, run_liveness_batch, sandbox_engine

WARP_API_URL = "https://api.cloudflareclient.com/v0a2158/reg"


WARP_DEFAULT_PEER_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="  # pragma: allowlist secret


@dataclasses.dataclass(frozen=True, slots=True)
class WarpKeyPair:
    private_key: str
    public_key: str


@dataclasses.dataclass(frozen=True, slots=True)
class WarpAccount:
    account_id: str
    private_key: str
    ipv4: str
    peer_public_key: str
    reserved: tuple[int, ...]
    assigned_endpoint_host: str = ""
    assigned_ports: tuple[int, ...] = ()


def _warp_headers(token: str = "") -> dict[str, str]:
    headers = {
        "Content-Type": "application/json; charset=UTF-8",
        "User-Agent": "okhttp/3.12.1",
        "CF-Client-Version": "a-6.10-2158",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _http_json(
    url: str,
    payload: dict[str, Any],
    *,
    method: str,
    headers: dict[str, str],
    opener: urllib.request.OpenerDirector,
    timeout: float,
) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method=method,
    )
    with opener.open(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        if not isinstance(data, dict):
            raise TypeError("Некорректный JSON-ответ Cloudflare WARP API")
        return data


def _extract_reserved(client_id_b64: str) -> tuple[int, ...]:
    if not client_id_b64:
        return ()
    try:
        raw = base64.b64decode(client_id_b64)
        return tuple(raw[:3]) if len(raw) >= 3 else ()
    except Exception:
        return ()


def _build_opener(proxy_url: str | None) -> urllib.request.OpenerDirector:
    if proxy_url == "":
        # Явно без прокси (прямое подключение)
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    if proxy_url is None:
        # Использовать системный/env прокси (HTTP_PROXY / HTTPS_PROXY)
        return urllib.request.build_opener()
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))


def register_warp_account(
    keypair: WarpKeyPair,
    *,
    proxy_url: str = "",
    timeout: float = 12.0,
    max_attempts: int = 2,
) -> WarpAccount:
    """Регистрирует бесплатный WARP-аккаунт и активирует warp_enabled=True (обязательно)."""
    if proxy_url:
        candidates: list[str | None] = [proxy_url]
    elif urllib.request.getproxies():
        candidates = [None, ""]
    else:
        candidates = [""]
    last_exc: Exception | None = None

    def _register_once(opener: urllib.request.OpenerDirector) -> WarpAccount:
        tos = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        reg = _http_json(
            WARP_API_URL,
            {
                "key": keypair.public_key,
                "install_id": "",
                "fcm_token": "",
                "tos": tos,
                "model": "Android",
                "serial_number": "",
                "locale": "en_US",
            },
            method="POST",
            headers=_warp_headers(),
            opener=opener,
            timeout=timeout,
        )
        reg_id = str(reg.get("id") or "")
        token = str(reg.get("token") or "")
        if not reg_id or not token:
            raise RuntimeError("WARP API не вернул id/token устройства")

        if not reg.get("warp_enabled"):
            patched = _http_json(
                f"{WARP_API_URL}/{reg_id}",
                {"warp_enabled": True},
                method="PATCH",
                headers=_warp_headers(token),
                opener=opener,
                timeout=timeout,
            )
            reg.update(patched)

        cfg_node = reg.get("config") or {}
        iface_addrs = (cfg_node.get("interface") or {}).get("addresses") or {}
        v4 = str(iface_addrs.get("v4") or "172.16.0.2")
        reserved = _extract_reserved(str(cfg_node.get("client_id") or ""))
        peers_raw = cfg_node.get("peers") or [{}]
        first_peer, *_ = peers_raw
        peer_pub = str(first_peer.get("public_key") or WARP_DEFAULT_PEER_PUBKEY)
        ep = first_peer.get("endpoint") or {}
        assigned_v4 = next(iter(str(ep.get("v4") or "").split(":", 1)), "").strip()
        raw_ports = ep.get("ports") or []
        assigned_ports = tuple(int(p) for p in raw_ports if isinstance(p, int) and 0 < p <= 65535)
        return WarpAccount(
            account_id=reg_id,
            private_key=keypair.private_key,
            ipv4=v4,
            peer_public_key=peer_pub,
            reserved=reserved,
            assigned_endpoint_host=assigned_v4,
            assigned_ports=assigned_ports,
        )

    for candidate in candidates:
        opener = _build_opener(candidate)
        for _ in range(max(1, max_attempts)):
            try:
                return _register_once(opener)
            except (urllib.error.URLError, OSError, TimeoutError, ValueError, TypeError, RuntimeError) as exc:
                last_exc = exc

    raise RuntimeError(f"Не удалось зарегистрировать WARP в Cloudflare API: {last_exc}")


def _collect_bootstrap_outbounds(
    cache_path: Path | None = None,
    out_dir: Path | None = None,
    limit: int = 128,
) -> list[tuple[bool, dict[str, Any]]]:
    """Собирает кандидаты прокси (non-WireGuard) из proxy-ok.txt, proxy-alive.txt и results.json."""
    collected: list[tuple[bool, dict[str, Any]]] = []
    seen_json: set[str] = set()

    def _push(is_xray: bool, ob: dict[str, Any]) -> None:
        if len(collected) >= limit:
            return
        ptype = str(ob.get("type") or ob.get("protocol") or "").strip().lower()
        if ptype == "wireguard":
            return
        sig = json.dumps(ob, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if sig in seen_json:
            return
        seen_json.add(sig)
        collected.append((is_xray, ob))

    env_data_dir = os.environ.get("PROXY_PROBE_DATA_DIR")
    default_dir = Path(env_data_dir).resolve() if env_data_dir else project_root() / "data"
    search_dirs: list[Path] = []
    for d in (out_dir, Path.cwd(), default_dir):
        if d is not None and d not in search_dirs:
            search_dirs.append(d)
    for base_dir in search_dirs:
        for fname in (
            OK_DIRECT_FILENAME,
            ALIVE_DIRECT_FILENAME,
            OK_CHAIN_FILENAME,
            ALIVE_CHAIN_FILENAME,
        ):
            fpath = base_dir / fname
            if not fpath.is_file():
                continue
            try:
                for entry in parse_subscription(fpath.read_bytes()):
                    _push(entry.engine == EngineType.XRAY, entry.outbound)
            except OSError:
                continue

    cpath = cache_path or default_cache_path()
    if cpath.is_file() and len(collected) < limit:
        cache = ResultCache.from_file(path=cpath)
        cached_srvs: list[Server] = []
        for cache_rec in cache.entries.values():
            res = str(cache_rec.get("result") or "")
            if res not in (RESULT_OK, RESULT_ALIVE):
                continue
            srv = server_from_cache_entry(cache_rec)
            if srv is not None:
                cached_srvs.append(srv)
        cached_srvs.sort(
            key=lambda s: (s.result == RESULT_OK, s.latency_ms > 0, s.export_rank),
            reverse=True,
        )
        for srv in cached_srvs:
            _push(srv.engine == EngineType.XRAY, srv.import_obj)

    return collected


def _find_live_bootstrap_proxies(
    bins: EngineBinaries,
    *,
    cache_path: Path | None = None,
    out_dir: Path | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
    limit: int = 5,
) -> list[tuple[bool, dict[str, Any]]]:
    """Пакетно находит реально живые сейчас прокси для обхода блокировки Cloudflare API."""
    raw = _collect_bootstrap_outbounds(cache_path=cache_path, out_dir=out_dir)
    if not raw:
        return []

    sb_obs = [ob for is_xr, ob in raw if not is_xr][:64]
    xr_obs = [ob for is_xr, ob in raw if is_xr][:64]
    live: list[tuple[int, bool, dict[str, Any]]] = []
    timeouts = ProbeTimeouts(preflight=3.0)

    for is_xr, obs in ((True, xr_obs), (False, sb_obs)):
        if not obs:
            continue
        engine_bin = str(bins.xray if is_xr else bins.singbox)
        outcomes = run_liveness_batch(
            engine_bin,
            is_xr,
            obs,
            timeouts=timeouts,
            stop_event=stop_event,
            registry=registry,
            use_geo_precheck=False,
        )
        for ob, outcome in zip(obs, outcomes, strict=True):
            if outcome.result in (RESULT_ALIVE, RESULT_OK):
                lat = outcome.latency_ms if outcome.latency_ms > 0 else 9999
                live.append((lat, is_xr, ob))

    live.sort(key=operator.itemgetter(0))
    return [(is_xr, ob) for _, is_xr, ob in live[:limit]]


def register_warp_with_fallback(
    keypair: WarpKeyPair,
    bins: EngineBinaries,
    *,
    proxy_url: str = "",
    cache_path: Path | None = None,
    out_dir: Path | None = None,
    timeout: float = 12.0,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
) -> WarpAccount:
    """Регистрирует WARP с фоллбэком через живые прокси из пулов при блокировке Cloudflare API."""
    try:
        return register_warp_account(
            keypair,
            proxy_url=proxy_url,
            timeout=timeout if proxy_url else min(6.0, timeout),
            max_attempts=2 if proxy_url else 1,
        )
    except RuntimeError as first_err:
        if proxy_url:
            raise
        logger.bind(stage="warp", error=str(first_err)).warning(
            "Прямой доступ к Cloudflare API недоступен, поиск живого прокси в локальных пулах"
        )
        live_proxies = _find_live_bootstrap_proxies(
            bins,
            cache_path=cache_path,
            out_dir=out_dir,
            stop_event=stop_event,
            registry=registry,
        )
        if not live_proxies:
            raise RuntimeError(
                f"{first_err}. Нет рабочих прокси в proxy-ok.txt/proxy-alive.txt/results.json — "
                "включите прокси (127.0.0.1:2080) или сначала прогоните проверку пула."
            ) from first_err

        for is_xray, ob in live_proxies:
            engine_bin = str(bins.xray if is_xray else bins.singbox)
            port = alloc_port()
            with sandbox_engine(
                engine_bin=engine_bin,
                is_xray=is_xray,
                import_obj=ob,
                port=port,
                start_timeout=3.0,
                stop_event=stop_event,
                registry=registry,
            ) as sandbox_state:
                started, _ = sandbox_state
                if not started:
                    continue
                try:
                    return register_warp_account(
                        keypair,
                        proxy_url=f"http://127.0.0.1:{port}",
                        timeout=timeout,
                        max_attempts=2,
                    )
                except RuntimeError:
                    continue
        raise RuntimeError(
            f"{first_err}. Живые прокси из пула не смогли зарегистрировать WARP в Cloudflare API."
        ) from first_err
