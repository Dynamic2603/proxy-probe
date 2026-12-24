"""Stage 1: проверка живых туннелей в песочницах (вынесено из prober.py)."""

from __future__ import annotations

import concurrent.futures
import contextlib
import json
import subprocess
import threading
import time
from collections import deque
from typing import Any

from loguru import logger

from . import prober_sandbox
from .chain import apply_chain_detour
from .engines import (
    alloc_port,
    build_singbox_batch_config,
    build_xray_batch_config,
    clean_proxy_env,
    validate_outbound_config,
)
from .models import (
    PAYLOAD_CHECK_MIN_BYTES,
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    WEB_STATUS_BLOCKED,
    WEB_STATUS_CAPTCHA,
    BatchSandboxItem,
    GeminiGeoStatus,
    ProbeOutcome,
    ProbeTimeouts,
    Stage2Mode,
    extract_outbound_sni,
)
from .parsers import extract_host_port
from .prober_geo import (
    IpGeoCheckCache,
    api_key_geo_check,
    geo_precheck,
    policies_geo_check,
)
from .prober_http import (
    fetch_geo,
    payload_check,
    preflight_check,
    resolve_ingress_country,
)
from .prober_sandbox import (
    ProcessRegistry,
    _drain_output,
    _format_engine_tail,
    _is_cancelled,
    _is_cloudflare_worker_proxy,
    _normalize_timeouts,
    sandbox_engine,
    scale_chain_timeouts,
)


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
        if stage2_mode in (Stage2Mode.TOKENLESS, Stage2Mode.API_KEY) and _is_cloudflare_worker_proxy(
            import_obj, geo_res.org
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

        def _outcome(
            result: str,
            note_text: str,
            web_status: str = "",
        ) -> ProbeOutcome:
            return ProbeOutcome(
                result=result,
                note=note_text,
                latency_ms=tunnel_latency_ms,
                country=geo_res.country,
                ip_out=geo_res.ip_out,
                country_code=geo_res.country_code,
                city=geo_res.city,
                org=geo_res.org,
                web_status=web_status,
                ingress_country_code=ingress_country_code,
                ingress_ip=ingress_ip,
                via_chain=via_chain,
            )

        def _cached_geo_call(cache_key: str, fn: Any) -> Any:
            if geo_cache is not None and geo_res.ip_out:
                return geo_cache.get_or_probe(cache_key, fn)
            return fn()

        web_res = _cached_geo_call(geo_res.ip_out, lambda: geo_precheck(port, tm.geo_precheck))
        if web_res.status == GeminiGeoStatus.BLOCKED or web_res.blocked:
            logger.bind(
                stage="geo_precheck",
                ip_out=geo_res.ip_out,
                region=web_res.region,
                reason=web_res.reason,
                via_chain=via_chain,
            ).debug("Геоблок Gemini на precheck")
            return _outcome(RESULT_BLOCK, f"геоблок (быстрый precheck: {web_res.reason})", WEB_STATUS_BLOCKED)

        pol_res = _cached_geo_call(
            f"policies:{geo_res.ip_out}",
            lambda: policies_geo_check(port, tm.geo_precheck),
        )
        if pol_res.status == GeminiGeoStatus.BLOCKED or pol_res.blocked:
            logger.bind(
                stage="policies_precheck",
                ip_out=geo_res.ip_out,
                region=pol_res.region,
                reason=pol_res.reason,
                via_chain=via_chain,
            ).debug("Геоблок Google на policies")
            return _outcome(RESULT_BLOCK, f"геоблок (policies: {pol_res.reason})", WEB_STATUS_BLOCKED)

        if stage2_mode in (Stage2Mode.TOKENLESS, Stage2Mode.API_KEY):
            if web_res.status == GeminiGeoStatus.CAPTCHA:
                return _outcome(RESULT_ALIVE, "туннель жив (gemini captcha)", WEB_STATUS_CAPTCHA)
            if pol_res.status == GeminiGeoStatus.CAPTCHA:
                return _outcome(RESULT_ALIVE, "туннель жив (policies captcha)", WEB_STATUS_CAPTCHA)
            if web_res.status != GeminiGeoStatus.ALLOWED:
                return _outcome(RESULT_ALIVE, f"туннель жив ({web_res.reason})")
            if pol_res.status != GeminiGeoStatus.ALLOWED:
                return _outcome(RESULT_ALIVE, f"туннель жив (policies: {pol_res.reason})")

            if web_res.region and pol_res.region and web_res.region != pol_res.region:
                region_label = f"{web_res.region}/{pol_res.region}"
            else:
                region_label = web_res.region or pol_res.region or "OK"

            if stage2_mode == Stage2Mode.API_KEY:
                api_res = _cached_geo_call(
                    f"api-key:{geo_res.ip_out}",
                    lambda: api_key_geo_check(port, gemini_api_key, tm.geo_precheck),
                )
                logger.bind(
                    stage=stage2_mode.value,
                    ip_out=geo_res.ip_out,
                    region=region_label,
                    status=api_res.status.value,
                    via_chain=via_chain,
                ).debug("Результат Stage 2 проверки")
                if api_res.status == GeminiGeoStatus.BLOCKED or api_res.blocked:
                    return _outcome(RESULT_BLOCK, f"геоблок (api-key: {api_res.reason})", WEB_STATUS_BLOCKED)
                if api_res.status != GeminiGeoStatus.ALLOWED:
                    return _outcome(RESULT_ALIVE, f"туннель жив ({api_res.reason})")
                ok_note = f"gemini-api ({region_label}) [chain]" if via_chain else f"gemini-api ({region_label})"
                return _outcome(RESULT_OK, ok_note)

            logger.bind(
                stage=stage2_mode.value,
                ip_out=geo_res.ip_out,
                region=region_label,
                status=web_res.status.value,
                via_chain=via_chain,
            ).debug("Результат Stage 2 проверки")
            ok_note = f"gemini-utls ({region_label}) [chain]" if via_chain else f"gemini-utls ({region_label})"
            return _outcome(RESULT_OK, ok_note)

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
    max_per_sni: int = 2,
) -> list[ProbeOutcome]:
    """Пакетно проверяет пачку профилей в одном процессе sing-box/Xray с предвалидацией и автобисекцией."""
    if not import_objs:
        return []
    via_chain = chain_port is not None
    if _is_cancelled(stop_event):
        return [ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=via_chain) for _ in import_objs]

    outcomes: list[ProbeOutcome] = [ProbeOutcome(result=RESULT_DEAD, via_chain=via_chain) for _ in import_objs]
    valid_indices: list[int] = []
    valid_objs: list[dict[str, Any]] = []
    for idx, obj in enumerate(import_objs):
        if cfg_err := validate_outbound_config(obj, is_xray=is_xray):
            logger.bind(stage="liveness", reason=cfg_err, via_chain=via_chain).debug("Профиль отклонён предвалидацией")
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
            if prober_sandbox.wait_port(first_item.port, proc, tm.start, stop_event=stop_event):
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
            sni_semaphores: dict[str, threading.Semaphore] = {}

            def _probe_batch_item(
                item_port: int,
                orig_obj: dict[str, Any],
                host_sem: threading.Semaphore | None,
                sni_sem: threading.Semaphore | None,
            ) -> ProbeOutcome:
                with contextlib.ExitStack() as stack:
                    if host_sem is not None:
                        stack.enter_context(host_sem)
                    if sni_sem is not None:
                        stack.enter_context(sni_sem)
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
                    sni_key = extract_outbound_sni(orig_obj).strip().lower()
                    sni_sem: threading.Semaphore | None = None
                    if max_per_sni > 0 and sni_key:
                        sni_sem = sni_semaphores.get(sni_key)
                        if sni_sem is None:
                            sni_sem = threading.Semaphore(max_per_sni)
                            sni_semaphores[sni_key] = sni_sem
                    fut = ex.submit(_probe_batch_item, item.port, orig_obj, host_sem, sni_sem)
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
        max_per_sni=max_per_sni,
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
        max_per_sni=max_per_sni,
    )
    for orig_idx, sub_out in zip(valid_indices, left_res + right_res, strict=True):
        outcomes[orig_idx] = sub_out
    return outcomes
