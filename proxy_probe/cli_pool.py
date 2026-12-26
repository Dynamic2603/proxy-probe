"""cli_pool: модуль CLI proxy-probe (вынесено из cli.py)."""

from __future__ import annotations

import contextlib
import threading
import time

from loguru import logger

from .chain import ChainBridge
from .cli_runtime import PoolProbeSummary, RuntimeContext
from .cli_stages import (
    _is_chain_retry_candidate,
    _is_tcp_dead_chain_candidate,
    _resolve_chain_proxies,
    _run_agy_stage,
    _run_liveness_stage,
    _run_tcp_stage,
)
from .gist import GistSyncResult, mask_gist_id, sync_files_to_gist
from .models import (
    ALIVE_CHAIN_FILENAME,
    ALIVE_DIRECT_FILENAME,
    OK_CHAIN_FILENAME,
    OK_DIRECT_FILENAME,
    RESULT_ALIVE,
    RESULT_DEAD,
    RESULT_OK,
    STATE_ACTIVE,
    STATE_DEGRADED,
    EngineBinaries,
    ProbeTimeouts,
    Server,
    Stage2Mode,
    Visibility,
)
from .prober import (
    ProcessRegistry,
    QuotaCircuitBreaker,
)
from .reporter import (
    ExportCounts,
    ScopedSplitExportResult,
    _file_has_profiles,
    write_scoped_split_import_files,
)
from .sources import (
    WARP_GROUP_ID,
)
from .stats import compute_summary_stats
from .ui import (
    format_cached_counters,
    print_results_table,
    print_summary_panel,
)
from .warp import (
    generate_and_probe_warp_candidates,
    write_warp_import_file,
)


def _execute_probe_pool(
    to_probe: list[Server],
    jobs: int,
    timeouts: ProbeTimeouts | dict[str, float],
    ctx: RuntimeContext,
    print_timeout: str,
    cached_counts: dict[str, int] | None = None,
    circuit_breaker: QuotaCircuitBreaker | None = None,
    cached_unique_hosts: dict[str, set[str]] | None = None,
    all_servers: list[Server] | None = None,
    stop_event: threading.Event | None = None,
) -> PoolProbeSummary:
    cb = circuit_breaker or ctx.initial_circuit_breaker
    cache_line = format_cached_counters(cached_counts or {}, cached_unique_hosts=cached_unique_hosts)
    if cache_line:
        logger.bind(cached=cached_counts or {}).info(cache_line)

    if not to_probe and not getattr(ctx, "auto_warp", False):
        return PoolProbeSummary(completed=0, interrupted=False)

    registry = ProcessRegistry()
    active_stop_event = stop_event if stop_event is not None else threading.Event()
    stop_event = active_stop_event
    chain_enabled = bool(getattr(ctx, "chain", True))
    concurrency = getattr(ctx, "agy_concurrency", 4)
    agy_semaphore = threading.Semaphore(concurrency)
    completed_count = 0

    # Stage 0: Прямой L4 TCP-предфильтр
    to_probe_stage1 = list(to_probe)
    if getattr(ctx, "use_tcp_prefilter", True):
        stage0_res = _run_tcp_stage(
            to_probe,
            timeout=getattr(ctx, "tcp_timeout", 1.5),
            max_workers=getattr(ctx, "tcp_concurrency", 100),
            stop_event=stop_event,
            desc="Stage 0: L4 TCP",
        )
        completed_count += stage0_res.count
        if stage0_res.interrupted:
            return PoolProbeSummary(completed=completed_count, interrupted=True)
        to_probe_stage1 = stage0_res.servers

    # Stage 1: Пакетная проверка проходимости туннелей по URL (gstatic.com/generate_204)
    use_rep_filter = bool(getattr(ctx, "use_rep_filter", True))
    stage1_res = _run_liveness_stage(
        to_probe_stage1,
        jobs=jobs,
        timeouts=timeouts,
        ctx=ctx,
        stop_event=stop_event,
        registry=registry,
        use_rep_filter=use_rep_filter,
        chain_port=None,
        desc="Stage 1: Liveness",
    )
    completed_count += stage1_res.count
    interrupted = stage1_res.interrupted
    alive_direct = stage1_res.servers
    if interrupted:
        unretried = (
            frozenset(s.cache_key for s in to_probe if _is_chain_retry_candidate(s))
            if chain_enabled
            else frozenset()
        )
        return PoolProbeSummary(
            completed=completed_count,
            interrupted=True,
            stage3_skipped_keys=unretried,
        )

    pool_for_export = all_servers if all_servers is not None else to_probe
    stage2_mode = getattr(ctx, "stage2_mode", Stage2Mode.AGY)

    # Сначала сбрасываем живые прокси Stage 1 на диск, чтобы --auto-warp мог опираться на них
    if alive_direct:
        with contextlib.suppress(OSError):
            write_scoped_split_import_files(
                ctx.cache,
                ctx.out_dir,
                fallback_servers=pool_for_export,
                private_include_public=ctx.private_include_public,
                preserve_non_empty=True,
            )

    chain_tcp = bool(getattr(ctx, "chain_tcp_dead", False))
    checkpoint_map = getattr(ctx, "checkpointed_results", None)
    if ctx.cache is not None and not stop_event.is_set():
        stage1_settled = [
            s
            for s in to_probe
            if s.result
            and not (stage2_mode == Stage2Mode.AGY and s.result == RESULT_ALIVE)
            and not (
                chain_enabled and (_is_chain_retry_candidate(s) or (chain_tcp and _is_tcp_dead_chain_candidate(s)))
            )
        ]
        if stage1_settled:
            _sync_and_save_cache(
                ctx,
                pool_for_export,
                stage1_settled,
                label="Stage 1",
                checkpointed_results=checkpoint_map,
                outage_servers=[s for s in to_probe if s.result],
                prune_dead=False,
            )

    added_warp_exportable = False
    new_warp_to_cache: list[Server] = []
    if getattr(ctx, "auto_warp", False) and not stop_event.is_set():
        alive_warp_cnt = sum(1 for s in pool_for_export if s.group_id == WARP_GROUP_ID and s.is_alive_exportable)
        warp_min = int(getattr(ctx, "warp_min", 5))
        if alive_warp_cnt < warp_min:
            existing_warp_eps = [(s.server, s.server_port) for s in pool_for_export if s.group_id == WARP_GROUP_ID]
            norm_tm = (
                timeouts
                if isinstance(timeouts, ProbeTimeouts)
                else ProbeTimeouts(
                    start=float(timeouts.get("start", 12.0)),
                    preflight=float(timeouts.get("preflight", 5.0)),
                    payload=float(timeouts.get("payload", 8.0)),
                    geo_precheck=float(timeouts.get("geo_precheck", 8.0)),
                    probe=float(timeouts.get("probe", 60.0)),
                )
            )
            try:
                new_warp = generate_and_probe_warp_candidates(
                    bins=EngineBinaries(singbox=ctx.sb_exe, xray=ctx.xr_exe),
                    count=int(getattr(ctx, "warp_batch", 12)),
                    awg=True,
                    exclude_endpoints=existing_warp_eps,
                    cache_path=ctx.cache_path,
                    out_dir=ctx.out_dir,
                    timeouts=norm_tm,
                    use_payload_check=bool(getattr(ctx, "use_payload_check", True)),
                    use_geo_precheck=bool(getattr(ctx, "use_geo_precheck", True)),
                    stage2_mode=stage2_mode,
                    geo_cache=getattr(ctx, "geo_cache", None),
                    gemini_api_key=str(getattr(ctx, "gemini_api_key", "")),
                    workers=int(getattr(ctx, "warp_workers", 1)),
                    group_id=WARP_GROUP_ID,
                    group_name="WARP (локальный)",
                    stop_event=stop_event,
                    registry=registry,
                )
            except (OSError, RuntimeError, ValueError) as exc:
                logger.bind(stage="auto_warp", error=str(exc)).warning("Автопополнение WARP пропущено")
            else:
                next_idx = max((s.index for s in pool_for_export), default=0) + 1
                for srv in new_warp:
                    if not srv.is_alive_exportable:
                        continue
                    srv.index = next_idx
                    next_idx += 1
                    pool_for_export.append(srv)
                    if to_probe is not pool_for_export:
                        to_probe.append(srv)
                    if srv.result == RESULT_ALIVE:
                        alive_direct.append(srv)
                    if not (stage2_mode == Stage2Mode.AGY and srv.result == RESULT_ALIVE):
                        new_warp_to_cache.append(srv)
                    added_warp_exportable = True
                    completed_count += 1

        if (warp_path := getattr(ctx, "warp_awg_file", None)) is not None:
            all_warp_srvs = [s for s in pool_for_export if s.group_id == WARP_GROUP_ID]
            with contextlib.suppress(OSError):
                write_warp_import_file(all_warp_srvs, warp_path, accumulate=False, agy_only=False)

    if added_warp_exportable:
        with contextlib.suppress(OSError):
            write_scoped_split_import_files(
                ctx.cache,
                ctx.out_dir,
                fallback_servers=pool_for_export,
                private_include_public=ctx.private_include_public,
                preserve_non_empty=True,
            )
        if ctx.cache is not None and new_warp_to_cache:
            _sync_and_save_cache(
                ctx,
                pool_for_export,
                new_warp_to_cache,
                label="WARP",
                checkpointed_results=checkpoint_map,
                outage_servers=[s for s in to_probe if s.result],
                prune_dead=False,
            )

    # Stage 2: Прямая проверка живых серверов на работу с Gemini API (agy)
    if stage2_mode == Stage2Mode.AGY and alive_direct and not stop_event.is_set():
        stage2_res = _run_agy_stage(
            alive_direct,
            jobs=jobs,
            timeouts=timeouts,
            ctx=ctx,
            print_timeout=print_timeout,
            agy_semaphore=agy_semaphore,
            cb=cb,
            stop_event=stop_event,
            registry=registry,
            chain_port=None,
            desc="Stage 2: AGY",
        )
        interrupted = stage2_res.interrupted
        if interrupted:
            unretried = (
                frozenset(s.cache_key for s in to_probe if _is_chain_retry_candidate(s))
                if chain_enabled
                else frozenset()
            )
            return PoolProbeSummary(
                completed=completed_count,
                interrupted=True,
                stage3_skipped_keys=unretried,
            )
        with contextlib.suppress(OSError):
            write_scoped_split_import_files(
                ctx.cache,
                ctx.out_dir,
                fallback_servers=pool_for_export,
                private_include_public=ctx.private_include_public,
                preserve_non_empty=True,
            )
        if ctx.cache is not None:
            _sync_and_save_cache(
                ctx,
                pool_for_export,
                alive_direct,
                label="Stage 2",
                checkpointed_results=checkpoint_map,
                outage_servers=[s for s in to_probe if s.result],
                prune_dead=False,
            )

    # Stage 3: Пакетная перепроверка сброшенных DPI серверов (и опционально TCP-dead) через мост цепочки
    dpi_candidates = [s for s in to_probe if _is_chain_retry_candidate(s)]
    tcp_dead_candidates = [s for s in to_probe if _is_tcp_dead_chain_candidate(s)] if chain_tcp else []
    stage3_skipped_keys: set[str] = set()
    if chain_enabled and (dpi_candidates or tcp_dead_candidates) and not stop_event.is_set():
        has_wireguard_candidate = any(
            str(s.import_obj.get("type") or s.import_obj.get("protocol") or "").strip().lower() == "wireguard"
            for s in (*dpi_candidates, *tcp_dead_candidates)
        )
        chain_proxies = _resolve_chain_proxies(
            ctx,
            pool_for_export,
            timeouts=timeouts,
            stop_event=stop_event,
            registry=registry,
            prefer_udp=has_wireguard_candidate,
        )
        if chain_proxies:
            logger.bind(
                stage="stage3",
                proxy_count=len(chain_proxies),
                proxies=[s.host_port for s in chain_proxies[:3]],
                dpi_candidates=len(dpi_candidates),
                tcp_dead_candidates=len(tcp_dead_candidates),
            ).info("Запуск Stage 3 Chain Retry")
            start_tm = timeouts.start if isinstance(timeouts, ProbeTimeouts) else float(timeouts.get("start", 12.0))
            try:
                with ChainBridge(
                    chain_proxies,
                    sb_exe=ctx.sb_exe,
                    xr_exe=ctx.xr_exe,
                    start_timeout=start_tm,
                ) as bridge:
                    stage3_candidates = list(dpi_candidates)
                    if tcp_dead_candidates:
                        seen_keys = {s.cache_key for s in stage3_candidates}
                        stage3_candidates.extend(s for s in tcp_dead_candidates if s.cache_key not in seen_keys)
                    if not interrupted and stage3_candidates:
                        stage3_settled_keys: set[str] = set()
                        last_gist_sync_at = time.monotonic()
                        gist_interval_s = max(0, int(getattr(ctx, "gist_sync_interval_s", 1800)))

                        def _on_stage3_checkpoint(settled: list[Server]) -> None:
                            nonlocal last_gist_sync_at
                            stage3_settled_keys.update(s.cache_key for s in settled)
                            if ctx.cache is not None and settled:
                                _sync_and_save_cache(
                                    ctx,
                                    settled,
                                    settled,
                                    label="Stage 3a",
                                    checkpointed_results=checkpoint_map,
                                    outage_servers=[s for s in to_probe if s.result],
                                    prune_dead=False,
                                )
                            if not settled:
                                return
                            with contextlib.suppress(OSError):
                                write_scoped_split_import_files(
                                    ctx.cache,
                                    ctx.out_dir,
                                    fallback_servers=pool_for_export,
                                    private_include_public=ctx.private_include_public,
                                    preserve_non_empty=True,
                                )
                            if gist_interval_s > 0 and (ctx.gist_private_id or ctx.gist_public_id):
                                now_m = time.monotonic()
                                if (now_m - last_gist_sync_at) >= gist_interval_s:
                                    last_gist_sync_at = now_m
                                    _publish_scoped_gists(ctx, partial=True)

                        stage3a_res = _run_liveness_stage(
                            stage3_candidates,
                            jobs=jobs,
                            timeouts=timeouts,
                            ctx=ctx,
                            stop_event=stop_event,
                            registry=registry,
                            use_rep_filter=use_rep_filter,
                            chain_port=bridge.port,
                            desc="Stage 3a: Chain URL",
                            on_checkpoint=_on_stage3_checkpoint,
                        )
                        interrupted = stage3a_res.interrupted
                        if interrupted:
                            stage3_skipped_keys.update(
                                s.cache_key for s in dpi_candidates if s.cache_key not in stage3_settled_keys
                            )
                        if stage2_mode == Stage2Mode.AGY and not interrupted and stage3a_res.servers:
                            stage3b_res = _run_agy_stage(
                                stage3a_res.servers,
                                jobs=jobs,
                                timeouts=timeouts,
                                ctx=ctx,
                                print_timeout=print_timeout,
                                agy_semaphore=agy_semaphore,
                                cb=cb,
                                stop_event=stop_event,
                                registry=registry,
                                chain_port=bridge.port,
                                desc="Stage 3b: Chain AGY",
                            )
                            interrupted = stage3b_res.interrupted
            except (OSError, RuntimeError, ValueError) as exc:
                stage3_skipped_keys.update(s.cache_key for s in dpi_candidates)
                logger.bind(stage="stage3", error=str(exc)).warning("Stage 3 пропущен: не удалось запустить мост")
        elif dpi_candidates:
            stage3_skipped_keys.update(s.cache_key for s in dpi_candidates)
            logger.bind(stage="stage3", dpi_candidates=len(dpi_candidates)).warning(
                "Stage 3 пропущен: нет живых входных прокси для моста"
            )

    if not interrupted and stop_event.is_set():
        interrupted = True
        if chain_enabled and dpi_candidates:
            stage3_skipped_keys.update(s.cache_key for s in dpi_candidates if s.cache_key not in stage3_skipped_keys)

    return PoolProbeSummary(
        completed=completed_count,
        interrupted=interrupted,
        stage3_skipped_keys=frozenset(stage3_skipped_keys),
    )


MIN_PROBED_FOR_OUTAGE_GUARD: int = 5


def _is_mass_network_outage(
    to_probe: list[Server],
    min_probed: int = MIN_PROBED_FOR_OUTAGE_GUARD,
) -> bool:
    """Выявляет тотальный сбой локальной сети: проверено >= min_probed узлов и 100% вернули DEAD."""
    probed = [s for s in to_probe if s.result]
    if len(probed) < min_probed:
        return False
    return all(s.result == RESULT_DEAD for s in probed)


def _sync_and_save_cache(
    ctx: RuntimeContext,
    servers: list[Server],
    to_probe: list[Server],
    label: str = "",
    *,
    checkpointed_results: dict[str, str] | None = None,
    skip_dead_keys: frozenset[str] | set[str] | None = None,
    outage_servers: list[Server] | None = None,
    prune_dead: bool = True,
) -> bool:
    """Синхронизирует и сохраняет кэш. Возвращает True, если сработал предохранитель сбоя сети."""
    if not ctx.cache:
        return False
    for s in servers:
        ctx.cache.enrich_from_server(s)

    outage_detected = _is_mass_network_outage(outage_servers if outage_servers is not None else to_probe)
    if outage_detected:
        logger.bind(stage="cache").warning(
            "100% проверенных серверов вернули DEAD: возможен обрыв сети, деградация кэша заблокирована"
        )

    for s in to_probe:
        if not s.result:
            continue
        if checkpointed_results is not None and checkpointed_results.get(s.cache_key) == s.result:
            continue
        if skip_dead_keys and s.result == RESULT_DEAD and s.cache_key in skip_dead_keys:
            continue
        if outage_detected and s.result == RESULT_DEAD:
            cur = ctx.cache.entries.get(s.cache_key)
            if cur and (
                cur.get("state") in (STATE_ACTIVE, STATE_DEGRADED) or cur.get("result") in (RESULT_OK, RESULT_ALIVE)
            ):
                continue
        ctx.cache.update_from_server(s)
        if checkpointed_results is not None and not (outage_detected and s.result == RESULT_DEAD):
            checkpointed_results[s.cache_key] = s.result

    if prune_dead and not outage_detected:
        ctx.cache.prune_expired_dead()
    ctx.cache.save()
    logger.bind(
        cache_path=str(ctx.cache_path),
        entries=len(ctx.cache.entries),
        label=label or "final",
    ).info("Кэш сохранён")
    return outage_detected


def _publish_scoped_gists(
    ctx: RuntimeContext,
    *,
    partial: bool = False,
) -> list[GistSyncResult]:
    gist_results: list[GistSyncResult] = []
    legacy_prune = (
        ("proxy-ok.txt", "proxy-alive.txt")
        if not partial and getattr(ctx, "gist_prune_legacy", False)
        else ()
    )
    for vis, target_id in (
        (Visibility.PRIVATE, ctx.gist_private_id),
        (Visibility.PUBLIC, ctx.gist_public_id),
    ):
        if not target_id:
            continue
        scope_dir = ctx.out_dir / vis.value
        all_files = [
            scope_dir / OK_DIRECT_FILENAME,
            scope_dir / OK_CHAIN_FILENAME,
            scope_dir / ALIVE_DIRECT_FILENAME,
            scope_dir / ALIVE_CHAIN_FILENAME,
        ]
        export_files = [p for p in all_files if _file_has_profiles(p)] if partial else all_files
        if not export_files:
            continue
        gr = sync_files_to_gist(
            export_files,
            target_id,
            remove_filenames=legacy_prune,
            scope=vis.value,
            include_readme=not partial,
            private_include_public=ctx.private_include_public,
        )
        gist_results.append(gr)
        if gr.success:
            logger.bind(
                scope=vis.value,
                gist_id=mask_gist_id(target_id),
                files=list(gr.masked_urls().values()),
                partial=partial,
            ).info("GitHub Gist обновлён (чекпоинт)" if partial else "GitHub Gist обновлён")
        else:
            logger.bind(
                scope=vis.value,
                gist_id=mask_gist_id(target_id),
                error=gr.error_message,
                partial=partial,
            ).warning("Не удалось обновить GitHub Gist")
    return gist_results


def _finalize_and_report(
    ctx: RuntimeContext,
    servers: list[Server],
    to_probe: list[Server],
    warnings: list[str],
    dt: float,
    cached_counts: dict[str, int],
    interrupted: bool = False,
    circuit_breaker: QuotaCircuitBreaker | None = None,
    cached_unique_hosts: dict[str, set[str]] | None = None,
    skip_dead_keys: frozenset[str] | set[str] | None = None,
) -> None:
    if interrupted:
        warnings = list(warnings)
        warnings.append("Проверка была прервана (Ctrl+C / SIGTERM). Часть серверов не проверена.")

    if circuit_breaker and circuit_breaker.is_tripped:
        warnings = list(warnings)
        warnings.append(
            f"Во время проверки была исчерпана индивидуальная квота agy ({circuit_breaker.reason}). "
            f"Последующие проверки agy пропущены, живые туннели сохранены в proxy-alive.txt."
        )

    if skip_dead_keys:
        warnings = list(warnings)
        warnings.append(
            f"Stage 3 не выполнился: сохранение статуса DEAD в кэш пропущено для {len(skip_dead_keys)} кандидатов."
        )

    outage_detected = _sync_and_save_cache(
        ctx,
        servers,
        to_probe,
        checkpointed_results=getattr(ctx, "checkpointed_results", None),
        skip_dead_keys=skip_dead_keys,
    )
    if outage_detected:
        warnings = list(warnings)
        warnings.append(
            "Все проверенные узлы вернули DEAD (возможен сбой локальной сети или родительского прокси). "
            "Деградация ранее рабочих узлов в кэше была заблокирована предохранителем."
        )

    for warn_msg in warnings:
        logger.warning(warn_msg)

    stats = compute_summary_stats(servers)
    scoped_export: ScopedSplitExportResult = write_scoped_split_import_files(
        ctx.cache,
        ctx.out_dir,
        fallback_servers=servers,
        private_include_public=ctx.private_include_public,
    )
    ok_counts = ExportCounts(
        singbox=scoped_export.private.ok_total.singbox + scoped_export.public.ok_total.singbox,
        xray=scoped_export.private.ok_total.xray + scoped_export.public.ok_total.xray,
    )
    alive_counts = ExportCounts(
        singbox=scoped_export.private.alive_total.singbox + scoped_export.public.alive_total.singbox,
        xray=scoped_export.private.alive_total.xray + scoped_export.public.alive_total.xray,
    )

    gist_results = _publish_scoped_gists(ctx, partial=False)

    logger.bind(
        total=stats.total,
        tested=stats.tested,
        counts=stats.counts,
        private_ok_direct=scoped_export.private.ok_direct.total,
        private_ok_chain=scoped_export.private.ok_chain.total,
        private_alive_direct=scoped_export.private.alive_direct.total,
        private_alive_chain=scoped_export.private.alive_chain.total,
        public_ok_direct=scoped_export.public.ok_direct.total,
        public_ok_chain=scoped_export.public.ok_chain.total,
        public_alive_direct=scoped_export.public.alive_direct.total,
        public_alive_chain=scoped_export.public.alive_chain.total,
        private_include_public=ctx.private_include_public,
        duration_s=round(dt, 1),
    ).info("Проверка пула завершена")

    print_results_table(servers, mode=ctx.table_mode, limit=ctx.table_limit)
    print_summary_panel(
        servers,
        cached_counts,
        ctx.import_path,
        ok_counts.singbox,
        ok_counts.xray,
        dt,
        cached_unique_hosts=cached_unique_hosts,
        stats=stats,
        gist_res=gist_results or None,
        alive_path=ctx.alive_path,
        alive_counts=alive_counts,
        split_export=scoped_export,
        out_dir=ctx.out_dir,
        log_path=ctx.log_path,
    )
