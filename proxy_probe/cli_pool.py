"""cli_pool: модуль CLI proxy-probe (вынесено из cli.py)."""

from __future__ import annotations

import contextlib
import threading
import time

from loguru import logger

from .chain import ChainBridge
from .cli_report import _publish_scoped_gists, _sync_and_save_cache
from .cli_runtime import PoolProbeSummary, RuntimeContext
from .cli_stages import (
    _is_chain_retry_candidate,
    _is_tcp_dead_chain_candidate,
    _resolve_chain_proxies,
    _run_agy_stage,
    _run_liveness_stage,
    _run_tcp_stage,
)
from .models import (
    RESULT_ALIVE,
    EngineBinaries,
    ProbeTimeouts,
    Server,
    Stage2Mode,
)
from .prober import (
    ProcessRegistry,
    QuotaCircuitBreaker,
)
from .reporter import write_scoped_split_import_files
from .run_state import save_run_state
from .sources import WARP_GROUP_ID
from .ui import format_cached_counters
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

    pool_for_export = all_servers if all_servers is not None else to_probe
    stage3_done_keys: set[str] = set(getattr(ctx, "resume_stage3_done_keys", frozenset()))

    def _save_active_state(stage_name: str) -> None:
        if ctx.run_state_path is not None and ctx.resume_scope_hash:
            with contextlib.suppress(OSError):
                save_run_state(
                    ctx.run_state_path,
                    created_at=ctx.resume_created_at,
                    scope_hash=ctx.resume_scope_hash,
                    subs_hash=ctx.resume_subs_hash,
                    stage=stage_name,
                    stage3_done_keys=stage3_done_keys,
                    servers=pool_for_export,
                )

    # Stage 0: Прямой L4 TCP-предфильтр только для ещё не проверенных узлов
    stage0_candidates = [s for s in to_probe if not s.result]
    to_probe_stage1 = list(stage0_candidates)
    if getattr(ctx, "use_tcp_prefilter", True) and stage0_candidates:
        stage0_res = _run_tcp_stage(
            stage0_candidates,
            timeout=getattr(ctx, "tcp_timeout", 1.5),
            max_workers=getattr(ctx, "tcp_concurrency", 100),
            stop_event=stop_event,
            desc="Stage 0: L4 TCP",
        )
        completed_count += stage0_res.count
        if stage0_res.interrupted:
            _save_active_state("stage0")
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
    resumed_alive_direct = [s for s in to_probe if s.result == RESULT_ALIVE and not s.via_chain]
    seen_alive_ids = {id(s) for s in stage1_res.servers}
    alive_direct = list(stage1_res.servers) + [s for s in resumed_alive_direct if id(s) not in seen_alive_ids]
    if interrupted:
        _save_active_state("stage1")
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

    _save_active_state("stage1")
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
            _save_active_state("stage2")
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
        _save_active_state("stage2")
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
    dpi_candidates = [s for s in to_probe if _is_chain_retry_candidate(s) and s.cache_key not in stage3_done_keys]
    tcp_dead_candidates = (
        [s for s in to_probe if _is_tcp_dead_chain_candidate(s) and s.cache_key not in stage3_done_keys]
        if chain_tcp
        else []
    )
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
                            settled_keys = [s.cache_key for s in settled]
                            stage3_settled_keys.update(settled_keys)
                            stage3_done_keys.update(settled_keys)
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
                            _save_active_state("stage3a")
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

    if interrupted:
        _save_active_state("stage3a" if stage3_candidates_present(dpi_candidates, tcp_dead_candidates) else "stage2")

    return PoolProbeSummary(
        completed=completed_count,
        interrupted=interrupted,
        stage3_skipped_keys=frozenset(stage3_skipped_keys),
    )


def stage3_candidates_present(dpi_candidates: list[Server], tcp_dead_candidates: list[Server]) -> bool:
    return bool(dpi_candidates or tcp_dead_candidates)


