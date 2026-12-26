"""cli_stages: модуль CLI proxy-probe (вынесено из cli.py)."""

from __future__ import annotations

import concurrent.futures
import time
from collections import Counter
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import threading
    from collections.abc import Callable

from loguru import logger

from .chain import DEFAULT_CHAIN_TOP, select_chain_proxies
from .cli_args import LIVENESS_BATCH_SIZE
from .cli_runtime import RuntimeContext, _StageResult
from .engines import alloc_port
from .logging import (
    ProgressCheckpointTracker,
    make_progress_bar,
)
from .models import (
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    EngineType,
    ProbeOutcome,
    ProbeTimeouts,
    Server,
    Stage2Mode,
)
from .orchestrator import (
    filter_insecure_servers,
)
from .prober import (
    IpGeoCheckCache,
    ProcessRegistry,
    QuotaCircuitBreaker,
    batch_probe_tcp,
    run_agy_probe,
    run_liveness_batch,
)
from .throne import (
    read_all_db_servers,
)
from .ui import (
    format_live_counters,
)


def _liveness_batch_worker(
    bin_path: str,
    is_xray: bool,
    import_objs: list[dict[str, object]],
    timeouts: ProbeTimeouts | dict[str, float],
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
    chain_port: int | None = None,
    max_workers: int = 64,
    use_geo_precheck: bool = False,
    use_payload_check: bool = True,
    stage2_mode: Stage2Mode = Stage2Mode.AGY,
    geo_cache: IpGeoCheckCache | None = None,
    gemini_api_key: str = "",
) -> list[ProbeOutcome]:
    return run_liveness_batch(
        engine_bin=bin_path,
        is_xray=is_xray,
        import_objs=import_objs,
        timeouts=timeouts,
        stop_event=stop_event,
        registry=registry,
        chain_port=chain_port,
        max_workers=max_workers,
        use_geo_precheck=use_geo_precheck,
        use_payload_check=use_payload_check,
        stage2_mode=stage2_mode,
        geo_cache=geo_cache,
        gemini_api_key=gemini_api_key,
    )


def _chunk_servers_by_engine(
    servers: list[Server],
    batch_size: int = LIVENESS_BATCH_SIZE,
) -> list[list[Server]]:
    """Группирует серверы по типу движка в пачки; WireGuard запускается по одному (изоляция endpoints)."""
    wg_servers: list[Server] = []
    sb_servers: list[Server] = []
    xr_servers: list[Server] = []
    for s in servers:
        if s.engine == EngineType.XRAY:
            xr_servers.append(s)
        elif str(s.import_obj.get("type") or "").strip().lower() == "wireguard":
            wg_servers.append(s)
        else:
            sb_servers.append(s)

    step = max(1, batch_size)
    batches: list[list[Server]] = []
    for group in (sb_servers, xr_servers):
        batches.extend(group[i : i + step] for i in range(0, len(group), step))
    batches.extend([wg] for wg in wg_servers)
    return batches


def _is_chain_retry_candidate(server: Server) -> bool:
    """Отбирает для Stage 3 серверы, чей туннель был сброшен DPI на Stage 1 (включая WireGuard)."""
    if server.result != RESULT_DEAD:
        return False
    note = (server.note or "").lower()
    return "preflight:" in note


def _is_tcp_dead_chain_candidate(server: Server) -> bool:
    """Отбирает для Stage 3 серверы с L4 TCP-отказом Stage 0 (кроме DNS-ошибок) при --chain-tcp-dead."""
    if server.result != RESULT_DEAD or not server.is_tcp_protocol:
        return False
    note = (server.note or "").lower()
    return note.startswith("tcp:") and "dns" not in note


def _agy_worker(
    bin_path: str,
    is_xray: bool,
    import_obj: dict[str, object],
    base_outcome: ProbeOutcome,
    timeouts: ProbeTimeouts | dict[str, float],
    agy_bin: str,
    print_timeout: str,
    agy_model: str | None = None,
    agy_semaphore: threading.Semaphore | None = None,
    circuit_breaker: QuotaCircuitBreaker | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
    use_geo_precheck: bool = True,
    check_web: bool = False,
    chain_port: int | None = None,
    geo_cache: IpGeoCheckCache | None = None,
) -> ProbeOutcome:
    port = alloc_port()
    return run_agy_probe(
        engine_bin=bin_path,
        is_xray=is_xray,
        import_obj=import_obj,
        port=port,
        base_outcome=base_outcome,
        timeouts=timeouts,
        agy_bin=agy_bin,
        print_timeout=print_timeout,
        agy_model=agy_model,
        agy_semaphore=agy_semaphore,
        circuit_breaker=circuit_breaker,
        stop_event=stop_event,
        registry=registry,
        use_geo_precheck=use_geo_precheck,
        check_web=check_web,
        chain_port=chain_port,
        geo_cache=geo_cache,
    )


def _run_tcp_stage(
    candidates: list[Server],
    *,
    timeout: float,
    max_workers: int,
    stop_event: threading.Event,
    desc: str = "Stage 0: L4 TCP",
) -> _StageResult:
    tcp_endpoints = {(s.server, s.server_port) for s in candidates if s.is_tcp_protocol}
    if not tcp_endpoints:
        return _StageResult(servers=list(candidates), count=0, interrupted=False)

    t0_tcp = time.perf_counter()
    pbar_tcp = make_progress_bar(total=len(tcp_endpoints), desc=desc, unit="host")
    tracker_tcp = ProgressCheckpointTracker(stage=desc, total=len(tcp_endpoints))

    def _on_tcp_progress(done_cnt: int, _total_cnt: int) -> None:
        pbar_tcp.update(1)
        tracker_tcp.maybe_log(done_cnt)

    try:
        tcp_results = batch_probe_tcp(
            tcp_endpoints,
            timeout=timeout,
            max_workers=max_workers,
            stop_event=stop_event,
            progress_callback=_on_tcp_progress,
        )
    except KeyboardInterrupt:
        stop_event.set()
        pbar_tcp.close()
        return _StageResult(servers=[], count=0, interrupted=True)
    finally:
        pbar_tcp.close()

    if stop_event.is_set():
        return _StageResult(servers=[], count=0, interrupted=True)

    dt_tcp = time.perf_counter() - t0_tcp
    dead_cnt = 0
    survivors: list[Server] = []
    for s in candidates:
        if s.is_tcp_protocol:
            res = tcp_results.get((s.server, s.server_port))
            if res is not None and not res.alive:
                s.result = RESULT_DEAD
                s.latency_ms = res.latency_ms
                s.note = res.note
                dead_cnt += 1
                continue
        survivors.append(s)

    if dead_cnt:
        dead_endpoints_cnt = sum(1 for r in tcp_results.values() if not r.alive)
        logger.bind(
            stage="stage0",
            endpoints=len(tcp_endpoints),
            dead_servers=dead_cnt,
            dead_endpoints=dead_endpoints_cnt,
            duration_s=round(dt_tcp, 1),
        ).info("Stage 0 TCP-предфильтр завершён")
    return _StageResult(servers=survivors, count=dead_cnt, interrupted=False)


def _run_liveness_stage(
    candidates: list[Server],
    *,
    jobs: int,
    timeouts: ProbeTimeouts | dict[str, float],
    ctx: RuntimeContext,
    stop_event: threading.Event,
    registry: ProcessRegistry,
    use_rep_filter: bool = False,
    chain_port: int | None = None,
    desc: str = "Stage 1: Liveness",
    on_checkpoint: Callable[[list[Server]], None] | None = None,
    checkpoint_batch_count: int = 250,
    checkpoint_interval_s: float = 120.0,
) -> _StageResult:
    if not candidates or stop_event.is_set():
        return _StageResult(servers=[], count=0, interrupted=False)

    total = len(candidates)
    completed = 0
    interrupted = False
    alive_servers: list[Server] = []
    stage_counts: Counter[str] = Counter()
    pbar = make_progress_bar(total=total, desc=desc, unit="srv")
    pbar.set_postfix_str(format_live_counters(stage_counts), refresh=True)
    tracker = ProgressCheckpointTracker(stage=desc, total=total)

    cfg_batch = max(1, int(getattr(ctx, "batch_size", LIVENESS_BATCH_SIZE)))
    batch_size = min(cfg_batch, max(1, cfg_batch if jobs <= 2 else max(16, jobs * 2)))
    parallel_batches = 4 if jobs >= 8 else max(1, jobs)
    use_geo_precheck = bool(getattr(ctx, "use_geo_precheck", True))
    use_payload_check = bool(getattr(ctx, "use_payload_check", True))
    stage2_mode = getattr(ctx, "stage2_mode", Stage2Mode.AGY)
    geo_cache = getattr(ctx, "geo_cache", None)
    gemini_api_key = str(getattr(ctx, "gemini_api_key", ""))
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=parallel_batches)

    def _submit_batch(srv_batch: list[Server]) -> concurrent.futures.Future[list[ProbeOutcome]]:
        first_srv, *_ = srv_batch
        is_xr = first_srv.engine == EngineType.XRAY
        bin_path = str(ctx.xr_exe if is_xr else ctx.sb_exe)
        objs = [s.import_obj for s in srv_batch]
        return ex.submit(
            _liveness_batch_worker,
            bin_path,
            is_xr,
            objs,
            timeouts,
            stop_event=stop_event,
            registry=registry,
            chain_port=chain_port,
            max_workers=len(srv_batch),
            use_geo_precheck=use_geo_precheck,
            use_payload_check=use_payload_check,
            stage2_mode=stage2_mode,
            geo_cache=geo_cache,
            gemini_api_key=gemini_api_key,
        )

    pending_checkpoint: list[Server] = []
    last_checkpoint_at = time.monotonic()

    def _flush_checkpoint(*, force: bool = False) -> None:
        nonlocal last_checkpoint_at
        if on_checkpoint is None or not pending_checkpoint:
            return
        now_m = time.monotonic()
        if (
            not force
            and len(pending_checkpoint) < checkpoint_batch_count
            and (now_m - last_checkpoint_at) < checkpoint_interval_s
        ):
            return
        batch_to_save = list(pending_checkpoint)
        pending_checkpoint.clear()
        last_checkpoint_at = now_m
        on_checkpoint(batch_to_save)

    def _apply_outcome(server: Server, outcome: ProbeOutcome) -> None:
        nonlocal completed
        if chain_port is not None and outcome.result == RESULT_DEAD:
            stage_counts[RESULT_DEAD] += 1
        else:
            server.apply_outcome(outcome)
            stage_counts[server.result] += 1
            if server.result in (RESULT_ALIVE, RESULT_OK):
                alive_servers.append(server)
        completed += 1
        pbar.update(1)

    def _rep_group_key(server: Server) -> tuple[str, int, str]:
        return (server.server, server.server_port, (server.sni or "").strip().lower())

    def _run_batch_wave(
        wave_servers: list[Server],
        siblings_map: dict[tuple[str, int, str], list[Server]] | None = None,
    ) -> list[Server]:
        nonlocal completed, interrupted
        surviving_siblings: list[Server] = []
        batches = _chunk_servers_by_engine(wave_servers, batch_size=batch_size)
        fut_map = {_submit_batch(b): b for b in batches}
        pending = set(fut_map)
        while pending:
            if stop_event.is_set():
                interrupted = True
                registry.kill_all()
                break
            wait_res = concurrent.futures.wait(
                pending,
                timeout=0.5,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            if stop_event.is_set():
                interrupted = True
                registry.kill_all()
                break
            for fut in wait_res.done:
                pending.discard(fut)
                srv_batch = fut_map[fut]
                try:
                    outcomes = fut.result()
                except Exception as exc:
                    outcomes = [
                        ProbeOutcome(result=RESULT_DEAD, note=f"ошибка: {exc}", via_chain=chain_port is not None)
                        for _ in srv_batch
                    ]
                for s, out in zip(srv_batch, outcomes, strict=True):
                    _apply_outcome(s, out)
                    if out.result == RESULT_DEAD or stage2_mode != Stage2Mode.AGY or s.result != RESULT_ALIVE:
                        pending_checkpoint.append(s)
                    if siblings_map is not None:
                        ep = _rep_group_key(s)
                        if ep in siblings_map:
                            if out.result == RESULT_DEAD:
                                for sib in siblings_map[ep]:
                                    if chain_port is None:
                                        sib.result = RESULT_DEAD
                                        sib.latency_ms = s.latency_ms
                                        sib.note = f"отсев по узлу ({s.note})"
                                    pending_checkpoint.append(sib)
                                    stage_counts[RESULT_DEAD] += 1
                                    completed += 1
                                    pbar.update(1)
                            else:
                                surviving_siblings.extend(siblings_map[ep])
                pbar.set_postfix_str(format_live_counters(stage_counts), refresh=False)
                tracker.maybe_log(completed, counters=dict(stage_counts))
                _flush_checkpoint()
        return surviving_siblings

    try:
        if use_rep_filter:
            ep_to_servers: dict[tuple[str, int, str], list[Server]] = {}
            for s in candidates:
                ep_to_servers.setdefault(_rep_group_key(s), []).append(s)

            representatives: list[Server] = []
            siblings_map: dict[tuple[str, int, str], list[Server]] = {}
            for ep, srvs in ep_to_servers.items():
                first_srv, *rest_srvs = srvs
                representatives.append(first_srv)
                if rest_srvs:
                    siblings_map[ep] = rest_srvs

            surviving_siblings = _run_batch_wave(representatives, siblings_map=siblings_map)
            if surviving_siblings and not stop_event.is_set():
                _run_batch_wave(surviving_siblings)
        else:
            _run_batch_wave(candidates)
    except KeyboardInterrupt:
        interrupted = True
        logger.bind(stage=desc, completed=completed, total=total).warning("Проверка прервана пользователем")
        stop_event.set()
        registry.kill_all()
        ex.shutdown(wait=False, cancel_futures=True)
    finally:
        pbar.close()
        if interrupted or stop_event.is_set():
            interrupted = True
            stop_event.set()
            registry.kill_all()
            ex.shutdown(wait=False, cancel_futures=True)
        else:
            ex.shutdown(wait=True)
        _flush_checkpoint(force=True)

    return _StageResult(servers=alive_servers, count=completed, interrupted=interrupted)


def _run_agy_stage(
    alive_servers: list[Server],
    *,
    jobs: int,
    timeouts: ProbeTimeouts | dict[str, float],
    ctx: RuntimeContext,
    print_timeout: str,
    agy_semaphore: threading.Semaphore,
    cb: QuotaCircuitBreaker | None,
    stop_event: threading.Event,
    registry: ProcessRegistry,
    chain_port: int | None = None,
    desc: str = "Stage 2: AGY",
) -> _StageResult:
    candidates = [s for s in alive_servers if s.result == RESULT_ALIVE]
    if not candidates or stop_event.is_set():
        return _StageResult(servers=[], count=0, interrupted=False)

    total = len(candidates)
    completed = 0
    interrupted = False
    stage_counts: Counter[str] = Counter()
    model = getattr(ctx, "agy_model", None)
    pbar = make_progress_bar(total=total, desc=desc, unit="srv")
    pbar.set_postfix_str(format_live_counters(stage_counts), refresh=True)
    tracker = ProgressCheckpointTracker(stage=desc, total=total)

    # Дедупликация по уникальному выходному IP (ip_out): один вызов agy.exe на уникальный egress IP
    representatives: list[Server] = []
    ip_siblings_map: dict[str, list[Server]] = {}
    by_ip: dict[str, list[Server]] = {}
    for s in candidates:
        ip_key = (s.ip_out or "").strip()
        if ip_key:
            by_ip.setdefault(ip_key, []).append(s)
        else:
            representatives.append(s)

    for ip_key, ip_srvs in by_ip.items():
        ip_srvs.sort(key=lambda srv: srv.latency_ms if srv.latency_ms > 0 else 999999)
        fastest_srv, *rest_ip_srvs = ip_srvs
        representatives.append(fastest_srv)
        if rest_ip_srvs:
            ip_siblings_map[ip_key] = rest_ip_srvs

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=jobs)

    def _submit(server: Server) -> concurrent.futures.Future[ProbeOutcome]:
        bin_path = str(ctx.xr_exe if server.engine == EngineType.XRAY else ctx.sb_exe)
        base_out = ProbeOutcome(
            result=RESULT_ALIVE,
            latency_ms=server.latency_ms,
            country=server.country,
            ip_out=server.ip_out,
            country_code=server.country_code,
            city=server.city,
            org=server.org,
            ingress_country_code=server.ingress_country_code,
            ingress_ip=server.ingress_ip,
            via_chain=server.via_chain,
        )
        return ex.submit(
            _agy_worker,
            bin_path,
            server.engine == EngineType.XRAY,
            server.import_obj,
            base_out,
            timeouts,
            ctx.agy_bin,
            print_timeout,
            agy_model=model,
            agy_semaphore=agy_semaphore,
            circuit_breaker=cb,
            stop_event=stop_event,
            registry=registry,
            use_geo_precheck=getattr(ctx, "use_geo_precheck", True),
            check_web=getattr(ctx, "check_web", False),
            chain_port=chain_port,
            geo_cache=getattr(ctx, "geo_cache", None),
        )

    try:
        fut_map = {_submit(s): s for s in representatives}
        pending = set(fut_map)
        while pending:
            if stop_event.is_set():
                interrupted = True
                registry.kill_all()
                break
            wait_res = concurrent.futures.wait(
                pending,
                timeout=0.5,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            if stop_event.is_set():
                interrupted = True
                registry.kill_all()
                break
            for fut in wait_res.done:
                pending.discard(fut)
                s = fut_map[fut]
                try:
                    outcome = fut.result()
                except Exception as e:
                    s.result = RESULT_ALIVE
                    s.note = f"agy ошибка: {e}"
                else:
                    s.apply_outcome(outcome)
                stage_counts[s.result] += 1
                completed += 1
                pbar.update(1)

                ip_key = (s.ip_out or "").strip()
                if ip_key and ip_key in ip_siblings_map:
                    for sib in ip_siblings_map[ip_key]:
                        sib.result = s.result
                        sib.note = s.note
                        sib.web_status = s.web_status
                        stage_counts[sib.result] += 1
                        completed += 1
                        pbar.update(1)
                pbar.set_postfix_str(format_live_counters(stage_counts), refresh=False)
                tracker.maybe_log(completed, counters=dict(stage_counts))
    except KeyboardInterrupt:
        interrupted = True
        logger.bind(stage=desc, completed=completed, total=total).warning("Проверка прервана пользователем")
        stop_event.set()
        registry.kill_all()
        ex.shutdown(wait=False, cancel_futures=True)
    finally:
        pbar.close()
        if interrupted or stop_event.is_set():
            interrupted = True
            stop_event.set()
            registry.kill_all()
            ex.shutdown(wait=False, cancel_futures=True)
        else:
            ex.shutdown(wait=True)

    return _StageResult(servers=candidates, count=completed, interrupted=interrupted)


def _resolve_chain_proxies(
    ctx: RuntimeContext,
    pool_for_export: list[Server],
    *,
    timeouts: ProbeTimeouts | dict[str, float],
    stop_event: threading.Event,
    registry: ProcessRegistry,
    prefer_udp: bool = False,
) -> list[Server]:
    """Подбирает входные прокси Stage 3 из пула или по всей БД Throne при явном query."""
    query = getattr(ctx, "chain_proxy", None)
    chain_proxies = select_chain_proxies(
        pool_for_export,
        top_n=getattr(ctx, "chain_top", DEFAULT_CHAIN_TOP),
        query=query,
        prefer_udp=prefer_udp,
    )
    if chain_proxies or not query or not str(query).strip():
        return chain_proxies

    safe_db = filter_insecure_servers(read_all_db_servers()).safe
    if ctx.cache:
        for s in safe_db:
            if rec := ctx.cache.get_valid_server(s):
                s.result = str(rec.get("result", ""))
                s.latency_ms = int(rec.get("latency_ms", 0))
                s.score = int(rec.get("score", 0))
    ext_matches = select_chain_proxies(safe_db, top_n=1, query=query)
    if not ext_matches:
        logger.bind(stage="stage3", query=query).warning("Прокси для Stage 3 не найден ни в пуле, ни в БД Throne")
        return []

    ext_srv, *_ = ext_matches
    if ext_srv.result not in (RESULT_OK, RESULT_ALIVE, RESULT_BLOCK):
        logger.bind(stage="stage3", host_port=ext_srv.host_port, group=ext_srv.group_name).info(
            "Проверка внешнего входного прокси Stage 3"
        )
        probe_res = _run_liveness_stage(
            [ext_srv],
            jobs=1,
            timeouts=timeouts,
            ctx=ctx,
            stop_event=stop_event,
            registry=registry,
            use_rep_filter=False,
            chain_port=None,
            desc="Stage 3: Chain Proxy",
        )
        if probe_res.interrupted or ext_srv.result not in (RESULT_OK, RESULT_ALIVE, RESULT_BLOCK):
            logger.bind(
                stage="stage3",
                host_port=ext_srv.host_port,
                reason=ext_srv.note or ext_srv.result,
            ).warning("Stage 3 пропущен: входной прокси недоступен")
            return []
    return [ext_srv]
