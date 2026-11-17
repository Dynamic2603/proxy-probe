#!/usr/bin/env python3
"""Интерфейс командной строки proxy-probe (pxp).

Многоступенчатая проверка серверов подписок (Direct TCP -> URL Liveness -> AGY -> Chain Retry).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import dataclasses
import os
import shutil
import sys
import threading
import time
from collections import Counter
from pathlib import Path

from dotenv import load_dotenv
from tqdm import tqdm

from .cache import ResultCache, default_cache_path
from .chain import DEFAULT_CHAIN_TOP, ChainBridge, select_chain_proxies
from .engines import alloc_port, ensure_binaries
from .gist import mask_gist_id, resolve_gist_id, sync_file_to_gist
from .models import (
    DEFAULT_TTLS,
    RESULT_ALIVE,
    RESULT_DEAD,
    RESULT_OK,
    STATE_ACTIVE,
    STATE_DEAD,
    STATE_DEGRADED,
    EngineType,
    ProbeOutcome,
    ProbeTimeouts,
    Server,
    ThroneGroup,
)
from .orchestrator import (
    dedupe_servers,
    gather_sources,
    interactive_select,
    pause_on_exit,
)
from .prober import (
    AGY_PRINT_TIMEOUT_DEFAULT,
    ProcessRegistry,
    QuotaCircuitBreaker,
    batch_probe_tcp,
    check_agy_health,
    detect_best_agy_model,
    enrich_cached_ok_geo,
    get_default_agy_bin,
    run_agy_probe,
    run_liveness_batch,
)
from .reporter import write_import_file, write_report
from .stats import compute_summary_stats
from .throne import (
    default_throne_dir,
    detect_throne_versions,
    read_groups,
    read_profiles_for_group,
    set_throne_dir,
)
from .ui import (
    console,
    format_cached_counters,
    format_live_counters,
    print_results_table,
    print_summary_panel,
    select_main_action_interactive,
)

__all__ = ["main"]


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="pxp",
        description="proxy-probe (pxp): проверка серверов подписок (gstatic 204 -> agy/Gemini -> Chain Retry)",
    )
    cpu_n = os.cpu_count() or 4
    default_jobs = min(32, max(8, cpu_n * 2))
    ap.add_argument(
        "--jobs",
        type=int,
        default=default_jobs,
        help=f"число параллельных проверок (по умолчанию {default_jobs})",
    )
    ap.add_argument("--subset", type=int, default=0, help="проверить только первые N серверов (0 = все)")
    ap.add_argument(
        "--group",
        type=int,
        action="append",
        default=[],
        help="id группы (можно несколько; иначе — выбор)",
    )
    ap.add_argument(
        "--no-fetch",
        action="store_true",
        help="не обновлять подписки, использовать данные из БД Throne",
    )
    ap.add_argument("--timeout", type=float, default=35.0, help="секунд таймаут на одну проверку (по умолчанию 35)")
    ap.add_argument(
        "--agy-bin",
        type=str,
        default=None,
        help="путь к agy.exe (CLI Antigravity, по умолчанию поиск в PATH и AppData)",
    )
    ap.add_argument(
        "--agy-model",
        type=str,
        default=None,
        help="модель для agy (по умолчанию автоопределение легчайшей Flash/Hydrogen модели через 'agy models')",
    )
    ap.add_argument(
        "--agy-concurrency",
        type=int,
        default=4,
        help="максимальное число одновременных процессов agy (по умолчанию 4)",
    )
    ap.add_argument(
        "--skip-precheck",
        action="store_true",
        help="пропустить предстартовую проверку доступности квоты agy",
    )
    ap.add_argument(
        "--print-timeout",
        type=str,
        default=AGY_PRINT_TIMEOUT_DEFAULT,
        help="--print-timeout для agy (например 45s)",
    )
    ap.add_argument("--out", type=Path, default=None, help="каталог для отчётов (по умолчанию каталог запуска)")
    ap.add_argument("--cache", type=Path, default=None, help="путь к кэшу результатов (по умолчанию results.json)")
    ap.add_argument(
        "--ttl-ok",
        type=int,
        default=DEFAULT_TTLS[RESULT_OK],
        help=f"TTL кэша AGY-OK (сек, default {DEFAULT_TTLS[RESULT_OK] // 3600}ч; 0 = вечно)",
    )
    ap.add_argument(
        "--ttl-alive",
        type=int,
        default=DEFAULT_TTLS[RESULT_ALIVE],
        help=f"TTL кэша ALIVE (сек, default {DEFAULT_TTLS[RESULT_ALIVE] // 3600}ч; 0 = вечно)",
    )
    ap.add_argument(
        "--ttl-blocked",
        type=int,
        default=DEFAULT_TTLS["AGY-BLOCK"],
        help=f"TTL кэша AGY-BLOCK (сек, default {DEFAULT_TTLS['AGY-BLOCK'] // 86400}д; 0 = вечно)",
    )
    ap.add_argument(
        "--ttl-dead",
        type=int,
        default=DEFAULT_TTLS[RESULT_DEAD],
        help=f"TTL кэша DEAD (сек, default {DEFAULT_TTLS[RESULT_DEAD] // 3600}ч; 0 = вечно)",
    )
    ap.add_argument(
        "--throne-dir",
        type=Path,
        default=None,
        help="путь к каталогу Throne (по умолчанию автоопределение: %%LOCALAPPDATA%%\\Throne или %%APPDATA%%\\Throne)",
    )
    ap.add_argument("--no-cache", action="store_true", help="не читать и не сохранять кэш результатов")
    ap.add_argument("--refresh-cache", action="store_true", help="принудительно перепроверить серверы из кэша")
    ap.add_argument(
        "--refresh-dead",
        action="store_true",
        help="принудительно перепроверить серверы со статусом DEAD из кэша (сохраняя AGY-OK, ALIVE и AGY-BLOCK)",
    )
    ap.add_argument(
        "--clear-dead",
        action="store_true",
        help="удалить из кэша results.json все записи со статусом DEAD и сразу завершить работу",
    )
    ap.add_argument(
        "--no-tcp-prefilter",
        action="store_true",
        help="отключить быстрый предварительный L4 TCP-фильтр (Stage 0)",
    )
    ap.add_argument(
        "--tcp-timeout",
        type=float,
        default=1.5,
        help="таймаут L4 TCP-хэндшейка для Stage 0 (сек, по умолчанию 1.5)",
    )
    ap.add_argument(
        "--tcp-concurrency",
        type=int,
        default=200,
        help="число параллельных потоков L4 TCP-фильтра (по умолчанию 200)",
    )
    ap.add_argument(
        "--preflight-timeout",
        type=float,
        default=2.5,
        help="таймаут HTTP liveness-проверки туннеля по gstatic.com/generate_204 (сек, по умолчанию 2.5)",
    )
    ap.add_argument(
        "--no-rep-filter",
        action="store_true",
        help="отключить предварительную фильтрацию хостов по представителям эндпоинтов",
    )
    ap.add_argument(
        "--no-geo-precheck",
        action="store_true",
        help="отключить быстрый предварительный отсев геоблоков Google до запуска agy (Geo Precheck)",
    )
    ap.add_argument(
        "--geo-precheck-timeout",
        type=float,
        default=2.5,
        help="таймаут быстрого предфильтра геоблока в секундах (по умолчанию 2.5)",
    )
    ap.add_argument(
        "--check-web",
        action="store_true",
        help="дополнительно проверять доступность gemini.google.com и выявлять капчу",
    )
    ap.add_argument(
        "--chain",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="перепроверять упавшие (DEAD) серверы через цепочку живых прокси в Stage 3 (отключение: --no-chain)",
    )
    ap.add_argument(
        "--chain-proxy",
        type=str,
        default=None,
        help="явный выбор входного прокси для цепочки Stage 3 (номер индекса, host:port или подстрока имени)",
    )
    ap.add_argument(
        "--chain-top",
        type=int,
        default=DEFAULT_CHAIN_TOP,
        help=f"число лучших живых прокси для группы автовыбора urltest в Stage 3 (по умолчанию {DEFAULT_CHAIN_TOP})",
    )
    ap.add_argument(
        "--table",
        choices=["ok", "all", "none"],
        default="ok",
        help="какие серверы выводить в итоговую таблицу консоли (ok - только рабочие, all - все, none - скрыть)",
    )
    ap.add_argument(
        "--table-limit",
        type=int,
        default=20,
        help="максимальное число строк в итоговой таблице консоли (0 = без ограничений, по умолчанию 20)",
    )
    ap.add_argument(
        "--gist",
        dest="gist_id",
        metavar="ID",
        default=None,
        help="ID GitHub Secret Gist для автоматической публикации proxy-ok.txt (или переменная PROXY_PROBE_GIST_ID)",
    )
    ap.add_argument("--no-pause", action="store_true", help="не ждать нажатия Enter перед выходом")
    return ap


def _resolve_agy_bin(args_agy_bin: str | None) -> str:
    agy_raw = args_agy_bin or os.environ.get("AGY_BIN") or get_default_agy_bin()
    agy_candidate = Path(agy_raw)
    if agy_candidate.is_file():
        return str(agy_candidate.resolve())
    which_path = shutil.which(agy_raw)
    if which_path and Path(which_path).is_file():
        return str(Path(which_path).resolve())
    raise SystemExit(f"agy.exe не найден: {agy_raw} (задайте --agy-bin или AGY_BIN)")


@dataclasses.dataclass
class RuntimeContext:
    agy_bin: str
    agy_model: str | None
    agy_concurrency: int
    initial_circuit_breaker: QuotaCircuitBreaker | None
    cache: ResultCache | None
    cache_path: Path
    ttl_map: dict[str, int]
    report_path: Path
    import_path: Path
    ver_sb: str
    ver_xr: str
    sb_exe: Path
    xr_exe: Path
    alive_path: Path = dataclasses.field(default_factory=lambda: Path("proxy-alive.txt"))
    use_tcp_prefilter: bool = True
    tcp_timeout: float = 1.5
    tcp_concurrency: int = 100
    preflight_timeout: float = 2.5
    use_rep_filter: bool = True
    use_geo_precheck: bool = True
    geo_precheck_timeout: float = 2.5
    check_web: bool = False
    chain: bool = True
    chain_proxy: str | None = None
    chain_top: int = DEFAULT_CHAIN_TOP
    table_mode: str = "ok"
    table_limit: int = 20
    gist_id: str | None = None


def _setup_environment(args: argparse.Namespace) -> RuntimeContext:
    agy_bin = _resolve_agy_bin(args.agy_bin)
    console.print(f"Пробер agy: {agy_bin}")

    cache_path = Path(args.cache) if args.cache else default_cache_path()
    ttl_map = {
        RESULT_OK: args.ttl_ok,
        RESULT_ALIVE: getattr(args, "ttl_alive", DEFAULT_TTLS[RESULT_ALIVE]),
        "AGY-BLOCK": args.ttl_blocked,
        RESULT_DEAD: args.ttl_dead,
    }
    cache = ResultCache.from_file(path=cache_path, ttl_map=ttl_map) if not args.no_cache else None

    if cache:
        ttl_txt = ", ".join(f"{k}={v // 3600}ч" if v > 0 else f"{k}=∞" for k, v in ttl_map.items())
        console.print(f"Кэш: {cache_path} (записей: {len(cache.entries)}, TTL: {ttl_txt})")
        with contextlib.suppress(Exception):
            enr = enrich_cached_ok_geo(cache)
            if enr > 0:
                console.print(f"Кэш: обогащено гео-данными {enr} записей")

    agy_model = args.agy_model or detect_best_agy_model(agy_bin, cache=cache)
    if agy_model:
        console.print(f"Модель agy: {agy_model}")

    initial_cb: QuotaCircuitBreaker | None = None
    if not args.skip_precheck:
        health = check_agy_health(agy_bin, model=agy_model)
        if not health.healthy:
            initial_cb = QuotaCircuitBreaker()
            initial_cb.trip(health.quota_info.clean_note)
            console.print(
                f"\n[bold yellow]⚠️ Внимание: квота agy исчерпана ({health.quota_info.clean_note})![/bold yellow]"
            )
            console.print(
                "[dim]Проверка будет выполнена в режиме Liveness/Geo (формирование proxy-alive.txt без agy).[/dim]"
            )

    out_dir = args.out or Path.cwd()
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "report.md"
    import_path = out_dir / "proxy-ok.txt"
    alive_path = out_dir / "proxy-alive.txt"

    versions = detect_throne_versions(default_throne_dir())
    console.print(f"Версии движков Throne: sing-box v{versions.singbox}, Xray v{versions.xray}")

    binaries = ensure_binaries(versions.singbox, versions.xray, force=False)
    console.print(f"Движки: {binaries.singbox}, {binaries.xray}")

    gist_id = resolve_gist_id(getattr(args, "gist_id", None))
    if gist_id:
        console.print(f"Синхронизация Gist: включена (ID: {mask_gist_id(gist_id)})")

    return RuntimeContext(
        agy_bin=agy_bin,
        agy_model=agy_model,
        agy_concurrency=args.agy_concurrency,
        initial_circuit_breaker=initial_cb,
        cache=cache,
        cache_path=cache_path,
        ttl_map=ttl_map,
        report_path=report_path,
        import_path=import_path,
        ver_sb=versions.singbox,
        ver_xr=versions.xray,
        sb_exe=binaries.singbox,
        xr_exe=binaries.xray,
        alive_path=alive_path,
        use_tcp_prefilter=not getattr(args, "no_tcp_prefilter", False),
        tcp_timeout=float(getattr(args, "tcp_timeout", 1.5)),
        tcp_concurrency=int(getattr(args, "tcp_concurrency", 100)),
        preflight_timeout=float(getattr(args, "preflight_timeout", 2.5)),
        use_rep_filter=not getattr(args, "no_rep_filter", False),
        use_geo_precheck=not getattr(args, "no_geo_precheck", False),
        geo_precheck_timeout=float(getattr(args, "geo_precheck_timeout", 2.5)),
        check_web=bool(getattr(args, "check_web", False)),
        chain=bool(getattr(args, "chain", True)),
        chain_proxy=getattr(args, "chain_proxy", None),
        chain_top=int(getattr(args, "chain_top", DEFAULT_CHAIN_TOP)),
        table_mode=str(getattr(args, "table", "ok")),
        table_limit=int(getattr(args, "table_limit", 20)),
        gist_id=gist_id,
    )


@dataclasses.dataclass(frozen=True, slots=True)
class ServerSelection:
    servers: list[Server]
    to_probe: list[Server]
    cached_counts: dict[str, int]
    cached_unique_hosts: dict[str, set[str]]
    warnings: list[str]


@dataclasses.dataclass(frozen=True, slots=True)
class PoolProbeSummary:
    completed: int
    interrupted: bool


@dataclasses.dataclass(frozen=True, slots=True)
class _StageResult:
    servers: list[Server]
    count: int
    interrupted: bool


def _collect_and_select_servers(
    args: argparse.Namespace,
    groups: list[ThroneGroup],
    cache: ResultCache | None,
    ttl_map: dict[str, int],
) -> ServerSelection | None:
    selected = {int(x) for x in args.group}
    if not selected:
        counts: dict[int, int] = {}
        for g in groups:
            counts[g.id] = len(read_profiles_for_group(g.id, g.name))
        selected = interactive_select(groups, counts)
        if not selected:
            return None

    gathered = gather_sources(
        groups,
        selected,
        no_fetch=args.no_fetch,
    )
    servers = dedupe_servers(gathered.servers)
    if args.subset > 0:
        servers = servers[: args.subset]

    for i, s in enumerate(servers, 1):
        s.index = i

    cached_counts: dict[str, int] = {}
    cached_unique_hosts: dict[str, set[str]] = {}
    to_probe: list[Server] = []

    for s in servers:
        rec = cache.get_valid_server(s) if (cache and not args.refresh_cache) else None
        if rec and getattr(args, "refresh_dead", False) and rec.get("result") == RESULT_DEAD:
            rec = None
        if rec:
            res = str(rec.get("result", ""))
            is_alive = res in (RESULT_OK, RESULT_ALIVE)
            s.result = res
            s.country = str(rec.get("country", ""))
            s.ip_out = str(rec.get("ip_out", ""))
            s.country_code = str(rec.get("country_code", ""))
            s.city = str(rec.get("city", ""))
            s.org = str(rec.get("org", ""))
            s.latency_ms = int(rec.get("latency_ms", 0))
            s.note = str(rec.get("note", ""))
            s.score = int(rec.get("score", 70 if is_alive else 0))
            s.state = str(rec.get("state", STATE_ACTIVE if is_alive else STATE_DEAD))
            s.consecutive_fails = int(rec.get("consecutive_fails", 0))
            s.web_status = str(rec.get("web_status", ""))
            s.ingress_country_code = str(rec.get("ingress_country_code", ""))
            s.ingress_ip = str(rec.get("ingress_ip", ""))
            s.via_chain = bool(rec.get("via_chain", False))
            s.was_agy_ok = bool(rec.get("was_agy_ok", res == RESULT_OK or bool(rec.get("last_ok"))))
            s.from_cache = True
            cached_counts[res] = cached_counts.get(res, 0) + 1
            cached_unique_hosts.setdefault(res, set()).add(s.host_port)
        else:
            to_probe.append(s)

    return ServerSelection(
        servers=servers,
        to_probe=to_probe,
        cached_counts=cached_counts,
        cached_unique_hosts=cached_unique_hosts,
        warnings=gathered.warnings,
    )


LIVENESS_BATCH_SIZE: int = 64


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
    )


def _chunk_servers_by_engine(
    servers: list[Server],
    batch_size: int = LIVENESS_BATCH_SIZE,
) -> list[list[Server]]:
    """Группирует серверы по типу движка в пачки фиксированного размера для пакетного запуска."""
    sb_servers = [s for s in servers if s.engine != EngineType.XRAY]
    xr_servers = [s for s in servers if s.engine == EngineType.XRAY]
    step = max(1, batch_size)
    batches: list[list[Server]] = []
    for group in (sb_servers, xr_servers):
        for i in range(0, len(group), step):
            batches.append(group[i : i + step])
    return batches


def _is_chain_retry_candidate(server: Server) -> bool:
    """Отбирает для Stage 3 серверы с открытым TCP-портом, чей туннель был сброшен DPI на Stage 1."""
    if server.result != RESULT_DEAD:
        return False
    note = (server.note or "").lower()
    return "preflight:" in note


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
    )


def _run_tcp_stage(
    candidates: list[Server],
    *,
    timeout: float,
    max_workers: int,
    stop_event: threading.Event,
    chain_port: int | None = None,
    desc: str = "Stage 0: L4 TCP",
) -> _StageResult:
    tcp_endpoints = {(s.server, s.server_port) for s in candidates if s.is_tcp_protocol}
    if not tcp_endpoints:
        return _StageResult(servers=list(candidates), count=0, interrupted=False)

    t0_tcp = time.perf_counter()
    pbar_tcp = tqdm(
        total=len(tcp_endpoints),
        desc=desc,
        unit="host",
        dynamic_ncols=True,
    )
    try:
        tcp_results = batch_probe_tcp(
            tcp_endpoints,
            timeout=timeout,
            max_workers=max_workers,
            stop_event=stop_event,
            progress_callback=lambda _c, _t: pbar_tcp.update(1),
            chain_port=chain_port,
        )
    except KeyboardInterrupt:
        stop_event.set()
        pbar_tcp.close()
        return _StageResult(servers=[], count=0, interrupted=True)
    finally:
        pbar_tcp.close()

    dt_tcp = time.perf_counter() - t0_tcp
    dead_cnt = 0
    survivors: list[Server] = []
    for s in candidates:
        if s.is_tcp_protocol:
            res = tcp_results.get((s.server, s.server_port))
            if res is not None and not res.alive:
                if chain_port is None:
                    s.result = RESULT_DEAD
                    s.latency_ms = res.latency_ms
                    s.note = res.note
                dead_cnt += 1
                continue
        survivors.append(s)

    if dead_cnt and chain_port is None:
        dead_endpoints_cnt = sum(1 for r in tcp_results.values() if not r.alive)
        console.print(
            f"[dim]L4 TCP-предфильтр: проверено {len(tcp_endpoints)} эндпоинтов, "
            f"отсеяно {dead_cnt} серверов ({dead_endpoints_cnt} узлов) за {dt_tcp:.1f} с[/dim]"
        )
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
) -> _StageResult:
    if not candidates or stop_event.is_set():
        return _StageResult(servers=[], count=0, interrupted=False)

    total = len(candidates)
    completed = 0
    interrupted = False
    alive_servers: list[Server] = []
    stage_counts: Counter[str] = Counter()
    pbar = tqdm(total=total, desc=desc, unit="srv", dynamic_ncols=True)
    pbar.set_postfix_str(format_live_counters(stage_counts), refresh=True)

    batch_size = max(1, min(LIVENESS_BATCH_SIZE, max(16, jobs * 2)))
    parallel_batches = 4 if jobs >= 8 else max(1, jobs)
    use_geo_precheck = bool(getattr(ctx, "use_geo_precheck", True))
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
        )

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

    def _run_batch_wave(
        wave_servers: list[Server],
        siblings_map: dict[tuple[str, int], list[Server]] | None = None,
    ) -> list[Server]:
        nonlocal completed
        surviving_siblings: list[Server] = []
        batches = _chunk_servers_by_engine(wave_servers, batch_size=batch_size)
        fut_map = {_submit_batch(b): b for b in batches}
        for fut in concurrent.futures.as_completed(fut_map):
            srv_batch = fut_map[fut]
            if stop_event.is_set():
                break
            try:
                outcomes = fut.result()
            except Exception as exc:
                outcomes = [
                    ProbeOutcome(result=RESULT_DEAD, note=f"ошибка: {exc}", via_chain=chain_port is not None)
                    for _ in srv_batch
                ]
            for s, out in zip(srv_batch, outcomes, strict=True):
                _apply_outcome(s, out)
                if siblings_map is not None:
                    ep = (s.server, s.server_port)
                    if ep in siblings_map:
                        if out.result == RESULT_DEAD:
                            for sib in siblings_map[ep]:
                                if chain_port is None:
                                    sib.result = RESULT_DEAD
                                    sib.latency_ms = s.latency_ms
                                    sib.note = f"отсев по узлу ({s.note})"
                                stage_counts[RESULT_DEAD] += 1
                                completed += 1
                                pbar.update(1)
                        else:
                            surviving_siblings.extend(siblings_map[ep])
            pbar.set_postfix_str(format_live_counters(stage_counts), refresh=False)
        return surviving_siblings

    try:
        if use_rep_filter:
            ep_to_servers: dict[tuple[str, int], list[Server]] = {}
            for s in candidates:
                ep_to_servers.setdefault((s.server, s.server_port), []).append(s)

            representatives: list[Server] = []
            siblings_map: dict[tuple[str, int], list[Server]] = {}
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
        console.print(
            f"\n[bold yellow]Прерывание (Ctrl+C). Остановка задач "
            f"(завершено {completed}/{total})...[/bold yellow]"
        )
        stop_event.set()
        registry.kill_all()
        ex.shutdown(wait=False, cancel_futures=True)
    finally:
        pbar.close()
        if interrupted:
            stop_event.set()
            registry.kill_all()
            ex.shutdown(wait=False, cancel_futures=True)
        else:
            ex.shutdown(wait=True)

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
    pbar = tqdm(total=total, desc=desc, unit="srv", dynamic_ncols=True)
    pbar.set_postfix_str(format_live_counters(stage_counts), refresh=True)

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
        )

    try:
        fut_map = {_submit(s): s for s in representatives}
        for fut in concurrent.futures.as_completed(fut_map):
            s = fut_map[fut]
            if stop_event.is_set():
                break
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
    except KeyboardInterrupt:
        interrupted = True
        console.print(
            f"\n[bold yellow]Прерывание (Ctrl+C). Остановка задач "
            f"(завершено {completed}/{total})...[/bold yellow]"
        )
        stop_event.set()
        registry.kill_all()
        ex.shutdown(wait=False, cancel_futures=True)
    finally:
        pbar.close()
        if interrupted:
            stop_event.set()
            registry.kill_all()
            ex.shutdown(wait=False, cancel_futures=True)
        else:
            ex.shutdown(wait=True)

    return _StageResult(servers=candidates, count=completed, interrupted=interrupted)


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
) -> PoolProbeSummary:
    cb = circuit_breaker or ctx.initial_circuit_breaker
    cache_line = format_cached_counters(cached_counts or {}, cached_unique_hosts=cached_unique_hosts)
    if cache_line:
        console.print(f"[dim]{cache_line}[/dim]")

    if not to_probe:
        return PoolProbeSummary(completed=0, interrupted=False)

    registry = ProcessRegistry()
    stop_event = threading.Event()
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
            chain_port=None,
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
        return PoolProbeSummary(completed=completed_count, interrupted=True)

    pool_for_export = all_servers if all_servers is not None else to_probe
    if getattr(ctx, "alive_path", None) and alive_direct:
        with contextlib.suppress(OSError):
            write_import_file(ctx.cache, ctx.alive_path, fallback_servers=pool_for_export, alive_only=True)

    # Stage 2: Прямая проверка живых серверов на работу с Gemini API (agy)
    if alive_direct and not stop_event.is_set():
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
            return PoolProbeSummary(completed=completed_count, interrupted=True)
        if getattr(ctx, "import_path", None):
            with contextlib.suppress(OSError):
                write_import_file(ctx.cache, ctx.import_path, fallback_servers=pool_for_export, alive_only=False)

    # Stage 3: Пакетная перепроверка сброшенных DPI серверов (с открытым TCP) через мост цепочки
    dead_candidates = [s for s in to_probe if _is_chain_retry_candidate(s)]
    if getattr(ctx, "chain", True) and dead_candidates and not stop_event.is_set():
        chain_proxies = select_chain_proxies(
            pool_for_export,
            top_n=getattr(ctx, "chain_top", DEFAULT_CHAIN_TOP),
            query=getattr(ctx, "chain_proxy", None),
        )
        if chain_proxies:
            proxy_labels = ", ".join(s.host_port for s in chain_proxies[:3])
            more = f" +{len(chain_proxies) - 3}" if len(chain_proxies) > 3 else ""
            console.print(
                f"[dim]Stage 3 (Chain Retry): мост через {len(chain_proxies)} прокси "
                f"({proxy_labels}{more}) для {len(dead_candidates)} серверов...[/dim]"
            )
            start_tm = timeouts.start if isinstance(timeouts, ProbeTimeouts) else float(timeouts.get("start", 12.0))
            try:
                with ChainBridge(
                    chain_proxies,
                    sb_exe=ctx.sb_exe,
                    xr_exe=ctx.xr_exe,
                    start_timeout=start_tm,
                ) as bridge:
                    stage3a_res = _run_liveness_stage(
                        dead_candidates,
                        jobs=jobs,
                        timeouts=timeouts,
                        ctx=ctx,
                        stop_event=stop_event,
                        registry=registry,
                        use_rep_filter=use_rep_filter,
                        chain_port=bridge.port,
                        desc="Stage 3a: Chain URL",
                    )
                    interrupted = stage3a_res.interrupted
                    if not interrupted and stage3a_res.servers:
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
                console.print(f"[yellow]⚠️ Stage 3 пропущен: не удалось запустить мост цепочки ({exc})[/yellow]")

    return PoolProbeSummary(completed=completed_count, interrupted=interrupted)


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
) -> bool:
    """Синхронизирует и сохраняет кэш. Возвращает True, если сработал предохранитель сбоя сети."""
    if not ctx.cache:
        return False
    for s in servers:
        ctx.cache.enrich_from_server(s)

    outage_detected = _is_mass_network_outage(to_probe)
    if outage_detected:
        console.print(
            "[bold yellow]⚠️ Внимание: 100% проверенных серверов вернули DEAD. "
            "Возможен обрыв локальной сети или активный мёртвый прокси — "
            "штрафные баллы для ранее рабочих узлов в кэше не начислены.[/bold yellow]"
        )

    for s in to_probe:
        if not s.result:
            continue
        if outage_detected and s.result == RESULT_DEAD:
            cur = ctx.cache.entries.get(s.cache_key)
            if cur and (
                cur.get("state") in (STATE_ACTIVE, STATE_DEGRADED)
                or cur.get("result") in (RESULT_OK, RESULT_ALIVE)
            ):
                continue
        ctx.cache.update_from_server(s)

    ctx.cache.save()
    suffix = f" ({label})" if label else ""
    console.print(f"[dim]Кэш сохранён{suffix}: {ctx.cache_path} (записей: {len(ctx.cache.entries)})[/dim]")
    return outage_detected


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
) -> None:
    if interrupted:
        warnings = list(warnings)
        warnings.append("Проверка была прервана пользователем (Ctrl+C). Часть серверов не проверена.")

    if circuit_breaker and circuit_breaker.is_tripped:
        warnings = list(warnings)
        warnings.append(
            f"Во время проверки была исчерпана индивидуальная квота agy ({circuit_breaker.reason}). "
            f"Последующие проверки agy пропущены, живые туннели сохранены в proxy-alive.txt."
        )

    outage_detected = _sync_and_save_cache(ctx, servers, to_probe)
    if outage_detected:
        warnings = list(warnings)
        warnings.append(
            "Все проверенные узлы вернули DEAD (возможен сбой локальной сети или родительского прокси). "
            "Деградация ранее рабочих узлов в кэше была заблокирована предохранителем."
        )

    cache_note = ""
    if ctx.cache:
        ttl_txt = ", ".join(
            f"{k}: {v // 3600} ч" if v > 0 else f"{k}: не устаревает" for k, v in ctx.ttl_map.items()
        )
        cache_note = (
            f"Серверы с кешируемыми результатами (AGY-OK/ALIVE/AGY-BLOCK/DEAD) берутся из кэша ({ctx.cache_path}) "
            f"и не перепроверяются до истечения TTL по типу: {ttl_txt}; "
            f"принудительная перепроверка всех — с --refresh-cache, только упавших (DEAD) — с --refresh-dead."
        )

    stats = compute_summary_stats(servers)
    write_report(
        servers,
        ctx.report_path,
        ctx.ver_sb,
        ctx.ver_xr,
        warnings,
        dt,
        cached_counts=cached_counts,
        cache_note=cache_note,
        cached_unique_hosts=cached_unique_hosts,
        stats=stats,
    )
    alive_counts = write_import_file(
        ctx.cache,
        ctx.alive_path,
        fallback_servers=servers,
        alive_only=True,
    )
    ok_counts = write_import_file(
        ctx.cache,
        ctx.import_path,
        fallback_servers=servers,
        alive_only=False,
    )

    gist_res = None
    if ctx.gist_id:
        gist_res = sync_file_to_gist(
            ctx.import_path,
            ctx.gist_id,
            alive_file_path=ctx.alive_path,
        )

    print_results_table(servers, mode=ctx.table_mode, limit=ctx.table_limit)
    print_summary_panel(
        servers,
        cached_counts,
        ctx.report_path,
        ctx.import_path,
        ok_counts.singbox,
        ok_counts.xray,
        dt,
        cached_unique_hosts=cached_unique_hosts,
        stats=stats,
        gist_res=gist_res,
        alive_path=ctx.alive_path,
        alive_counts=alive_counts,
    )


def _run_clear_dead(args: argparse.Namespace) -> None:
    cache_path = Path(args.cache) if getattr(args, "cache", None) else default_cache_path()
    if not cache_path.is_file():
        console.print(f"[yellow]Файл кэша {cache_path} не найден.[/yellow]")
        return
    cache = ResultCache.from_file(path=cache_path)
    removed = cache.clear_dead()
    console.print(
        f"[green]✓ Из кэша {cache_path.name} удалено {removed} записей со статусом DEAD. "
        f"Осталось записей: {len(cache.entries)}.[/green]"
    )


def _run_probe_pipeline(args: argparse.Namespace, *, interactive_loop: bool = False) -> None:
    if args.throne_dir:
        set_throne_dir(args.throne_dir)

    ctx = _setup_environment(args)

    groups = read_groups()
    if not groups:
        raise SystemExit("В БД Throne нет активных групп")

    selection = _collect_and_select_servers(args, groups, ctx.cache, ctx.ttl_map)
    if selection is None:
        console.print("Ничего не выбрано.")
        if not interactive_loop:
            pause_on_exit(args.no_pause)
        return

    servers = selection.servers
    to_probe = selection.to_probe
    cached_counts = selection.cached_counts
    cached_unique_hosts = selection.cached_unique_hosts
    warnings = selection.warnings
    timeouts = ProbeTimeouts(
        start=min(args.timeout, 12.0),
        preflight=args.preflight_timeout,
        geo_precheck=args.geo_precheck_timeout,
        probe=args.timeout,
        geo=min(args.timeout, 10.0),
        web_check=3.5,
    )
    print_timeout = args.print_timeout
    if print_timeout == AGY_PRINT_TIMEOUT_DEFAULT and args.timeout != 35.0:
        print_timeout = f"{int(args.timeout)}s"
    t0 = time.time()

    circuit_breaker = ctx.initial_circuit_breaker or QuotaCircuitBreaker()
    summary = _execute_probe_pool(
        to_probe=to_probe,
        jobs=args.jobs,
        timeouts=timeouts,
        ctx=ctx,
        print_timeout=print_timeout,
        cached_counts=cached_counts,
        circuit_breaker=circuit_breaker,
        cached_unique_hosts=cached_unique_hosts,
        all_servers=servers,
    )

    dt = time.time() - t0

    _finalize_and_report(
        ctx=ctx,
        servers=servers,
        to_probe=to_probe,
        warnings=warnings,
        dt=dt,
        cached_counts=cached_counts,
        interrupted=summary.interrupted,
        circuit_breaker=circuit_breaker,
        cached_unique_hosts=cached_unique_hosts,
    )

    if summary.interrupted:
        if not interactive_loop:
            sys.exit(130)
        return

    if not interactive_loop:
        pause_on_exit(args.no_pause)


def _has_direct_cli_mode(args: argparse.Namespace, raw_argv: list[str]) -> bool:
    """Определяет, передан ли явный режим запуска через аргументы CLI."""
    if (
        getattr(args, "clear_dead", False)
        or getattr(args, "group", None)
        or getattr(args, "subset", 0) > 0
        or getattr(args, "refresh_cache", False)
        or getattr(args, "refresh_dead", False)
    ):
        return True
    return bool(raw_argv)


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    args = build_arg_parser().parse_args(raw_argv)

    for stream in (sys.stdout, sys.stderr):
        recfg = getattr(stream, "reconfigure", None)
        if recfg is not None:
            with contextlib.suppress(ValueError):
                recfg(encoding="utf-8", errors="replace")

    if getattr(args, "clear_dead", False):
        _run_clear_dead(args)
        return 0

    if _has_direct_cli_mode(args, raw_argv) or not (sys.stdin and sys.stdin.isatty()):
        _run_probe_pipeline(args, interactive_loop=False)
        return 0

    while True:
        action = select_main_action_interactive()
        if action == "exit":
            break
        if action == "probe":
            _run_probe_pipeline(args, interactive_loop=True)
        elif action == "clear_dead":
            _run_clear_dead(args)
    return 0


def cli_entrypoint() -> None:
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except SystemExit as exc:
        if exc.code not in (0, 130, None):
            if isinstance(exc.code, str):
                console.print(f"\n[bold red]Ошибка: {exc.code}[/bold red]")
            if "--no-pause" not in sys.argv:
                pause_on_exit()
        raise
    except Exception:
        import traceback

        traceback.print_exc()
        if "--no-pause" not in sys.argv:
            pause_on_exit()
        sys.exit(1)


if __name__ == "__main__":
    cli_entrypoint()
