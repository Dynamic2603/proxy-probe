#!/usr/bin/env python3
"""Интерфейс командной строки proxy-probe (pxp).

Многоступенчатая проверка серверов подписок (Direct TCP -> URL Liveness -> AGY -> Chain Retry).
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import signal
import sys
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator

from dotenv import load_dotenv
from loguru import logger

from .cache import ResultCache, default_cache_path
from .cli_args import _GROUP_TOKEN_RE, LIVENESS_BATCH_SIZE, _ExtendGroupIdsAction, build_arg_parser
from .cli_pool import _execute_probe_pool
from .cli_report import (
    MIN_PROBED_FOR_OUTAGE_GUARD,
    _finalize_and_report,
    _is_mass_network_outage,
    _sync_and_save_cache,
)
from .cli_runtime import (
    PoolProbeSummary,
    RuntimeContext,
    ServerSelection,
    _apply_interactive_options,
    _build_ttl_map,
    _collect_and_select_servers,
    _load_default_selected_groups,
    _resolve_agy_bin,
    _resolve_bool_option,
    _resolve_gemini_api_key,
    _resolve_log_level,
    _resolve_log_path,
    _resolve_ttl_value,
    _setup_environment,
    _StageResult,
    _suggested_chain_proxies,
)
from .cli_stages import (
    _agy_worker,
    _chunk_servers_by_engine,
    _is_chain_retry_candidate,
    _is_tcp_dead_chain_candidate,
    _liveness_batch_worker,
    _resolve_chain_proxies,
    _run_agy_stage,
    _run_liveness_stage,
    _run_tcp_stage,
)
from .conf import LOCAL_CONF_GROUP_ID, default_conf_dir, load_conf_servers
from .engines import default_data_dir, ensure_binaries, project_root
from .logging import (
    configure_logging,
    parse_log_level,
)
from .models import (
    ProbeTimeouts,
    Server,
    Stage2Mode,
    ThroneGroup,
    Visibility,
)
from .orchestrator import (
    pause_on_exit,
)
from .prober import (
    AGY_PRINT_TIMEOUT_DEFAULT,
    ProcessRegistry,
    QuotaCircuitBreaker,
    detect_best_agy_model,
)
from .run_state import (
    clear_run_state,
    compute_scope_hash,
    compute_subs_fingerprint,
    default_run_state_path,
    load_run_state,
    merge_resumed_servers,
    server_needs_probe,
)
from .sources import (
    POOL_GROUP_ID,
    WARP_GROUP_ID,
    build_cli_url_groups,
    default_subs_path,
    extract_pool_servers,
    load_subscriptions_file,
    load_warp_source_servers,
)
from .throne import (
    default_throne_dir,
    detect_throne_versions,
    read_groups,
    set_throne_dir,
)
from .ui import (
    prompt_resume_interactive,
    prompt_warp_options_interactive,
    select_main_action_interactive,
)
from .warp import (
    WARP_OUTPUT_FILENAME,
    WarpGenConfig,
    run_warp_pipeline,
)


def _run_clear_dead(args: argparse.Namespace) -> None:
    cache_path = Path(args.cache) if getattr(args, "cache", None) else default_cache_path()
    if not cache_path.is_file():
        logger.bind(cache_path=str(cache_path)).warning("Файл кэша не найден")
        return
    cache = ResultCache.from_file(path=cache_path)
    removed = cache.clear_dead()
    logger.bind(cache_path=str(cache_path), removed=removed, remaining=len(cache.entries)).info(
        "Очистка кэша от DEAD завершена"
    )


def _run_warp_generation(args: argparse.Namespace, *, interactive: bool = False) -> None:
    if getattr(args, "throne_dir", None):
        set_throne_dir(args.throne_dir)

    if interactive:
        opts = prompt_warp_options_interactive()
        if opts is None:
            return
        count = opts.count
        awg = opts.awg
        check_agy = opts.check_agy
    else:
        count = max(1, int(getattr(args, "warp_count", 12)))
        awg = not bool(getattr(args, "warp_no_awg", False))
        check_agy = bool(getattr(args, "warp_agy", False))

    out_dir = getattr(args, "out", None) or default_data_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = _resolve_log_path(args, out_dir)
    if log_path is not None:
        with contextlib.suppress(ValueError):
            configure_logging(level=parse_log_level(_resolve_log_level(args)), log_file=log_path)

    versions = detect_throne_versions(default_throne_dir())
    binaries = ensure_binaries(versions.singbox, versions.xray, force=False)
    out_path = out_dir / WARP_OUTPUT_FILENAME
    cache_path = Path(args.cache) if getattr(args, "cache", None) else (
        out_dir / "results.json" if getattr(args, "out", None) else default_cache_path()
    )

    agy_bin = ""
    agy_model = ""
    if check_agy:
        agy_bin = _resolve_agy_bin(getattr(args, "agy_bin", None))
        cache = ResultCache.from_file(path=cache_path) if cache_path.is_file() else None
        agy_model = str(getattr(args, "agy_model", None) or detect_best_agy_model(agy_bin, cache=cache) or "")

    registry = ProcessRegistry()
    stop_event = threading.Event()
    probe_timeout = float(getattr(args, "timeout", 60.0))
    print_timeout = str(getattr(args, "print_timeout", AGY_PRINT_TIMEOUT_DEFAULT))
    if print_timeout == AGY_PRINT_TIMEOUT_DEFAULT and probe_timeout != 60.0:
        print_timeout = f"{int(probe_timeout)}s"
    try:
        run_warp_pipeline(
            WarpGenConfig(
                count=count,
                awg=awg,
                check_agy=check_agy,
                out_path=out_path,
                preflight_timeout=float(getattr(args, "preflight_timeout", 5.0)),
                use_payload_check=not bool(getattr(args, "no_payload_check", False)),
                payload_timeout=float(getattr(args, "payload_timeout", 8.0)),
                probe_timeout=probe_timeout,
                print_timeout=print_timeout,
            ),
            bins=binaries,
            agy_bin=agy_bin,
            agy_model=agy_model,
            cache_path=cache_path,
            stop_event=stop_event,
            registry=registry,
        )
    except KeyboardInterrupt:
        stop_event.set()
        registry.kill_all()
        logger.bind(stage="warp").warning("Генерация WARP прервана пользователем")
    except Exception as exc:
        logger.bind(stage="warp", error=str(exc)).exception("Ошибка генерации WARP")
    finally:
        registry.kill_all()
        if not interactive:
            pause_on_exit(getattr(args, "no_pause", False))


def _run_probe_pipeline(args: argparse.Namespace, *, interactive_loop: bool = False) -> None:
    run_args = argparse.Namespace(**vars(args))
    if run_args.throne_dir:
        set_throne_dir(run_args.throne_dir)

    out_dir_preview = run_args.out or default_data_dir()
    ttl_map = _build_ttl_map(run_args)
    cache_path_preview = (
        Path(run_args.cache)
        if run_args.cache
        else (out_dir_preview / "results.json" if run_args.out else default_cache_path())
    )
    preloaded_cache = ResultCache.from_file(path=cache_path_preview, ttl_map=ttl_map) if not run_args.no_cache else None

    conf_dir = default_conf_dir(getattr(run_args, "conf_dir", None))
    conf_loaded = load_conf_servers(conf_dir)
    conf_servers = conf_loaded.servers
    conf_warnings = list(conf_loaded.warnings)
    extra_group_servers: dict[int, list[Server]] = {LOCAL_CONF_GROUP_ID: conf_servers}

    try:
        groups = read_groups()
    except SystemExit:
        groups = []

    subs_file_arg = getattr(run_args, "subs_file", None)
    used_gids = {g.id for g in groups}
    if subs_file_arg is not None:
        try:
            subs_cfg = load_subscriptions_file(Path(subs_file_arg))
        except (FileNotFoundError, ValueError) as exc:
            raise SystemExit(str(exc)) from exc
        for sub_grp in subs_cfg.active_groups():
            if sub_grp.id not in used_gids:
                groups.append(sub_grp)
                used_gids.add(sub_grp.id)
    elif (default_subs := default_subs_path()).is_file():
        try:
            subs_cfg = load_subscriptions_file(default_subs)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        for sub_grp in subs_cfg.active_groups():
            if sub_grp.id not in used_gids:
                groups.append(sub_grp)
                used_gids.add(sub_grp.id)

    cli_sub_urls = list(getattr(run_args, "sub_url", None) or ())
    cli_sub_public_urls = list(getattr(run_args, "sub_url_public", None) or ())
    if cli_sub_urls or cli_sub_public_urls:
        try:
            cli_groups = build_cli_url_groups(cli_sub_urls, visibility=Visibility.PRIVATE)
            cli_public_groups = build_cli_url_groups(
                cli_sub_public_urls,
                start_id=20001 + len(cli_groups),
                visibility=Visibility.PUBLIC,
            )
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        for cli_grp in (*cli_groups, *cli_public_groups):
            if cli_grp.id not in used_gids:
                groups.append(cli_grp)
                used_gids.add(cli_grp.id)

    auto_warp_flag = bool(getattr(run_args, "auto_warp", False))
    warp_awg_arg = getattr(run_args, "warp_awg_file", None)
    warp_awg_path = Path(warp_awg_arg) if warp_awg_arg else (out_dir_preview / WARP_OUTPUT_FILENAME)
    if auto_warp_flag or warp_awg_path.is_file():
        warp_loaded = load_warp_source_servers(warp_awg_path)
        extra_group_servers[WARP_GROUP_ID] = warp_loaded.servers
        conf_warnings.extend(warp_loaded.warnings)
        groups.append(ThroneGroup(id=WARP_GROUP_ID, name="WARP (локальный)", url=""))

    if getattr(run_args, "include_pool", False) and preloaded_cache is not None:
        pool_servers = extract_pool_servers(preloaded_cache)
        if pool_servers:
            extra_group_servers[POOL_GROUP_ID] = pool_servers
            groups.append(ThroneGroup(id=POOL_GROUP_ID, name="Накопительный пул", url=""))

    conf_group = ThroneGroup(
        id=LOCAL_CONF_GROUP_ID,
        name=f"Локальные .conf ({conf_dir.name}/)",
        url="",
    )
    groups.append(conf_group)

    has_any_source = (
        any(g.url for g in groups)
        or any(extra_group_servers.values())
        or auto_warp_flag
    )
    if not has_any_source:
        raise SystemExit("Нет ни БД Throne, ни автономных подписок/конфигов (задайте --subs-file, --sub-url или conf/)")

    subs_path_for_hash = (
        Path(subs_file_arg)
        if subs_file_arg is not None
        else (default_subs_path() if default_subs_path().is_file() else None)
    )
    subs_hash = compute_subs_fingerprint(subs_path_for_hash)
    run_state_path = default_run_state_path(out_dir_preview)
    resume_arg = getattr(run_args, "resume", None)
    resume_max_age_s = max(0, int(getattr(run_args, "resume_max_age", 43200)))
    has_refresh_override = bool(
        getattr(run_args, "refresh_cache", False)
        or getattr(run_args, "refresh_ok", False)
        or getattr(run_args, "refresh_dead", False)
        or getattr(run_args, "refresh_alive", False)
        or getattr(run_args, "refresh_blocked", False)
        or getattr(run_args, "subset", 0) > 0
        or getattr(run_args, "no_cache", False)
    )
    if resume_arg is False or has_refresh_override:
        clear_run_state(run_state_path)

    selected_for_scope = (
        {g.id for g in groups} if getattr(run_args, "all_groups", False) else {int(x) for x in run_args.group}
    )
    s2_mode_val = Stage2Mode(str(getattr(run_args, "stage2_mode", Stage2Mode.AGY.value)))
    ch_en = bool(getattr(run_args, "chain", True))
    ch_tcp = bool(getattr(run_args, "chain_tcp_dead", False))
    scope_hash = compute_scope_hash(
        selected_groups=selected_for_scope,
        stage2_mode=s2_mode_val,
        chain=ch_en,
        chain_tcp_dead=ch_tcp,
        use_tcp_prefilter=not getattr(run_args, "no_tcp_prefilter", False),
        use_payload_check=not bool(getattr(run_args, "no_payload_check", False)),
        use_geo_precheck=not getattr(run_args, "no_geo_precheck", False),
        auto_warp=auto_warp_flag,
        check_web=bool(getattr(run_args, "check_web", False)),
    )
    loaded_run_state = None
    if not has_refresh_override and resume_arg is not False and selected_for_scope:
        loaded_run_state = load_run_state(
            run_state_path, max_age_s=resume_max_age_s, expected_scope_hash=scope_hash
        )
        if loaded_run_state is not None and resume_arg is None and interactive_loop:
            rem_cnt = sum(
                1
                for srv in loaded_run_state.servers
                if server_needs_probe(
                    srv,
                    stage2_mode=s2_mode_val,
                    chain_enabled=ch_en,
                    chain_tcp_dead=ch_tcp,
                    stage3_done_keys=loaded_run_state.stage3_done_keys,
                )
            )
            choice = prompt_resume_interactive(
                stage=loaded_run_state.stage,
                remaining_count=rem_cnt,
                total_count=len(loaded_run_state.servers),
                created_at=loaded_run_state.created_at,
            )
            if choice is None:
                return
            if not choice:
                clear_run_state(run_state_path)
                loaded_run_state = None
        elif loaded_run_state is not None and resume_arg is None and not interactive_loop:
            loaded_run_state = None

    resume_stage3_done_keys: frozenset[str] = frozenset()
    resume_created_at = ""
    if loaded_run_state is not None and loaded_run_state.subs_hash == subs_hash:
        resumed_servers = list(loaded_run_state.servers)
        resumed_to_probe = [
            srv
            for srv in resumed_servers
            if server_needs_probe(
                srv,
                stage2_mode=s2_mode_val,
                chain_enabled=ch_en,
                chain_tcp_dead=ch_tcp,
                stage3_done_keys=loaded_run_state.stage3_done_keys,
            )
        ]
        selection = ServerSelection(
            servers=resumed_servers,
            to_probe=resumed_to_probe,
            cached_counts={},
            cached_unique_hosts={},
            warnings=list(conf_warnings),
        )
        resume_stage3_done_keys = loaded_run_state.stage3_done_keys
        resume_created_at = loaded_run_state.created_at
        logger.bind(
            stage=loaded_run_state.stage, remaining=len(resumed_to_probe), total=len(resumed_servers)
        ).info("Возобновление прерванного прогона из run_state.json")
    else:
        collected = _collect_and_select_servers(
            run_args,
            groups,
            preloaded_cache,
            extra_group_servers=extra_group_servers,
            interactive_loop=interactive_loop,
        )
        if collected is None:
            logger.info("Ничего не выбрано")
            if not interactive_loop:
                pause_on_exit(run_args.no_pause)
            return
        selection = collected
        if loaded_run_state is not None:
            merged = merge_resumed_servers(selection.servers, loaded_run_state.servers)
            rebuilt_probe = [
                srv
                for srv in merged.servers
                if srv in selection.to_probe
                and server_needs_probe(
                    srv,
                    stage2_mode=s2_mode_val,
                    chain_enabled=ch_en,
                    chain_tcp_dead=ch_tcp,
                    stage3_done_keys=loaded_run_state.stage3_done_keys,
                )
            ]
            selection = ServerSelection(
                servers=merged.servers,
                to_probe=rebuilt_probe,
                cached_counts=selection.cached_counts,
                cached_unique_hosts=selection.cached_unique_hosts,
                warnings=selection.warnings,
            )
            resume_stage3_done_keys = loaded_run_state.stage3_done_keys
            resume_created_at = loaded_run_state.created_at
            logger.bind(
                restored=merged.restored_count, remaining=len(rebuilt_probe), total=len(merged.servers)
            ).info("Подписки изменились: восстановлен прогресс совпавших узлов")

    ctx = _setup_environment(run_args, preloaded_cache=preloaded_cache)
    ctx.chain, ctx.chain_proxy, ctx.chain_tcp_dead = ch_en, getattr(run_args, "chain_proxy", None), ch_tcp
    ctx.resume_scope_hash, ctx.resume_subs_hash = scope_hash, subs_hash
    ctx.resume_created_at, ctx.resume_stage3_done_keys = resume_created_at, resume_stage3_done_keys

    servers = selection.servers
    to_probe = selection.to_probe
    cached_counts = selection.cached_counts
    cached_unique_hosts = selection.cached_unique_hosts
    warnings = [*conf_warnings, *selection.warnings]
    timeouts = ProbeTimeouts(
        start=min(run_args.timeout, 12.0),
        preflight=run_args.preflight_timeout,
        payload=run_args.payload_timeout,
        geo_precheck=run_args.geo_precheck_timeout,
        probe=run_args.timeout,
        geo=min(run_args.timeout, 10.0),
        web_check=3.5,
    )
    print_timeout = run_args.print_timeout
    if print_timeout == AGY_PRINT_TIMEOUT_DEFAULT and run_args.timeout != 60.0:
        print_timeout = f"{int(run_args.timeout)}s"
    t0 = time.time()

    circuit_breaker = ctx.initial_circuit_breaker or QuotaCircuitBreaker()
    stop_event = threading.Event()
    sig_state = _TerminationSignalState()
    with _install_termination_handler(stop_event, sig_state):
        summary = _execute_probe_pool(
            to_probe=to_probe,
            jobs=run_args.jobs,
            timeouts=timeouts,
            ctx=ctx,
            print_timeout=print_timeout,
            cached_counts=cached_counts,
            circuit_breaker=circuit_breaker,
            cached_unique_hosts=cached_unique_hosts,
            all_servers=servers,
            stop_event=stop_event,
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
        skip_dead_keys=summary.stage3_skipped_keys,
    )

    if summary.interrupted:
        if not interactive_loop:
            exit_code = 143 if sig_state.signum == signal.SIGTERM else 130
            sys.exit(exit_code)
        return

    if not interactive_loop:
        pause_on_exit(run_args.no_pause)


def _has_direct_cli_mode(args: argparse.Namespace, raw_argv: list[str]) -> bool:
    """Определяет, передан ли явный режим запуска через аргументы CLI."""
    if (
        getattr(args, "clear_dead", False)
        or getattr(args, "gen_warp", False)
        or getattr(args, "group", None)
        or getattr(args, "all_groups", False)
        or getattr(args, "subset", 0) > 0
        or getattr(args, "refresh_cache", False)
        or getattr(args, "refresh_ok", False)
        or getattr(args, "refresh_dead", False)
        or getattr(args, "refresh_alive", False)
        or getattr(args, "refresh_blocked", False)
        or getattr(args, "subs_file", None) is not None
        or bool(getattr(args, "sub_url", None))
        or bool(getattr(args, "sub_url_public", None))
        or getattr(args, "include_pool", False)
        or getattr(args, "auto_warp", False)
        or getattr(args, "stage2_mode", Stage2Mode.AGY.value) != Stage2Mode.AGY.value
    ):
        return True
    return bool(raw_argv)


@dataclasses.dataclass
class _TerminationSignalState:
    signum: int | None = None


@contextlib.contextmanager
def _install_termination_handler(
    stop_event: threading.Event,
    state: _TerminationSignalState,
) -> Iterator[None]:
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def _handle(signum: int, _frame: Any) -> None:
        if state.signum is None:
            state.signum = signum
        stop_event.set()

    prev_handler = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, _handle)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, prev_handler)


@contextlib.contextmanager
def _acquire_run_lock(lock_path: Path | None) -> Any:
    if lock_path is None:
        yield
        return
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = lock_path.open("a+b")
    try:
        if sys.platform == "win32":
            import msvcrt

            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise SystemExit(f"Обнаружен уже запущенный экземпляр (lock: {lock_path})") from exc
        else:
            import fcntl

            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise SystemExit(f"Обнаружен уже запущенный экземпляр (lock: {lock_path})") from exc
        yield
    finally:
        handle.close()


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    args = build_arg_parser().parse_args(raw_argv)
    with contextlib.suppress(OSError):
        load_dotenv()
        env_fallback = project_root() / ".env"
        if env_fallback.is_file():
            load_dotenv(env_fallback)

    for stream in (sys.stdout, sys.stderr):
        recfg = getattr(stream, "reconfigure", None)
        if recfg is not None:
            with contextlib.suppress(ValueError):
                recfg(encoding="utf-8", errors="replace")

    try:
        log_level = parse_log_level(_resolve_log_level(args))
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    explicit_log = _resolve_log_path(args, None)
    configure_logging(level=log_level, log_file=explicit_log)

    try:
        with _acquire_run_lock(getattr(args, "lock_file", None)):
            if getattr(args, "clear_dead", False):
                _run_clear_dead(args)
                return 0

            if getattr(args, "gen_warp", False):
                _run_warp_generation(args, interactive=False)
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
                elif action == "gen_warp":
                    _run_warp_generation(args, interactive=True)
                elif action == "clear_dead":
                    _run_clear_dead(args)
    finally:
        logger.complete()
    return 0


def cli_entrypoint() -> None:
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except SystemExit as exc:
        if exc.code not in (0, 130, 143, None):
            if isinstance(exc.code, str):
                logger.bind(error=exc.code).error("Критическая ошибка CLI")
            if "--no-pause" not in sys.argv:
                pause_on_exit()
        raise
    except Exception:
        logger.exception("Неперехваченная ошибка CLI")
        if "--no-pause" not in sys.argv:
            pause_on_exit()
        sys.exit(1)


if __name__ == "__main__":
    cli_entrypoint()

__all__ = [
    "LIVENESS_BATCH_SIZE",
    "MIN_PROBED_FOR_OUTAGE_GUARD",
    "_GROUP_TOKEN_RE",
    "PoolProbeSummary",
    "RuntimeContext",
    "ServerSelection",
    "_ExtendGroupIdsAction",
    "_StageResult",
    "_acquire_run_lock",
    "_agy_worker",
    "_apply_interactive_options",
    "_build_ttl_map",
    "_chunk_servers_by_engine",
    "_collect_and_select_servers",
    "_execute_probe_pool",
    "_finalize_and_report",
    "_has_direct_cli_mode",
    "_is_chain_retry_candidate",
    "_is_mass_network_outage",
    "_is_tcp_dead_chain_candidate",
    "_liveness_batch_worker",
    "_load_default_selected_groups",
    "_resolve_agy_bin",
    "_resolve_bool_option",
    "_resolve_chain_proxies",
    "_resolve_gemini_api_key",
    "_resolve_log_level",
    "_resolve_log_path",
    "_resolve_ttl_value",
    "_run_agy_stage",
    "_run_clear_dead",
    "_run_liveness_stage",
    "_run_probe_pipeline",
    "_run_tcp_stage",
    "_run_warp_generation",
    "_setup_environment",
    "_suggested_chain_proxies",
    "_sync_and_save_cache",
    "build_arg_parser",
    "cli_entrypoint",
    "main",
]
