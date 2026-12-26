"""cli_runtime: модуль CLI proxy-probe (вынесено из cli.py)."""

from __future__ import annotations

import contextlib
import dataclasses
import os
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import argparse

from loguru import logger

from .cache import ResultCache, default_cache_path
from .chain import DEFAULT_CHAIN_TOP
from .cli_args import LIVENESS_BATCH_SIZE
from .engines import default_data_dir, ensure_binaries
from .gist import GistTargets, mask_gist_id, resolve_gist_targets
from .logging import (
    configure_logging,
    parse_log_level,
)
from .models import (
    ALIVE_DIRECT_FILENAME,
    DEFAULT_TTLS,
    OK_DIRECT_FILENAME,
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    STATE_ACTIVE,
    STATE_DEAD,
    Server,
    Stage2Mode,
    ThroneGroup,
    Visibility,
)
from .orchestrator import (
    dedupe_servers,
    filter_insecure_servers,
    gather_sources,
    interactive_select,
)
from .prober import (
    IpGeoCheckCache,
    QuotaCircuitBreaker,
    check_agy_health,
    detect_best_agy_model,
    enrich_cached_ok_geo,
    get_default_agy_bin,
)
from .security import is_private_host
from .throne import (
    default_throne_dir,
    detect_throne_versions,
    read_all_db_servers,
    read_profiles_for_group,
)
from .ui_prompts import (
    prompt_probe_options_interactive,
)
from .warp import (
    WARP_OUTPUT_FILENAME,
)


@dataclasses.dataclass
class RuntimeContext:
    agy_bin: str
    agy_model: str | None
    agy_concurrency: int
    initial_circuit_breaker: QuotaCircuitBreaker | None
    cache: ResultCache | None
    cache_path: Path
    ttl_map: dict[str, int]
    import_path: Path
    ver_sb: str
    ver_xr: str
    sb_exe: Path
    xr_exe: Path
    alive_path: Path = dataclasses.field(default_factory=lambda: Path(ALIVE_DIRECT_FILENAME))
    use_tcp_prefilter: bool = True
    tcp_timeout: float = 1.5
    tcp_concurrency: int = 100
    preflight_timeout: float = 5.0
    use_payload_check: bool = True
    payload_timeout: float = 8.0
    use_rep_filter: bool = True
    use_geo_precheck: bool = True
    geo_precheck_timeout: float = 2.5
    check_web: bool = False
    chain: bool = True
    chain_proxy: str | None = None
    chain_top: int = DEFAULT_CHAIN_TOP
    chain_tcp_dead: bool = False
    table_mode: str = "ok"
    table_limit: int = 20
    gist_private_id: str | None = None
    gist_public_id: str | None = None
    private_include_public: bool = False
    out_dir: Path = dataclasses.field(default_factory=Path.cwd)
    stage2_mode: Stage2Mode = Stage2Mode.AGY
    gemini_api_key: str = ""
    batch_size: int = LIVENESS_BATCH_SIZE
    auto_warp: bool = False
    warp_min: int = 5
    warp_batch: int = 12
    warp_workers: int = 1
    warp_awg_file: Path | None = None
    gist_prune_legacy: bool = False
    gist_sync_interval_s: int = 1800
    run_state_path: Path | None = None
    resume_scope_hash: str = ""
    resume_subs_hash: str = ""
    resume_created_at: str = ""
    resume_stage3_done_keys: frozenset[str] = frozenset()
    log_path: Path | None = None
    geo_cache: IpGeoCheckCache = dataclasses.field(default_factory=IpGeoCheckCache)
    checkpointed_results: dict[str, str] = dataclasses.field(default_factory=dict)


def _resolve_agy_bin(args_agy_bin: str | None) -> str:
    agy_raw = args_agy_bin or os.environ.get("AGY_BIN") or get_default_agy_bin()
    agy_candidate = Path(agy_raw)
    if agy_candidate.is_file():
        return str(agy_candidate.resolve())
    which_path = shutil.which(agy_raw)
    if which_path and Path(which_path).is_file():
        return str(Path(which_path).resolve())
    raise SystemExit(f"agy.exe не найден: {agy_raw} (задайте --agy-bin или AGY_BIN)")


def _resolve_log_path(args: argparse.Namespace, out_dir: Path | None) -> Path | None:
    if getattr(args, "no_log_file", False):
        return None
    if (explicit := getattr(args, "log_file", None)) is not None:
        return Path(explicit)
    if (env_path := os.environ.get("PROXY_PROBE_LOG_FILE")) is not None and env_path.strip():
        return Path(env_path.strip())
    return (out_dir / "proxy-probe.jsonl") if out_dir is not None else None


def _resolve_log_level(args: argparse.Namespace) -> str | None:
    return getattr(args, "log_level", None) or os.environ.get("PROXY_PROBE_LOG_LEVEL")


def _resolve_gemini_api_key() -> str:
    for env_name in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
        val = os.environ.get(env_name)
        if val and val.strip():
            return val.strip()
    raise SystemExit("Для --stage2-mode api-key задайте GEMINI_API_KEY или GOOGLE_API_KEY в .env или окружении")


def _resolve_ttl_value(cli_val: int | None, env_var: str, default_val: int) -> int:
    if cli_val is not None:
        return max(0, int(cli_val))
    raw_env = os.environ.get(env_var)
    if raw_env is not None and raw_env.strip():
        try:
            return max(0, int(raw_env.strip()))
        except ValueError as exc:
            raise SystemExit(f"Некорректное значение {env_var}={raw_env!r}: ожидается целое число >= 0") from exc
    return default_val


def _resolve_bool_option(cli_val: bool | None, env_var: str, default: bool = False) -> bool:
    if cli_val is not None:
        return bool(cli_val)
    raw_env = os.environ.get(env_var)
    if raw_env is not None and raw_env.strip():
        norm = raw_env.strip().lower()
        if norm in {"1", "true", "yes", "on"}:
            return True
        if norm in {"0", "false", "no", "off"}:
            return False
        raise SystemExit(f"Некорректное значение {env_var}={raw_env!r}: ожидается true/false или 1/0")
    return default


def _build_ttl_map(args: argparse.Namespace) -> dict[str, int]:
    return {
        RESULT_OK: _resolve_ttl_value(getattr(args, "ttl_ok", None), "PROXY_PROBE_TTL_OK", DEFAULT_TTLS[RESULT_OK]),
        RESULT_ALIVE: _resolve_ttl_value(
            getattr(args, "ttl_alive", None), "PROXY_PROBE_TTL_ALIVE", DEFAULT_TTLS[RESULT_ALIVE]
        ),
        RESULT_BLOCK: _resolve_ttl_value(
            getattr(args, "ttl_blocked", None), "PROXY_PROBE_TTL_BLOCKED", DEFAULT_TTLS[RESULT_BLOCK]
        ),
        RESULT_DEAD: _resolve_ttl_value(
            getattr(args, "ttl_dead", None), "PROXY_PROBE_TTL_DEAD", DEFAULT_TTLS[RESULT_DEAD]
        ),
    }


def _setup_environment(
    args: argparse.Namespace,
    *,
    preloaded_cache: ResultCache | None = None,
) -> RuntimeContext:
    stage2_mode = Stage2Mode(str(getattr(args, "stage2_mode", Stage2Mode.AGY.value)))
    out_dir = args.out or default_data_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = _resolve_log_path(args, out_dir)
    if log_path is not None:
        try:
            lvl = parse_log_level(_resolve_log_level(args))
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        configure_logging(level=lvl, log_file=log_path)

    cache_path = Path(args.cache) if args.cache else (out_dir / "results.json" if args.out else default_cache_path())
    ttl_map = _build_ttl_map(args)
    if args.no_cache:
        cache = None
    elif preloaded_cache is not None:
        cache = preloaded_cache
    else:
        cache = ResultCache.from_file(path=cache_path, ttl_map=ttl_map)

    if cache:
        ttl_txt = ", ".join(f"{k}={v // 3600}ч" if v > 0 else f"{k}=inf" for k, v in ttl_map.items())
        logger.bind(cache_path=str(cache_path), entries=len(cache.entries), ttl=ttl_txt).info(
            "Загружен кэш результатов"
        )
        with contextlib.suppress(Exception):
            enr = enrich_cached_ok_geo(cache)
            if enr > 0:
                logger.bind(enriched=enr).info("Кэш обогащён гео-данными")

    agy_bin = ""
    agy_model: str | None = None
    initial_cb: QuotaCircuitBreaker | None = None
    gemini_api_key = ""
    if stage2_mode == Stage2Mode.TOKENLESS:
        logger.bind(stage2_mode=stage2_mode.value).info("Выбран режим Stage 2 (Chrome TLS)")
    elif stage2_mode == Stage2Mode.API_KEY:
        gemini_api_key = _resolve_gemini_api_key()
        logger.bind(stage2_mode=stage2_mode.value).info("Выбран режим Stage 2 (Gemini API Key)")
    else:
        agy_bin = _resolve_agy_bin(args.agy_bin)
        agy_model = args.agy_model or detect_best_agy_model(agy_bin, cache=cache)
        logger.bind(agy_bin=agy_bin, agy_model=agy_model or "").info("Инициализирован пробер agy")
        if not args.skip_precheck:
            health = check_agy_health(agy_bin, model=agy_model)
            if not health.healthy:
                initial_cb = QuotaCircuitBreaker()
                initial_cb.trip(health.quota_info.clean_note)
                logger.bind(reason=health.quota_info.clean_note).warning(
                    "Квота agy исчерпана, проверка пойдёт в режиме Liveness/Geo"
                )

    import_path = out_dir / Visibility.PRIVATE.value / OK_DIRECT_FILENAME
    alive_path = out_dir / Visibility.PRIVATE.value / ALIVE_DIRECT_FILENAME

    versions = detect_throne_versions(default_throne_dir())
    binaries = ensure_binaries(versions.singbox, versions.xray, force=False)
    logger.bind(
        singbox_version=versions.singbox,
        xray_version=versions.xray,
        singbox_bin=str(binaries.singbox),
        xray_bin=str(binaries.xray),
    ).info("Движки подготовлены")

    gist_targets = resolve_gist_targets(
        getattr(args, "gist_private", None),
        getattr(args, "gist_public", None),
    )
    if getattr(args, "no_gist", False):
        gist_targets = GistTargets()
        logger.info("Синхронизация GitHub Gist отключена (--no-gist)")
    if gist_targets.private_id:
        logger.bind(scope="private", gist_id=mask_gist_id(gist_targets.private_id)).info(
            "Синхронизация private Gist включена"
        )
    if gist_targets.public_id:
        logger.bind(scope="public", gist_id=mask_gist_id(gist_targets.public_id)).info(
            "Синхронизация public Gist включена"
        )

    private_include_public = _resolve_bool_option(
        getattr(args, "private_include_public", None),
        "PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC",
    )
    if private_include_public:
        logger.bind(private_include_public=True).info(
            "Включено добавление public-результатов в private-выгрузку"
        )

    warp_awg_arg = getattr(args, "warp_awg_file", None)
    warp_awg_file = Path(warp_awg_arg) if warp_awg_arg else (out_dir / WARP_OUTPUT_FILENAME)

    return RuntimeContext(
        agy_bin=agy_bin,
        agy_model=agy_model,
        agy_concurrency=args.agy_concurrency,
        initial_circuit_breaker=initial_cb,
        cache=cache,
        cache_path=cache_path,
        ttl_map=ttl_map,
        import_path=import_path,
        ver_sb=versions.singbox,
        ver_xr=versions.xray,
        sb_exe=binaries.singbox,
        xr_exe=binaries.xray,
        alive_path=alive_path,
        use_tcp_prefilter=not getattr(args, "no_tcp_prefilter", False),
        tcp_timeout=float(getattr(args, "tcp_timeout", 1.5)),
        tcp_concurrency=int(getattr(args, "tcp_concurrency", 100)),
        preflight_timeout=float(getattr(args, "preflight_timeout", 5.0)),
        use_payload_check=not bool(getattr(args, "no_payload_check", False)),
        payload_timeout=float(getattr(args, "payload_timeout", 8.0)),
        use_rep_filter=not getattr(args, "no_rep_filter", False),
        use_geo_precheck=not getattr(args, "no_geo_precheck", False),
        geo_precheck_timeout=float(getattr(args, "geo_precheck_timeout", 8.0)),
        check_web=bool(getattr(args, "check_web", False)),
        chain=bool(getattr(args, "chain", True)),
        chain_proxy=getattr(args, "chain_proxy", None),
        chain_top=int(getattr(args, "chain_top", DEFAULT_CHAIN_TOP)),
        chain_tcp_dead=bool(getattr(args, "chain_tcp_dead", False)),
        table_mode=str(getattr(args, "table", "ok")),
        table_limit=int(getattr(args, "table_limit", 20)),
        gist_private_id=gist_targets.private_id,
        gist_public_id=gist_targets.public_id,
        private_include_public=private_include_public,
        out_dir=out_dir,
        stage2_mode=stage2_mode,
        gemini_api_key=gemini_api_key,
        batch_size=max(1, int(getattr(args, "batch_size", LIVENESS_BATCH_SIZE))),
        auto_warp=bool(getattr(args, "auto_warp", False)),
        warp_min=max(0, int(getattr(args, "warp_min", 5))),
        warp_batch=max(1, int(getattr(args, "warp_batch", 12))),
        warp_workers=max(1, int(getattr(args, "warp_workers", 1))),
        warp_awg_file=warp_awg_file,
        gist_prune_legacy=bool(getattr(args, "gist_prune_legacy", False)),
        gist_sync_interval_s=max(0, int(getattr(args, "gist_sync_interval", 1800))),
        run_state_path=out_dir / "run_state.json",
        log_path=log_path,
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
    stage3_skipped_keys: frozenset[str] = frozenset()


@dataclasses.dataclass(frozen=True, slots=True)
class _StageResult:
    servers: list[Server]
    count: int
    interrupted: bool


def _load_default_selected_groups(cache: ResultCache | None) -> set[int] | None:
    if not cache:
        return None
    raw = cache.get_meta("last_groups")
    if not isinstance(raw, list) or not raw:
        return None
    out: set[int] = set()
    for item in raw:
        if isinstance(item, int) and not isinstance(item, bool):
            out.add(item)
        elif isinstance(item, str) and item.lstrip("-").isdigit():
            out.add(int(item))
    return out or None


def _suggested_chain_proxies() -> list[tuple[str, str]]:
    """Возвращает кандидатов для Stage 3 из личной группы user и приватных подсетей Throne."""
    db_servers = filter_insecure_servers(read_all_db_servers()).safe
    out: list[tuple[str, str]] = []
    seen_hp: set[str] = set()
    for s in db_servers:
        if not s.import_obj or not s.host_port:
            continue
        is_user_or_priv = is_private_host(s.server) or s.group_name.strip().lower() == "user"
        if not is_user_or_priv or s.host_port in seen_hp:
            continue
        seen_hp.add(s.host_port)
        label = (
            f"{s.name} ({s.host_port}) [{s.group_name}]"
            if s.name and s.name != s.host_port
            else f"{s.host_port} [{s.group_name}]"
        )
        out.append((s.host_port, label))
        if len(out) >= 5:
            break
    return out


def _apply_interactive_options(args: argparse.Namespace, cache: ResultCache | None) -> bool:
    """Запрашивает и применяет TUI-параметры кэша, Stage 2 и Stage 3, сохраняя их в meta кэша."""
    default_mode = str(cache.get_meta("last_refresh_mode", "ttl") or "ttl") if cache else "ttl"
    raw_s2 = str(cache.get_meta("last_stage2_mode", Stage2Mode.AGY.value) or Stage2Mode.AGY.value) if cache else ""
    try:
        default_s2 = Stage2Mode(raw_s2) if raw_s2 else Stage2Mode.AGY
    except ValueError:
        default_s2 = Stage2Mode.AGY
    default_chain_en = bool(cache.get_meta("last_chain_enabled", True)) if cache else True
    default_chain_tcp = bool(cache.get_meta("last_chain_tcp_dead", False)) if cache else False
    raw_cp = cache.get_meta("last_chain_proxy") if cache else None
    default_cp = str(raw_cp).strip() if isinstance(raw_cp, str) and raw_cp.strip() else None

    opts = prompt_probe_options_interactive(
        default_refresh_mode=default_mode,
        default_stage2_mode=default_s2,
        default_chain_enabled=default_chain_en,
        default_chain_proxy=default_cp,
        default_chain_tcp_dead=default_chain_tcp,
        suggested_proxies=_suggested_chain_proxies(),
    )
    if opts is None:
        return False

    args.refresh_dead = opts.refresh_mode == "dead"
    args.refresh_alive = opts.refresh_mode == "alive_blocked"
    args.refresh_blocked = opts.refresh_mode == "alive_blocked"
    args.refresh_cache = opts.refresh_mode == "all"
    args.stage2_mode = opts.stage2_mode.value
    args.chain = opts.chain_enabled
    args.chain_proxy = opts.chain_proxy
    args.chain_tcp_dead = opts.chain_tcp_dead

    if cache is not None:
        cache.set_meta("last_refresh_mode", opts.refresh_mode)
        cache.set_meta("last_stage2_mode", opts.stage2_mode.value)
        cache.set_meta("last_chain_enabled", opts.chain_enabled)
        cache.set_meta("last_chain_proxy", opts.chain_proxy or "")
        cache.set_meta("last_chain_tcp_dead", opts.chain_tcp_dead)
    return True


def _collect_and_select_servers(
    args: argparse.Namespace,
    groups: list[ThroneGroup],
    cache: ResultCache | None,
    *,
    extra_group_servers: dict[int, list[Server]] | None = None,
    interactive_loop: bool = False,
) -> ServerSelection | None:
    selected = {g.id for g in groups} if getattr(args, "all_groups", False) else {int(x) for x in args.group}
    if not selected:
        counts: dict[int, int] = {}
        for g in groups:
            if extra_group_servers is not None and g.id in extra_group_servers:
                counts[g.id] = len(extra_group_servers[g.id])
            else:
                try:
                    counts[g.id] = len(read_profiles_for_group(g.id, g.name))
                except (OSError, SystemExit):
                    counts[g.id] = 0
        default_selected = _load_default_selected_groups(cache) if interactive_loop else None
        selected = interactive_select(groups, counts, default_selected=default_selected)
        if not selected:
            return None
        if cache is not None and interactive_loop:
            cache.set_meta("last_groups", sorted(selected))

    if interactive_loop and not _apply_interactive_options(args, cache):
        return None

    gathered = (
        gather_sources(
            groups,
            selected,
            no_fetch=args.no_fetch,
            extra_group_servers=extra_group_servers,
        )
        if extra_group_servers is not None
        else gather_sources(
            groups,
            selected,
            no_fetch=args.no_fetch,
        )
    )
    servers = dedupe_servers(gathered.servers)
    if args.subset > 0:
        servers = servers[: args.subset]

    for i, s in enumerate(servers, 1):
        s.index = i

    refresh_statuses: set[str] = set()
    if getattr(args, "refresh_ok", False):
        refresh_statuses.add(RESULT_OK)
    if getattr(args, "refresh_dead", False):
        refresh_statuses.add(RESULT_DEAD)
    if getattr(args, "refresh_alive", False):
        refresh_statuses.add(RESULT_ALIVE)
    if getattr(args, "refresh_blocked", False):
        refresh_statuses.add(RESULT_BLOCK)

    cached_counts: dict[str, int] = {}
    cached_unique_hosts: dict[str, set[str]] = {}
    to_probe: list[Server] = []

    for s in servers:
        rec = cache.get_valid_server(s) if (cache and not args.refresh_cache) else None
        if rec and rec.get("result") in refresh_statuses:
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
