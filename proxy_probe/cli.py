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
import re
import shutil
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

from dotenv import load_dotenv
from loguru import logger

from .cache import ResultCache, default_cache_path
from .chain import DEFAULT_CHAIN_TOP, ChainBridge, select_chain_proxies
from .conf import LOCAL_CONF_GROUP_ID, default_conf_dir, load_conf_servers
from .engines import alloc_port, default_data_dir, ensure_binaries, project_root
from .gist import GistSyncResult, mask_gist_id, resolve_gist_targets, sync_files_to_gist
from .logging import (
    ProgressCheckpointTracker,
    configure_logging,
    make_progress_bar,
    parse_log_level,
)
from .models import (
    ALIVE_CHAIN_FILENAME,
    ALIVE_DIRECT_FILENAME,
    DEFAULT_TTLS,
    OK_CHAIN_FILENAME,
    OK_DIRECT_FILENAME,
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    STATE_ACTIVE,
    STATE_DEAD,
    STATE_DEGRADED,
    EngineBinaries,
    EngineType,
    ProbeOutcome,
    ProbeTimeouts,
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
    pause_on_exit,
)
from .prober import (
    AGY_PRINT_TIMEOUT_DEFAULT,
    IpGeoCheckCache,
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
from .reporter import (
    ExportCounts,
    ScopedSplitExportResult,
    write_scoped_split_import_files,
)
from .security import is_private_host
from .sources import (
    POOL_GROUP_ID,
    WARP_GROUP_ID,
    build_cli_url_groups,
    default_subs_path,
    extract_pool_servers,
    load_subscriptions_file,
    load_warp_source_servers,
)
from .stats import compute_summary_stats
from .throne import (
    default_throne_dir,
    detect_throne_versions,
    read_all_db_servers,
    read_groups,
    read_profiles_for_group,
    set_throne_dir,
)
from .ui import (
    format_cached_counters,
    format_live_counters,
    print_results_table,
    print_summary_panel,
    prompt_probe_options_interactive,
    prompt_warp_options_interactive,
    select_main_action_interactive,
)
from .warp import (
    WARP_OUTPUT_FILENAME,
    WarpGenConfig,
    generate_and_probe_warp_candidates,
    run_warp_pipeline,
    write_warp_import_file,
)

__all__ = ["main"]


_GROUP_TOKEN_RE = re.compile(r"-?\d+")
LIVENESS_BATCH_SIZE: int = 64


class _ExtendGroupIdsAction(argparse.Action):
    """Разбирает id групп из одиночных значений, списков через запятую и/или пробел."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        raw_items = [values] if isinstance(values, str) else list(values or ())
        parsed: list[int] = list(getattr(namespace, self.dest, None) or [])
        added = 0
        for raw in raw_items:
            for part in str(raw).split(","):
                token = part.strip()
                if not token:
                    continue
                if not _GROUP_TOKEN_RE.fullmatch(token):
                    parser.error(f"некорректный id группы для {option_string or '--group'}: {token!r}")
                parsed.append(int(token))
                added += 1
        if added == 0:
            parser.error(f"не указан ни один id группы для {option_string or '--group'}")
        setattr(namespace, self.dest, list(dict.fromkeys(parsed)))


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
        nargs="+",
        action=_ExtendGroupIdsAction,
        default=[],
        metavar="ID",
        help="id группы или список (например: --group 14,3,26 или --group 14 3); иначе — выбор",
    )
    ap.add_argument(
        "--all-groups",
        action="store_true",
        help="выбрать все активные группы БД Throne (и локальную папку conf/)",
    )
    ap.add_argument(
        "--no-fetch",
        action="store_true",
        help="не обновлять подписки, использовать данные из БД Throne",
    )
    ap.add_argument("--timeout", type=float, default=60.0, help="секунд таймаут на одну проверку (по умолчанию 60)")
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
        help="--print-timeout для agy (например 60s)",
    )
    ap.add_argument("--out", type=Path, default=None, help="каталог для выходных файлов и логов (по умолчанию data/)")
    ap.add_argument(
        "--cache",
        type=Path,
        default=None,
        help="путь к кэшу результатов (по умолчанию data/results.json)",
    )
    ap.add_argument(
        "--log-level",
        type=str,
        default=None,
        help=(
            "уровень логов в stderr (TRACE|DEBUG|INFO|WARNING|ERROR|CRITICAL; "
            "по умолчанию INFO или PROXY_PROBE_LOG_LEVEL)"
        ),
    )
    ap.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help="путь к ротируемому JSONL-файлу логов (по умолчанию <out>/proxy-probe.jsonl)",
    )
    ap.add_argument(
        "--no-log-file",
        action="store_true",
        help="отключить запись JSONL-файла логов",
    )
    ap.add_argument(
        "--ttl-ok",
        type=int,
        default=None,
        help=(
            f"TTL кэша AGY-OK (сек, default {DEFAULT_TTLS[RESULT_OK] // 3600}ч "
            "или PROXY_PROBE_TTL_OK; 0 = вечно)"
        ),
    )
    ap.add_argument(
        "--ttl-alive",
        type=int,
        default=None,
        help=(
            f"TTL кэша ALIVE (сек, default {DEFAULT_TTLS[RESULT_ALIVE] // 3600}ч "
            "или PROXY_PROBE_TTL_ALIVE; 0 = вечно)"
        ),
    )
    ap.add_argument(
        "--ttl-blocked",
        type=int,
        default=None,
        help=(
            f"TTL кэша AGY-BLOCK (сек, default {DEFAULT_TTLS[RESULT_BLOCK] // 3600}ч "
            "или PROXY_PROBE_TTL_BLOCKED; 0 = вечно)"
        ),
    )
    ap.add_argument(
        "--ttl-dead",
        type=int,
        default=None,
        help=(
            f"TTL кэша DEAD (сек, default {DEFAULT_TTLS[RESULT_DEAD] // 3600}ч "
            "или PROXY_PROBE_TTL_DEAD; 0 = вечно)"
        ),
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
        "--refresh-alive",
        action="store_true",
        help="принудительно перепроверить серверы со статусом ALIVE из кэша",
    )
    ap.add_argument(
        "--refresh-blocked",
        action="store_true",
        help="принудительно перепроверить серверы со статусом AGY-BLOCK из кэша",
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
        default=5.0,
        help="таймаут HTTP liveness-проверки туннеля по gstatic.com/generate_204 (сек, по умолчанию 5.0)",
    )
    ap.add_argument(
        "--no-payload-check",
        action="store_true",
        help="отключить проверку передачи >= 64 КБ на Stage 1 (защита от ~16 КБ обрыва ТСПУ)",
    )
    ap.add_argument(
        "--payload-timeout",
        type=float,
        default=8.0,
        help="таймаут скачивания >= 64 КБ payload на Stage 1 (сек, по умолчанию 8.0)",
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
        default=8.0,
        help="таймаут проверки gemini.google.com в секундах (по умолчанию 8.0)",
    )
    ap.add_argument(
        "--stage2-mode",
        choices=[m.value for m in Stage2Mode],
        default=Stage2Mode.AGY.value,
        help="режим проверки Gemini Stage 2 (agy, tokenless или api-key с GEMINI_API_KEY)",
    )
    ap.add_argument(
        "--batch-size",
        type=int,
        default=LIVENESS_BATCH_SIZE,
        help=f"максимальный размер пачки серверов в песочнице (по умолчанию {LIVENESS_BATCH_SIZE})",
    )
    ap.add_argument(
        "--subs-file",
        type=Path,
        default=None,
        help="путь к автономному JSON-конфигу подписок (по умолчанию subscriptions.json)",
    )
    ap.add_argument(
        "--sub-url",
        action="append",
        default=[],
        help="дополнительный URL приватной подписки (visibility=private, можно указывать многократно)",
    )
    ap.add_argument(
        "--sub-url-public",
        action="append",
        default=[],
        help="дополнительный URL публичной подписки (visibility=public, можно указывать многократно)",
    )
    ap.add_argument(
        "--include-pool",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="дозагружать в цикл перепроверки ранее успешные узлы из results.json",
    )
    ap.add_argument(
        "--auto-warp",
        action="store_true",
        help="проверять локальный warp-awg.txt в общем пуле и догенерировать WARP при нехватке",
    )
    ap.add_argument(
        "--warp-min",
        type=int,
        default=5,
        help="минимальное число живых WARP-узлов для автопополнения (по умолчанию 5)",
    )
    ap.add_argument(
        "--warp-batch",
        type=int,
        default=12,
        help="число WARP-эндпоинтов за один цикл автопополнения (по умолчанию 12)",
    )
    ap.add_argument(
        "--warp-workers",
        type=int,
        default=1,
        help="число параллельных процессов sing-box при автопополнении WARP (по умолчанию 1)",
    )
    ap.add_argument(
        "--warp-awg-file",
        type=Path,
        default=None,
        help=f"путь к локальному источнику WARP (по умолчанию <out>/{WARP_OUTPUT_FILENAME})",
    )
    ap.add_argument(
        "--lock-file",
        type=Path,
        default=None,
        help="файл блокировки для защиты от одновременного запуска",
    )
    ap.add_argument(
        "--gist-prune-legacy",
        action="store_true",
        help="удалить устаревшие proxy-ok.txt и proxy-alive.txt из Gist при обновлении",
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
        "--chain-tcp-dead",
        action="store_true",
        help="проверять в Stage 3 через мост также серверы с L4 TCP-отказом Stage 0 (IP-блокировки ТСПУ)",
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
        "--gist-private",
        dest="gist_private",
        metavar="ID",
        default=None,
        help="ID GitHub Secret Gist для приватных списков (или переменная PROXY_PROBE_GIST_PRIVATE_ID)",
    )
    ap.add_argument(
        "--gist-public",
        dest="gist_public",
        metavar="ID",
        default=None,
        help="ID GitHub Secret Gist для публичных списков (или переменная PROXY_PROBE_GIST_PUBLIC_ID)",
    )
    ap.add_argument(
        "--private-include-public",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "включать public-результаты в приватные выгрузки data/private/ "
            "(или переменная PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC)"
        ),
    )
    ap.add_argument("--no-pause", action="store_true", help="не ждать нажатия Enter перед выходом")
    ap.add_argument(
        "--gen-warp",
        action="store_true",
        help=f"сгенерировать WARP (AWG 3.1) конфиги, проверить их и сохранить живые в {WARP_OUTPUT_FILENAME}",
    )
    ap.add_argument(
        "--warp-count",
        type=int,
        default=12,
        help="число WARP-эндпоинтов для генерации и проверки при --gen-warp (по умолчанию 12)",
    )
    ap.add_argument(
        "--warp-no-awg",
        action="store_true",
        help="генерировать обычный WireGuard вместо AWG 3.1 (без amnezia_wg)",
    )
    ap.add_argument(
        "--warp-agy",
        action="store_true",
        help="дополнительно проверять живые WARP-туннели через agy (Gemini API)",
    )
    ap.add_argument(
        "--conf-dir",
        type=Path,
        default=None,
        help="папка с локальными .conf файлами WireGuard/AmneziaWG (по умолчанию conf/)",
    )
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
    log_path: Path | None = None
    geo_cache: IpGeoCheckCache = dataclasses.field(default_factory=IpGeoCheckCache)
    checkpointed_results: dict[str, str] = dataclasses.field(default_factory=dict)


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
    """Отбирает для Stage 3 серверы с открытым TCP-портом, чей туннель был сброшен DPI на Stage 1."""
    if server.result != RESULT_DEAD:
        return False
    if str(server.import_obj.get("type") or "").strip().lower() == "wireguard":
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
    chain_port: int | None = None,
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
        if interrupted:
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
            tracker.maybe_log(completed, counters=dict(stage_counts))
    except KeyboardInterrupt:
        interrupted = True
        logger.bind(stage=desc, completed=completed, total=total).warning("Проверка прервана пользователем")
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


def _resolve_chain_proxies(
    ctx: RuntimeContext,
    pool_for_export: list[Server],
    *,
    timeouts: ProbeTimeouts | dict[str, float],
    stop_event: threading.Event,
    registry: ProcessRegistry,
) -> list[Server]:
    """Подбирает входные прокси Stage 3 из пула или по всей БД Throne при явном query."""
    query = getattr(ctx, "chain_proxy", None)
    chain_proxies = select_chain_proxies(
        pool_for_export,
        top_n=getattr(ctx, "chain_top", DEFAULT_CHAIN_TOP),
        query=query,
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
        logger.bind(cached=cached_counts or {}).info(cache_line)

    if not to_probe and not getattr(ctx, "auto_warp", False):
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
    stage2_mode = getattr(ctx, "stage2_mode", Stage2Mode.AGY)

    # Сначала сбрасываем живые прокси Stage 1 на диск, чтобы --auto-warp мог опираться на них
    if alive_direct:
        with contextlib.suppress(OSError):
            write_scoped_split_import_files(
                ctx.cache,
                ctx.out_dir,
                fallback_servers=pool_for_export,
                private_include_public=ctx.private_include_public,
            )

    chain_enabled = bool(getattr(ctx, "chain", True))
    chain_tcp = bool(getattr(ctx, "chain_tcp_dead", False))
    checkpoint_map = getattr(ctx, "checkpointed_results", None)
    if ctx.cache is not None and not stop_event.is_set():
        stage1_settled = [
            s
            for s in to_probe
            if s.result
            and not (stage2_mode == Stage2Mode.AGY and s.result == RESULT_ALIVE)
            and not (
                chain_enabled
                and (_is_chain_retry_candidate(s) or (chain_tcp and _is_tcp_dead_chain_candidate(s)))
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
        alive_warp_cnt = sum(
            1 for s in pool_for_export if s.group_id == WARP_GROUP_ID and s.is_alive_exportable
        )
        warp_min = int(getattr(ctx, "warp_min", 5))
        if alive_warp_cnt < warp_min:
            existing_warp_eps = [
                (s.server, s.server_port) for s in pool_for_export if s.group_id == WARP_GROUP_ID
            ]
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
            return PoolProbeSummary(completed=completed_count, interrupted=True)
        with contextlib.suppress(OSError):
            write_scoped_split_import_files(
                ctx.cache,
                ctx.out_dir,
                fallback_servers=pool_for_export,
                private_include_public=ctx.private_include_public,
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
    tcp_dead_candidates = (
        [s for s in to_probe if _is_tcp_dead_chain_candidate(s)]
        if chain_tcp
        else []
    )
    stage3_skipped_keys: set[str] = set()
    if chain_enabled and (dpi_candidates or tcp_dead_candidates) and not stop_event.is_set():
        chain_proxies = _resolve_chain_proxies(
            ctx,
            pool_for_export,
            timeouts=timeouts,
            stop_event=stop_event,
            registry=registry,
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
                        stage3_tcp = _run_tcp_stage(
                            tcp_dead_candidates,
                            timeout=max(getattr(ctx, "tcp_timeout", 1.5), 2.5),
                            max_workers=min(getattr(ctx, "tcp_concurrency", 100), 64),
                            stop_event=stop_event,
                            chain_port=bridge.port,
                            desc="Stage 3a: Chain TCP",
                        )
                        interrupted = stage3_tcp.interrupted
                        if not interrupted and stage3_tcp.servers:
                            seen_keys = {s.cache_key for s in stage3_candidates}
                            stage3_candidates.extend(
                                s for s in stage3_tcp.servers if s.cache_key not in seen_keys
                            )
                    if not interrupted and stage3_candidates:
                        def _on_stage3_checkpoint(settled: list[Server]) -> None:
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
                            on_checkpoint=_on_stage3_checkpoint if ctx.cache is not None else None,
                        )
                        interrupted = stage3a_res.interrupted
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
                cur.get("state") in (STATE_ACTIVE, STATE_DEGRADED)
                or cur.get("result") in (RESULT_OK, RESULT_ALIVE)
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
        warnings.append("Проверка была прервана пользователем (Ctrl+C). Часть серверов не проверена.")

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

    gist_results: list[GistSyncResult] = []
    legacy_prune = ("proxy-ok.txt", "proxy-alive.txt") if getattr(ctx, "gist_prune_legacy", False) else ()
    for vis, target_id in (
        (Visibility.PRIVATE, ctx.gist_private_id),
        (Visibility.PUBLIC, ctx.gist_public_id),
    ):
        if not target_id:
            continue
        scope_dir = ctx.out_dir / vis.value
        export_files = [
            scope_dir / OK_DIRECT_FILENAME,
            scope_dir / OK_CHAIN_FILENAME,
            scope_dir / ALIVE_DIRECT_FILENAME,
            scope_dir / ALIVE_CHAIN_FILENAME,
        ]
        gr = sync_files_to_gist(
            export_files,
            target_id,
            remove_filenames=legacy_prune,
            scope=vis.value,
            private_include_public=ctx.private_include_public,
        )
        gist_results.append(gr)
        if gr.success:
            logger.bind(
                scope=vis.value,
                gist_id=mask_gist_id(target_id),
                files=list(gr.masked_urls().values()),
            ).info("GitHub Gist обновлён")
        else:
            logger.bind(
                scope=vis.value,
                gist_id=mask_gist_id(target_id),
                error=gr.error_message,
            ).warning("Не удалось обновить GitHub Gist")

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

    selection = _collect_and_select_servers(
        run_args,
        groups,
        preloaded_cache,
        extra_group_servers=extra_group_servers,
        interactive_loop=interactive_loop,
    )
    if selection is None:
        logger.info("Ничего не выбрано")
        if not interactive_loop:
            pause_on_exit(run_args.no_pause)
        return

    ctx = _setup_environment(run_args, preloaded_cache=preloaded_cache)
    ctx.chain = bool(getattr(run_args, "chain", True))
    ctx.chain_proxy = getattr(run_args, "chain_proxy", None)
    ctx.chain_tcp_dead = bool(getattr(run_args, "chain_tcp_dead", False))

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
            sys.exit(130)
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
        if exc.code not in (0, 130, None):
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
