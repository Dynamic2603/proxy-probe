"""cli_args: модуль CLI proxy-probe (вынесено из cli.py)."""

from __future__ import annotations

import argparse
import os
import re
from pathlib import Path
from typing import Any

from .chain import DEFAULT_CHAIN_TOP
from .models import (
    DEFAULT_TTLS,
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    Stage2Mode,
)
from .prober import (
    AGY_PRINT_TIMEOUT_DEFAULT,
)
from .warp import (
    WARP_OUTPUT_FILENAME,
)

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
        "--refresh-ok",
        action="store_true",
        help="принудительно перепроверить серверы со статусом AGY-OK из кэша",
    )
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
        help=(
            "проверять в Stage 3 напрямую через мост также серверы с L4 TCP-отказом Stage 0 "
            "(IP-блокировки ТСПУ; без предварительного TCP-фильтра — увеличивает время Stage 3a)"
        ),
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
        "--no-gist",
        action="store_true",
        help=(
            "не синхронизировать списки с GitHub Gist "
            "(игнорирует --gist-* и PROXY_PROBE_GIST_* из окружения и .env)"
        ),
    )
    ap.add_argument(
        "--gist-sync-interval",
        type=int,
        default=1800,
        help=(
            "интервал промежуточной публикации непустых списков в GitHub Gist на Stage 3a "
            "(сек, по умолчанию 1800 = 30 мин; 0 = только в финале)"
        ),
    )
    ap.add_argument(
        "--resume",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="возобновить прерванный прогон из run_state.json (--no-resume для чистого старта)",
    )
    ap.add_argument(
        "--resume-max-age",
        type=int,
        default=43200,
        help="максимальный возраст снимка паузы run_state.json (сек, по умолчанию 43200 = 12 ч; 0 = без срока)",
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
