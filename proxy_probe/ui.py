from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from .gist import GistSyncResult
    from .reporter import ExportCounts, ScopedSplitExportResult, SplitExportResult

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .models import (
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    RESULT_UNKNOWN,
    WEB_STATUS_CAPTCHA,
    Server,
    Stage2Mode,
    ThroneGroup,
)
from .stats import SummaryStats, compute_summary_stats

console = Console()


def _strip_flag_emoji(text: str) -> str:
    """Удаляет региональные индикаторы флагов и служебные эмодзи-суффиксы из консольного текста."""
    if not text:
        return ""
    cleaned = "".join(ch for ch in text if not (0x1F1E6 <= ord(ch) <= 0x1F1FF) and ch not in {"⭐", "⚠", "️"})
    return " ".join(cleaned.split())


def _format_console_country(server: Server) -> str:
    code = (server.country_code or "").strip().upper()
    name = _strip_flag_emoji(server.country)
    if code and name and name.upper() != code:
        return f"{code} ({name})"
    return name or code or "-"


def _format_console_mode(server: Server) -> str:
    if not server.result:
        return "-"
    parts: list[str] = ["chain" if server.via_chain else "direct"]
    if server.web_status == WEB_STATUS_CAPTCHA:
        parts.append("captcha")
    return "+".join(parts)


def format_result(res: str) -> str:
    if res == RESULT_OK:
        return "[bold green]AGY-OK[/bold green]"
    if res == RESULT_ALIVE:
        return "[bold cyan]ALIVE[/bold cyan]"
    if res == RESULT_BLOCK:
        return "[bold red]AGY-BLOCK[/bold red]"
    if res == RESULT_DEAD:
        return "[dim red]DEAD[/dim red]"
    if res == RESULT_UNKNOWN:
        return "[bold yellow]UNKNOWN[/bold yellow]"
    if not res:
        return "[dim]—[/dim]"
    return res


def format_latency(ms: int) -> str:
    if ms <= 0:
        return "-"
    if ms < 600:
        return f"[green]{ms} мс[/green]"
    if ms < 1500:
        return f"[yellow]{ms} мс[/yellow]"
    return f"[red]{ms} мс[/red]"


def format_cached_counters(
    cached_counts: dict[str, int],
    cached_unique_hosts: dict[str, set[str]] | None = None,
) -> str:
    order = [RESULT_OK, RESULT_ALIVE, RESULT_BLOCK, RESULT_DEAD, RESULT_UNKNOWN]
    parts: list[str] = []
    for k in order:
        v = cached_counts.get(k, 0)
        if v > 0:
            u_cnt = len(cached_unique_hosts.get(k, set())) if cached_unique_hosts else 0
            if u_cnt > 0 and u_cnt < v:
                parts.append(f"{k}: {v} ({u_cnt} уникальных)")
            else:
                parts.append(f"{k}: {v}")
    for k, v in cached_counts.items():
        if k not in order and v > 0:
            u_cnt = len(cached_unique_hosts.get(k, set())) if cached_unique_hosts else 0
            if u_cnt > 0 and u_cnt < v:
                parts.append(f"{k}: {v} ({u_cnt} уникальных)")
            else:
                parts.append(f"{k}: {v}")
    return f"Из кэша: {', '.join(parts)}" if parts else ""


def format_live_counters(counts: dict[str, int]) -> str:
    short_labels = (
        (RESULT_OK, "AO"),
        (RESULT_ALIVE, "A"),
        (RESULT_BLOCK, "AB"),
        (RESULT_DEAD, "D"),
    )
    parts = [f"{short}: {counts.get(key, 0)}" for key, short in short_labels]
    if counts.get(RESULT_UNKNOWN, 0) > 0:
        parts.append(f"U: {counts[RESULT_UNKNOWN]}")
    return " | ".join(parts)


def select_main_action_interactive() -> str:
    """Отображает главное интерактивное меню TUI proxy-probe (SSOT)."""
    if not sys.stdin or not sys.stdin.isatty():
        return "probe"

    from InquirerPy import inquirer
    from InquirerPy.base.control import Choice

    choices = [
        Choice(
            value="probe",
            name="1. Проверить и обновить пул прокси",
        ),
        Choice(
            value="gen_warp",
            name="2. Сгенерировать и проверить WARP (AWG 3.1) -> warp-awg.txt",
        ),
        Choice(
            value="clear_dead",
            name="3. Очистить кэш results.json от нерабочих записей (DEAD)",
        ),
        Choice(
            value="exit",
            name="0. Выход",
        ),
    ]
    try:
        console.print()
        selected = inquirer.select(
            message="Выберите действие proxy-probe (pxp):",
            choices=choices,
            cycle=True,
        ).execute()
        return str(selected) if selected else "exit"
    except (EOFError, KeyboardInterrupt):
        return "exit"


@dataclass(frozen=True, slots=True)
class WarpRunOptions:
    """Параметры генерации и проверки WARP/AWG, выбранные пользователем в TUI."""

    count: int = 12
    awg: bool = True
    check_agy: bool = False


def prompt_warp_options_interactive() -> WarpRunOptions | None:
    """Интерактивный опрос параметров генерации и проверки WARP/AWG."""
    if not sys.stdin or not sys.stdin.isatty():
        return WarpRunOptions()

    from InquirerPy import inquirer
    from InquirerPy.base.control import Choice

    try:
        raw_count = inquirer.text(
            message="Сколько эндпоинтов WARP сгенерировать и проверить:",
            default="12",
            validate=lambda v: v.strip().isdigit() and 1 <= int(v.strip()) <= 100,
            invalid_message="Введите число от 1 до 100",
        ).execute()
        awg = bool(
            inquirer.select(
                message="Режим WireGuard:",
                choices=[
                    Choice(value=True, name="AWG 3.1 (AmneziaWG обфускация против ТСПУ)"),
                    Choice(value=False, name="Обычный WireGuard (без amnezia_wg)"),
                ],
                default=True,
            ).execute()
        )
        check_agy = bool(
            inquirer.select(
                message="Проверять ли выжившие WARP-туннели через agy (Gemini API):",
                choices=[
                    Choice(value=False, name="Нет — только Liveness (gstatic 204) и гео"),
                    Choice(value=True, name="Да — полный прогон Stage 1 + Stage 2 (agy)"),
                ],
                default=False,
            ).execute()
        )
        return WarpRunOptions(count=int(str(raw_count).strip()), awg=awg, check_agy=check_agy)
    except (EOFError, KeyboardInterrupt):
        return None


@dataclass(frozen=True, slots=True)
class ProbeRunOptions:
    """Параметры запуска проверки, выбранные пользователем в TUI."""

    refresh_mode: str = "ttl"
    stage2_mode: Stage2Mode = Stage2Mode.AGY
    chain_enabled: bool = True
    chain_proxy: str | None = None
    chain_tcp_dead: bool = False


def prompt_probe_options_interactive(
    *,
    default_refresh_mode: str = "ttl",
    default_stage2_mode: Stage2Mode = Stage2Mode.AGY,
    default_chain_enabled: bool = True,
    default_chain_proxy: str | None = None,
    default_chain_tcp_dead: bool = False,
    suggested_proxies: list[tuple[str, str]] | None = None,
) -> ProbeRunOptions | None:
    """Интерактивный выбор режима кэша, Stage 2 и входного прокси Stage 3 для TUI."""
    if not sys.stdin or not sys.stdin.isatty():
        return ProbeRunOptions(
            refresh_mode=default_refresh_mode,
            stage2_mode=default_stage2_mode,
            chain_enabled=default_chain_enabled,
            chain_proxy=default_chain_proxy,
            chain_tcp_dead=default_chain_tcp_dead,
        )

    from InquirerPy import inquirer
    from InquirerPy.base.control import Choice

    refresh_choices = [
        Choice(value="ttl", name="По умолчанию (пропускать актуальный кэш по TTL)"),
        Choice(value="dead", name="Обновить только DEAD (--refresh-dead)"),
        Choice(value="alive_blocked", name="Перепроверить ALIVE и AGY-BLOCK (сохранить DEAD)"),
        Choice(value="all", name="Перепроверить всё заново (--refresh-cache)"),
    ]
    valid_modes = {"ttl", "dead", "alive_blocked", "all"}
    refresh_default = default_refresh_mode if default_refresh_mode in valid_modes else "ttl"

    chain_choices: list[Choice] = []
    seen_vals: set[str] = set()
    if default_chain_proxy:
        chain_choices.append(
            Choice(value=("saved", default_chain_proxy), name=f"Последний: {default_chain_proxy}")
        )
        seen_vals.add(default_chain_proxy)
    for val, label in suggested_proxies or []:
        if val and val not in seen_vals:
            chain_choices.append(Choice(value=("suggested", val), name=f"Через {label}"))
            seen_vals.add(val)
    chain_choices.extend(
        [
            Choice(value=("auto", None), name="Автовыбор (топ-5 прямых живых прокси)"),
            Choice(value=("custom", None), name="Указать прокси вручную (host:port или имя)..."),
            Choice(value=("off", None), name="Отключить Stage 3 (--no-chain)"),
        ]
    )

    if not default_chain_enabled:
        chain_default: tuple[str, str | None] = ("off", None)
    elif default_chain_proxy:
        chain_default = ("saved", default_chain_proxy)
    else:
        chain_default = ("auto", None)

    try:
        refresh_mode = str(
            inquirer.select(
                message="Режим кэша (results.json):",
                choices=refresh_choices,
                default=refresh_default,
                cycle=True,
            ).execute()
        )
        stage2_raw = inquirer.select(
            message="Режим проверки Gemini (Stage 2):",
            choices=[
                Choice(value=Stage2Mode.AGY.value, name="agy CLI (полная проверка аккаунтом Antigravity)"),
                Choice(
                    value=Stage2Mode.TOKENLESS.value,
                    name="tokenless (безтокенная проверка Chrome uTLS gemini.google.com)",
                ),
                Choice(
                    value=Stage2Mode.API_KEY.value,
                    name="api-key (проверка Gemini API models.list с GEMINI_API_KEY без расхода токенов)",
                ),
            ],
            default=default_stage2_mode.value,
            cycle=True,
        ).execute()
        selected_stage2 = Stage2Mode(str(stage2_raw))
        chain_sel = inquirer.select(
            message="Входной прокси для Stage 3 (цепочка для недоступных напрямую):",
            choices=chain_choices,
            default=chain_default,
            cycle=True,
        ).execute()
        kind, val = chain_sel
        if kind == "off":
            return ProbeRunOptions(
                refresh_mode=refresh_mode,
                stage2_mode=selected_stage2,
                chain_enabled=False,
                chain_proxy=None,
                chain_tcp_dead=False,
            )
        resolved_proxy: str | None
        if kind == "custom":
            raw = inquirer.text(
                message="Введите host:port или подстроку имени прокси (пусто — автовыбор):",
                default=default_chain_proxy or "",
            ).execute()
            custom_val = str(raw).strip() if raw else ""
            resolved_proxy = custom_val or None
        else:
            resolved_proxy = str(val) if val else None

        chain_tcp_dead = bool(
            inquirer.select(
                message="Перепроверять через мост серверы с TCP-таймаутом Stage 0 (--chain-tcp-dead):",
                choices=[
                    Choice(value=False, name="Нет — только сброшенные DPI на Stage 1 (быстро)"),
                    Choice(
                        value=True,
                        name=(
                            "Да — отправлять TCP-dead напрямую в Stage 3a "
                            "(спасает IP-баны, заметно дольше)"
                        ),
                    ),
                ],
                default=default_chain_tcp_dead,
                cycle=True,
            ).execute()
        )
        return ProbeRunOptions(
            refresh_mode=refresh_mode,
            stage2_mode=selected_stage2,
            chain_enabled=True,
            chain_proxy=resolved_proxy,
            chain_tcp_dead=chain_tcp_dead,
        )
    except (EOFError, KeyboardInterrupt):
        return None


def select_groups_interactive(
    groups: list[ThroneGroup],
    counts: dict[int, int],
    *,
    default_selected: set[int] | None = None,
) -> set[int]:
    if not sys.stdin or not sys.stdin.isatty():
        return {g.id for g in groups}

    from InquirerPy import inquirer
    from InquirerPy.base.control import Choice

    choices: list[Choice] = []
    for g in groups:
        gid = g.id
        cnt = counts.get(gid, 0)
        label = f"[{gid:>2}] {g.name} (серверов: {cnt})"
        enabled = gid in default_selected if default_selected is not None else cnt > 0 if gid < 0 else True
        choices.append(Choice(value=gid, name=label, enabled=enabled))

    try:
        selected = inquirer.checkbox(
            message="Выберите подписки (Пробел — выбор/снятие, Enter — подтвердить):",
            choices=choices,
            cycle=True,
            transformer=lambda result: f"выбрано {len(result)} из {len(choices)}",
        ).execute()
        return set(selected) if selected else set()
    except (EOFError, KeyboardInterrupt):
        return set()


def build_results_table(
    servers: list[Server],
    mode: str = "ok",
    limit: int = 20,
) -> Table | None:
    """Чистая функция сборки итоговой таблицы результатов Rich (Functional Core)."""
    if mode == "none":
        return None

    if mode == "ok":
        candidates = [s for s in servers if s.result == RESULT_OK]
        title = "Рабочие серверы (AGY-OK)"
    else:
        candidates = [s for s in servers if s.result]
        title = "Результаты проверки серверов"

    if not candidates:
        return None

    total_candidates = len(candidates)
    if limit > 0 and total_candidates > limit:
        displayed = candidates[:limit]
        caption = (
            f"[dim]Показано первых {limit} из {total_candidates} серверов "
            "(экспорт — в proxy-ok-direct.txt и proxy-ok-chain.txt)[/dim]"
        )
    else:
        displayed = candidates
        caption = None

    table = Table(
        title=title,
        header_style="bold magenta",
        expand=True,
        caption=caption,
    )
    table.add_column("№", style="dim", width=4, justify="right")
    table.add_column("Статус", justify="center", width=11)
    table.add_column("Скор", justify="right", width=5)
    table.add_column("Режим", justify="center", width=8)
    table.add_column("Группа", style="cyan", width=14)
    table.add_column("Движок", style="blue", width=9)
    table.add_column("Сервер", style="bold white", width=21)
    table.add_column("Страна", width=16)
    table.add_column("Egress IP", width=15)
    table.add_column("Задержка", justify="right", width=9)
    table.add_column("Имя", style="dim", ratio=2, overflow="ellipsis", no_wrap=True)
    table.add_column("Ответ / Примечание", style="dim", ratio=1, overflow="ellipsis", no_wrap=True)

    for s in displayed:
        display_name = _strip_flag_emoji(s.formatted_tag or s.name or "")
        table.add_row(
            str(s.index),
            format_result(s.result),
            str(s.score) if s.score > 0 else "-",
            _format_console_mode(s),
            s.group_name[:14],
            s.engine,
            s.host_port,
            _format_console_country(s),
            s.ip_out or "-",
            format_latency(s.latency_ms),
            display_name or "-",
            s.note or "-",
        )
    return table


def print_results_table(
    servers: list[Server],
    mode: str = "ok",
    limit: int = 20,
) -> None:
    """Выводит итоговую таблицу результатов в консоль (Mutable Shell)."""
    if mode == "none":
        return
    table = build_results_table(servers, mode=mode, limit=limit)
    if table is None:
        if mode == "ok":
            console.print("\n[dim]Рабочих серверов (AGY-OK) не найдено (см. proxy-alive-direct.txt и журнал)[/dim]")
        return
    console.print(table)


def build_summary_panel(
    servers: list[Server],
    cached_counts: dict[str, int],
    import_path: Path,
    nb: int,
    nx: int,
    elapsed_s: float,
    cached_unique_hosts: dict[str, set[str]] | None = None,
    stats: SummaryStats | None = None,
    gist_res: GistSyncResult | Sequence[GistSyncResult] | None = None,
    alive_path: Path | None = None,
    alive_counts: ExportCounts | None = None,
    split_export: SplitExportResult | ScopedSplitExportResult | None = None,
    out_dir: Path | None = None,
    log_path: Path | None = None,
) -> Panel:
    """Чистая функция сборки итоговой аналитической панели Rich (Functional Core)."""
    if stats is None:
        stats = compute_summary_stats(servers)

    tested_count = stats.tested
    total_count = stats.total
    cached_total = sum(1 for s in servers if getattr(s, "from_cache", False))
    fresh_tested = sum(1 for s in servers if not getattr(s, "from_cache", False) and s.result)

    if tested_count < total_count:
        stat = f"{tested_count} из {total_count} (прервано)"
        header = f"[bold]Проверено серверов:[/] {stat} за [cyan]{elapsed_s:.1f} с[/cyan]"
    elif cached_total > 0:
        header = (
            f"[bold]Всего в пуле:[/] {total_count} серверов "
            f"([green]проверено:[/] {fresh_tested} за [cyan]{elapsed_s:.1f} с[/cyan], "
            f"[dim]из кэша:[/] {cached_total})"
        )
    else:
        header = f"[bold]Всего проверено:[/] {total_count} серверов за [cyan]{elapsed_s:.1f} с[/cyan]"
    lines: list[str] = [header]

    breakdown = []
    if stats.counts.get(RESULT_OK):
        breakdown.append(f"[bold green]AGY-OK:[/] {stats.counts[RESULT_OK]}")
    if stats.counts.get(RESULT_ALIVE):
        breakdown.append(f"[bold cyan]ALIVE:[/] {stats.counts[RESULT_ALIVE]}")
    if stats.counts.get(RESULT_BLOCK):
        breakdown.append(f"[bold red]AGY-BLOCK:[/] {stats.counts[RESULT_BLOCK]}")
    if stats.counts.get(RESULT_DEAD):
        breakdown.append(f"[dim red]DEAD:[/] {stats.counts[RESULT_DEAD]}")
    if stats.counts.get(RESULT_UNKNOWN):
        breakdown.append(f"[bold yellow]UNKNOWN:[/] {stats.counts[RESULT_UNKNOWN]}")
    if stats.alive_count > 0:
        breakdown.append(f"[cyan]Всего живых:[/] {stats.alive_count}")
    if stats.chained_count > 0:
        breakdown.append(f"[bold magenta]\\[chain]:[/] {stats.chained_count}")

    if breakdown:
        lines.append(" | ".join(breakdown))

    scope_label = stats.analytics_scope or RESULT_OK
    use_alive_fallback = scope_label == RESULT_ALIVE

    if stats.geo_stats:
        lines.append("")
        lines.append(f"[bold cyan]География ({scope_label}):[/]")
        geo_parts = []
        for g in stats.geo_stats[:6]:
            clean_gname = _strip_flag_emoji(g.name)
            label = f"{g.code} ({clean_gname})" if clean_gname and clean_gname.upper() != g.code else g.code
            ms_txt = f" (ср. {g.avg_latency_ms} мс)" if g.avg_latency_ms > 0 else ""
            geo_parts.append(f"{label}: [bold]{g.count}[/]{ms_txt}")
        lines.append("  " + " | ".join(geo_parts))

    if stats.latency_avg > 0:
        lines.append("")
        lines.append(
            f"[bold cyan]Задержка ({scope_label}):[/] "
            f"мин [green]{stats.latency_min}[/] мс | "
            f"медиана [yellow]{stats.latency_median}[/] мс | "
            f"средняя [yellow]{stats.latency_avg}[/] мс"
        )

    if stats.group_stats:
        lines.append("")
        lines.append("[bold cyan]Подписки (эффективность):[/]")
        for grp in stats.group_stats[:6]:
            if use_alive_fallback:
                g_rate = grp.alive_rate
                g_cnt = grp.alive_count
                g_unit = RESULT_ALIVE
            else:
                g_rate = grp.success_rate
                g_cnt = grp.ok_count
                g_unit = "OK"
            rate_color = "green" if g_rate >= 30 else ("yellow" if g_rate > 0 else "dim red")
            lines.append(
                f"  • [{grp.group_id}] {grp.group_name[:25]}: "
                f"[{rate_color}]{g_cnt}/{grp.total_count} {g_unit} ({g_rate:.1f}%)[/{rate_color}]"
            )

    if stats.failure_reasons:
        lines.append("")
        lines.append("[bold cyan]Причины сбоев (DEAD / BLOCK):[/]")
        for reason, count in stats.failure_reasons:
            lines.append(f"  • {reason}: [red]{count}[/]")

    shown_orgs = (
        [o for o in stats.org_stats if o.alive_count > 0]
        if use_alive_fallback
        else [o for o in stats.org_stats if o.ok_count > 0]
    )
    if shown_orgs:
        lines.append("")
        lines.append(f"[bold cyan]Хостинг-провайдеры ({scope_label}):[/]")
        for org in shown_orgs[:5]:
            org_cnt = org.alive_count if use_alive_fallback else org.ok_count
            org_lat = org.alive_latency_ms if use_alive_fallback else org.avg_latency_ms
            org_countries = org.alive_countries if use_alive_fallback else org.countries
            c_str = f" | {', '.join(org_countries)}" if org_countries else ""
            ms_str = f"ср. {org_lat} мс" if org_lat > 0 else "-"
            score_str = f", скор {org.avg_score}" if (not use_alive_fallback and org.avg_score > 0) else ""
            lines.append(f"  • {org.org_name[:32]}: [bold]{org_cnt}[/] серверов ({ms_str}{score_str}{c_str})")

    cached_total = sum(cached_counts.values())
    if cached_total > 0:
        c_parts = []
        for k, v in cached_counts.items():
            if not v:
                continue
            u_cnt = len(cached_unique_hosts.get(k, set())) if cached_unique_hosts else 0
            if u_cnt > 0 and u_cnt < v:
                c_parts.append(f"{k}: {v} ({u_cnt} уникальных)")
            else:
                c_parts.append(f"{k}: {v}")
        lines.append("")
        lines.append(f"[dim]Из кэша (без повторной проверки): {', '.join(c_parts)}[/dim]")

    lines.append("")
    if log_path is not None:
        lines.append(f"[bold cyan]Журнал (JSONL):[/] {log_path}")
    if split_export is not None and out_dir is not None:
        from .models import (
            ALIVE_CHAIN_FILENAME,
            ALIVE_DIRECT_FILENAME,
            OK_CHAIN_FILENAME,
            OK_DIRECT_FILENAME,
            Visibility,
        )
        from .reporter import ScopedSplitExportResult

        if isinstance(split_export, ScopedSplitExportResult):
            for vis in (Visibility.PRIVATE, Visibility.PUBLIC):
                sub_dir = out_dir / vis.value
                sub_res = split_export.private if vis == Visibility.PRIVATE else split_export.public
                lines.append(
                    f"[bold cyan]Живые \\[{vis.value}] (direct / chain):[/] "
                    f"{sub_dir / ALIVE_DIRECT_FILENAME} ({sub_res.alive_direct.total}) | "
                    f"{sub_dir / ALIVE_CHAIN_FILENAME} ({sub_res.alive_chain.total})"
                )
                lines.append(
                    f"[bold green]Импорт \\[{vis.value}] (AGY-OK direct / chain):[/] "
                    f"{sub_dir / OK_DIRECT_FILENAME} ({sub_res.ok_direct.total}) | "
                    f"{sub_dir / OK_CHAIN_FILENAME} ({sub_res.ok_chain.total})"
                )
        else:
            lines.append(
                f"[bold cyan]Живые (direct / chain):[/] "
                f"{out_dir / ALIVE_DIRECT_FILENAME} ({split_export.alive_direct.total}) | "
                f"{out_dir / ALIVE_CHAIN_FILENAME} ({split_export.alive_chain.total})"
            )
            lines.append(
                f"[bold green]Импорт в Throne (AGY-OK direct / chain):[/] "
                f"{out_dir / OK_DIRECT_FILENAME} ({split_export.ok_direct.total}) | "
                f"{out_dir / OK_CHAIN_FILENAME} ({split_export.ok_chain.total})"
            )
    else:
        if alive_path is not None and alive_counts is not None:
            lines.append(
                f"[bold cyan]Живые прокси (gstatic):[/] {alive_path} "
                f"(всего: {alive_counts.total} — sing-box: {alive_counts.singbox}, xray: {alive_counts.xray})"
            )
        lines.append(
            f"[bold green]Импорт в Throne:[/] {import_path} (рабочих в кэше: {nb + nx} — sing-box: {nb}, xray: {nx})"
        )
    if gist_res:
        from .gist import GistSyncResult

        gist_items = [gist_res] if isinstance(gist_res, GistSyncResult) else list(gist_res)
        for gr in gist_items:
            scope_tag = f" \\[{gr.scope}]" if gr.scope else ""
            if gr.success:
                for fname, masked_url in gr.masked_urls().items():
                    lines.append(
                        f"[bold cyan]GitHub Gist{scope_tag} ({fname}):[/] {masked_url} [bold green](обновлён)[/]"
                    )
            else:
                lines.append(
                    f"[bold cyan]GitHub Gist{scope_tag}:[/] [bold yellow]Не удалось обновить[/] ({gr.error_message})"
                )

    return Panel("\n".join(lines), title="[bold]Итоги проверки proxy-probe[/bold]", border_style="cyan")


def print_summary_panel(
    servers: list[Server],
    cached_counts: dict[str, int],
    import_path: Path,
    nb: int,
    nx: int,
    elapsed_s: float,
    cached_unique_hosts: dict[str, set[str]] | None = None,
    stats: SummaryStats | None = None,
    gist_res: GistSyncResult | Sequence[GistSyncResult] | None = None,
    alive_path: Path | None = None,
    alive_counts: ExportCounts | None = None,
    split_export: SplitExportResult | ScopedSplitExportResult | None = None,
    out_dir: Path | None = None,
    log_path: Path | None = None,
) -> None:
    """Выводит итоговую аналитическую панель в консоль (Mutable Shell)."""
    panel = build_summary_panel(
        servers=servers,
        cached_counts=cached_counts,
        import_path=import_path,
        nb=nb,
        nx=nx,
        elapsed_s=elapsed_s,
        cached_unique_hosts=cached_unique_hosts,
        stats=stats,
        gist_res=gist_res,
        alive_path=alive_path,
        alive_counts=alive_counts,
        split_export=split_export,
        out_dir=out_dir,
        log_path=log_path,
    )
    console.print(panel)
