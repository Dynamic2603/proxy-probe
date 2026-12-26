from __future__ import annotations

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
    Server,
)
from .stats import SummaryStats, compute_summary_stats
from .ui_format import (
    _format_console_country,
    _format_console_mode,
    _strip_flag_emoji,
    format_cached_counters,
    format_latency,
    format_live_counters,
    format_result,
)

console = Console()
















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

__all__ = [
    "_format_console_country",
    "_format_console_mode",
    "_strip_flag_emoji",
    "build_results_table",
    "build_summary_panel",
    "console",
    "format_cached_counters",
    "format_latency",
    "format_live_counters",
    "format_result",
    "print_results_table",
    "print_summary_panel",
]
