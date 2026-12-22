"""Форматирование результатов для консольного вывода (вынесено из ui.py)."""

from __future__ import annotations

from .models import (
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    RESULT_UNKNOWN,
    WEB_STATUS_CAPTCHA,
    Server,
)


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
