from __future__ import annotations

import copy
import datetime as _dt
import json
import shutil
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

from .cache import ResultCache, _has_real_security_fields, server_from_cache_entry
from .models import (
    ALIVE_CHAIN_FILENAME,
    ALIVE_DIRECT_FILENAME,
    OK_CHAIN_FILENAME,
    OK_DIRECT_FILENAME,
    RESULT_OK,
    STATE_DEGRADED,
    EngineType,
    Server,
    format_score_display,
    is_alive_exportable,
    is_exportable,
)
from .security import is_insecure_server
from .stats import SummaryStats, compute_summary_stats


@dataclass(frozen=True, slots=True)
class ExportCounts:
    singbox: int
    xray: int

    @property
    def total(self) -> int:
        return self.singbox + self.xray


@dataclass(frozen=True, slots=True)
class SplitExportResult:
    ok_direct: ExportCounts
    ok_chain: ExportCounts
    alive_direct: ExportCounts
    alive_chain: ExportCounts

    @property
    def ok_total(self) -> ExportCounts:
        return ExportCounts(
            singbox=self.ok_direct.singbox + self.ok_chain.singbox,
            xray=self.ok_direct.xray + self.ok_chain.xray,
        )

    @property
    def alive_total(self) -> ExportCounts:
        return ExportCounts(
            singbox=self.alive_direct.singbox + self.alive_chain.singbox,
            xray=self.alive_direct.xray + self.alive_chain.xray,
        )


def write_report(
    servers: list[Server],
    report_path: Path,
    ver_sb: str,
    ver_xr: str,
    warnings: list[str],
    time_s: float,
    cached_counts: dict[str, int] | None = None,
    cache_note: str = "",
    cached_unique_hosts: dict[str, set[str]] | None = None,
    stats: SummaryStats | None = None,
) -> None:
    if stats is None:
        stats = compute_summary_stats(servers)
    counts = Counter(s.result for s in servers if s.result)
    tested_count = sum(1 for s in servers if s.result)
    server_stat = f"{tested_count} из {len(servers)} (прервано)" if tested_count < len(servers) else f"{len(servers)}"
    lines: list[str] = [
        "# Отчёт о проверке серверов подписок (работа с agy / Gemini)\n",
        f"- Дата: {_dt.datetime.now(_dt.UTC).astimezone().isoformat(timespec='seconds')}",
        f"- Проверено серверов: {server_stat}",
    ]
    fresh_cnt = sum(1 for s in servers if s.source == "fresh")
    db_cnt = sum(1 for s in servers if s.source == "db")
    if fresh_cnt or db_cnt:
        lines.append(f"- Состав пула: {len(servers)} серверов (онлайн: {fresh_cnt}, из БД Throne: {db_cnt})")
    if cached_counts:
        hit_parts = []
        for k, v in cached_counts.items():
            if not v:
                continue
            u_cnt = len(cached_unique_hosts.get(k, set())) if cached_unique_hosts else 0
            if u_cnt > 0 and u_cnt < v:
                hit_parts.append(f"{k} = {v} ({u_cnt} уникальных узлов)")
            else:
                hit_parts.append(f"{k} = {v}")
        if hit_parts:
            lines.append(f"- Пропущено по кэшу (не проверялись): {', '.join(hit_parts)}")
    lines.append(f"- Движки: sing-box v{ver_sb}, Xray v{ver_xr} (точные версии Throne)")
    lines.append(f"- Время проверки: {time_s:.0f} с")
    if stats.alive_count or stats.chained_count:
        lines.append(
            f"- Живых туннелей (gstatic 204): {stats.alive_count} "
            f"(из них через цепочку [chain]: {stats.chained_count})"
        )
    if counts:
        lines.append("- Итог: " + ", ".join(f"{k} = {v}" for k, v in counts.most_common()))
    if warnings:
        lines.append("\n## Предупреждения\n")
        lines.extend(f"- {w}" for w in warnings)
    lines.append("\n## Методика предупреждений\n")
    lines.append(
        "- Тестовый трафик идёт через живой туннель Throne (двойной хоп через активный сервер) — возможны\n"
        "  ложные DEAD, если активный сервер лежит.\n"
        "- IPv6-only серверы могут ложно падать (нет IPv6 в песочнице).\n"
        "- БД Throne не изменялась; подписки были освежены скриптом (fetch по URL).\n"
    )
    if cache_note:
        lines.append(f"- {cache_note}\n")

    ok_orgs = [o for o in stats.org_stats if o.ok_count > 0]
    if ok_orgs:
        lines.append("\n## Рейтинг хостинг-провайдеров (Дата-центры / ISP)\n")
        lines.append(
            "| № | Провайдер | Рабочих узлов | Всего узлов | Ср. задержка | Ср. скор | Страны |"
        )
        lines.append(
            "|---|-----------|:-------------:|:-----------:|:------------:|:--------:|--------|"
        )
        for idx, org in enumerate(ok_orgs, 1):
            c_str = ", ".join(org.countries) if org.countries else "-"
            score_str = format_score_display(org.avg_score)
            lat_str = f"{org.avg_latency_ms} мс" if org.avg_latency_ms > 0 else "-"
            name_clean = org.org_name.replace("|", "\\|")
            lines.append(
                f"| {idx} | {name_clean} | {org.ok_count} | {org.total_count} | {lat_str} | {score_str} | {c_str} |"
            )

    lines.append("\n## Результаты\n")
    lines.append(
        "| № | Результат | Статус | Скор | Группа | Движок | Сервер | Страна | Egress IP | мс | Имя |"
        " Ответ / Примечание |"
    )
    lines.append(
        "|---|-----------|--------|------|--------|--------|--------|--------|-----------|-----|-----|"
        "-------------------|"
    )
    for s in servers:
        name = (s.formatted_tag or s.name or "").replace("|", "\\|")[:80]
        note = (s.note or "").replace("|", "\\|").replace("\n", " ").strip()
        state_str = s.state or "—"
        if s.state == STATE_DEGRADED:
            state_str = f"DEGRADED ({s.consecutive_fails}/3)"
        score_str = format_score_display(s.score, s.state)
        lines.append(
            f"| {s.index} | {s.result or '—'} | {state_str} | {score_str} | {s.group_name} | {s.engine} | "
            f"{s.server}:{s.server_port} | {s.country} | {s.ip_out} | {s.latency_ms} | {name} | {note} |"
        )
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def deduplicate_by_endpoint(
    servers: Iterable[Server],
    *,
    alive_only: bool = False,
) -> list[Server]:
    """Отбирает ровно один лучший безопасный профиль для каждого уникального эндпоинта (SRP)."""
    best_by_endpoint: dict[str, Server] = {}
    for s in servers:
        allowed = s.is_alive_exportable if alive_only else s.is_exportable
        if not allowed or not s.import_obj:
            continue
        if _has_real_security_fields(s.import_obj) and is_insecure_server(s):
            continue
        key = s.endpoint_identity
        current = best_by_endpoint.get(key)
        if current is None or s.export_rank > current.export_rank:
            best_by_endpoint[key] = s
    return list(best_by_endpoint.values())


def _collect_export_candidates(
    cache: ResultCache | None,
    fallback_servers: list[Server] | None,
    *,
    alive_only: bool,
) -> list[Server]:
    candidates: list[Server] = []
    if fallback_servers:
        for s in fallback_servers:
            allowed = s.is_alive_exportable if alive_only else s.is_exportable
            if allowed and s.import_obj:
                candidates.append(s)

    if cache is not None:
        for entry_key, entry in cache.entries.items():
            state = str(entry.get("state", ""))
            res = str(entry.get("result", ""))
            was_ok = bool(entry.get("was_agy_ok", res == RESULT_OK or bool(entry.get("last_ok"))))
            entry_allowed = (
                is_alive_exportable(res, state)
                if alive_only
                else is_exportable(res, state, was_agy_ok=was_ok)
            )
            if not entry_allowed or not cache.is_valid(entry_key):
                continue
            cached_srv = server_from_cache_entry(entry)
            if cached_srv is not None:
                candidates.append(cached_srv)
    return candidates


def _write_single_import_file(exported_servers: list[Server], path: Path) -> ExportCounts:
    sb: list[dict[str, Any]] = []
    xr: list[dict[str, Any]] = []

    for s in exported_servers:
        prepared = copy.deepcopy(s.import_obj)
        prepared["tag"] = s.formatted_tag
        is_xray = bool(s.engine == EngineType.XRAY or (not s.engine and s.import_obj.get("protocol")))
        prepared.pop("detour", None)
        if (
            isinstance(ss := prepared.get("streamSettings"), dict)
            and isinstance(sockopt := ss.get("sockopt"), dict)
        ):
            sockopt.pop("dialerProxy", None)

        if is_xray:
            xr.append(prepared)
        else:
            sb.append(prepared)

    if path.exists() and path.stat().st_size > 0:
        try:
            bak_path = path.with_suffix(".txt.bak")
            shutil.copy2(path, bak_path)
        except OSError:
            pass

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".tmp")
    with tmp_path.open("w", encoding="utf-8", newline="\n") as f:
        if sb:
            f.write(json.dumps(sb, ensure_ascii=False) + "\n")
        if xr:
            f.write(json.dumps(xr, ensure_ascii=False) + "\n")
        if not sb and not xr:
            f.write("[]\n")
    tmp_path.replace(path)
    return ExportCounts(singbox=len(sb), xray=len(xr))


def write_import_file(
    cache: ResultCache | None,
    path: Path,
    fallback_servers: list[Server] | None = None,
    *,
    alive_only: bool = False,
    via_chain: bool | None = None,
) -> ExportCounts:
    candidates = _collect_export_candidates(cache, fallback_servers, alive_only=alive_only)
    exported_servers = deduplicate_by_endpoint(candidates, alive_only=alive_only)
    exported_servers.sort(key=lambda s: s.export_rank, reverse=True)
    if via_chain is not None:
        exported_servers = [s for s in exported_servers if s.via_chain == via_chain]
    return _write_single_import_file(exported_servers, path)


def write_split_import_files(
    cache: ResultCache | None,
    out_dir: Path,
    fallback_servers: list[Server] | None = None,
) -> SplitExportResult:
    """Экспортирует 4 раздельных файла подписок: прямые и цепочечные для AGY-OK и ALIVE."""
    ok_candidates = _collect_export_candidates(cache, fallback_servers, alive_only=False)
    ok_deduped = deduplicate_by_endpoint(ok_candidates, alive_only=False)
    ok_deduped.sort(key=lambda s: s.export_rank, reverse=True)

    alive_candidates = _collect_export_candidates(cache, fallback_servers, alive_only=True)
    alive_deduped = deduplicate_by_endpoint(alive_candidates, alive_only=True)
    alive_deduped.sort(key=lambda s: s.export_rank, reverse=True)

    return SplitExportResult(
        ok_direct=_write_single_import_file(
            [s for s in ok_deduped if not s.via_chain],
            out_dir / OK_DIRECT_FILENAME,
        ),
        ok_chain=_write_single_import_file(
            [s for s in ok_deduped if s.via_chain],
            out_dir / OK_CHAIN_FILENAME,
        ),
        alive_direct=_write_single_import_file(
            [s for s in alive_deduped if not s.via_chain],
            out_dir / ALIVE_DIRECT_FILENAME,
        ),
        alive_chain=_write_single_import_file(
            [s for s in alive_deduped if s.via_chain],
            out_dir / ALIVE_CHAIN_FILENAME,
        ),
    )
