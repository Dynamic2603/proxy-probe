"""Отчётность, сохранение кэша и публикация Gist для пула proxy-probe."""

from __future__ import annotations

from typing import TYPE_CHECKING

from loguru import logger

from .gist import mask_gist_id, sync_files_to_gist
from .models import (
    ALIVE_CHAIN_FILENAME,
    ALIVE_DIRECT_FILENAME,
    OK_CHAIN_FILENAME,
    OK_DIRECT_FILENAME,
    RESULT_ALIVE,
    RESULT_DEAD,
    RESULT_OK,
    STATE_ACTIVE,
    STATE_DEGRADED,
    Visibility,
)
from .reporter import (
    ExportCounts,
    _file_has_profiles,
    write_scoped_split_import_files,
)
from .run_state import clear_run_state
from .stats import compute_summary_stats
from .ui import print_results_table, print_summary_panel

if TYPE_CHECKING:
    from .cli_runtime import RuntimeContext
    from .gist import GistSyncResult
    from .models import Server
    from .prober import QuotaCircuitBreaker
    from .reporter import ScopedSplitExportResult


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
                cur.get("state") in (STATE_ACTIVE, STATE_DEGRADED) or cur.get("result") in (RESULT_OK, RESULT_ALIVE)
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


def _publish_scoped_gists(
    ctx: RuntimeContext,
    *,
    partial: bool = False,
) -> list[GistSyncResult]:
    gist_results: list[GistSyncResult] = []
    legacy_prune = (
        ("proxy-ok.txt", "proxy-alive.txt")
        if not partial and getattr(ctx, "gist_prune_legacy", False)
        else ()
    )
    for vis, target_id in (
        (Visibility.PRIVATE, ctx.gist_private_id),
        (Visibility.PUBLIC, ctx.gist_public_id),
    ):
        if not target_id:
            continue
        scope_dir = ctx.out_dir / vis.value
        all_files = [
            scope_dir / OK_DIRECT_FILENAME,
            scope_dir / OK_CHAIN_FILENAME,
            scope_dir / ALIVE_DIRECT_FILENAME,
            scope_dir / ALIVE_CHAIN_FILENAME,
        ]
        export_files = [p for p in all_files if _file_has_profiles(p)] if partial else all_files
        if not export_files:
            continue
        gr = sync_files_to_gist(
            export_files,
            target_id,
            remove_filenames=legacy_prune,
            scope=vis.value,
            include_readme=not partial,
            private_include_public=ctx.private_include_public,
        )
        gist_results.append(gr)
        if gr.success:
            logger.bind(
                scope=vis.value,
                gist_id=mask_gist_id(target_id),
                files=list(gr.masked_urls().values()),
                partial=partial,
            ).info("GitHub Gist обновлён (чекпоинт)" if partial else "GitHub Gist обновлён")
        else:
            logger.bind(
                scope=vis.value,
                gist_id=mask_gist_id(target_id),
                error=gr.error_message,
                partial=partial,
            ).warning("Не удалось обновить GitHub Gist")
    return gist_results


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
        warnings.append("Проверка была прервана (Ctrl+C / SIGTERM). Часть серверов не проверена.")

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

    gist_results = _publish_scoped_gists(ctx, partial=False)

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
    if not interrupted and ctx.run_state_path is not None:
        clear_run_state(ctx.run_state_path)

