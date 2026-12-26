from __future__ import annotations

import copy
import json
import shutil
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
    EngineType,
    Server,
    Visibility,
    is_alive_exportable,
    is_exportable,
)
from .security import is_insecure_server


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


@dataclass(frozen=True, slots=True)
class ScopedSplitExportResult:
    private: SplitExportResult
    public: SplitExportResult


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
    visibility: Visibility | None = None,
) -> list[Server]:
    candidates: list[Server] = []
    fallback_vis_by_key: dict[str, tuple[Visibility, ...]] = {}
    if fallback_servers:
        for s in fallback_servers:
            if s.source != "cache":
                fallback_vis_by_key[s.cache_key] = s.visibilities
            if visibility is not None and not s.has_visibility(visibility):
                continue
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
                if entry_key in fallback_vis_by_key:
                    cached_srv.visibilities = fallback_vis_by_key[entry_key]
                if visibility is not None and not cached_srv.has_visibility(visibility):
                    continue
                candidates.append(cached_srv)
    return candidates


def _file_has_profiles(path: Path) -> bool:
    """Проверяет, содержит ли файл экспорта хотя бы один непустой JSON-массив профилей."""
    if not path.is_file() or path.stat().st_size == 0:
        return False
    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        return False
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, list) and parsed:
            return True
    return False


def _write_single_import_file(
    exported_servers: list[Server],
    path: Path,
    *,
    include_score: bool = True,
    include_private_badge: bool = False,
    preserve_non_empty: bool = False,
) -> ExportCounts:
    sb: list[dict[str, Any]] = []
    xr: list[dict[str, Any]] = []

    for s in exported_servers:
        prepared = copy.deepcopy(s.import_obj)
        prepared["tag"] = s.format_tag(
            include_score=include_score,
            include_private_badge=include_private_badge,
        )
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

    if not sb and not xr and preserve_non_empty and _file_has_profiles(path):
        return ExportCounts(singbox=0, xray=0)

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
    return _write_single_import_file(exported_servers, path, include_score=not alive_only)


def write_split_import_files(
    cache: ResultCache | None,
    out_dir: Path,
    fallback_servers: list[Server] | None = None,
    *,
    visibility: Visibility | None = None,
    prioritize_private: bool = False,
    include_ok_score: bool = True,
    include_private_badge: bool = False,
    preserve_non_empty: bool = False,
) -> SplitExportResult:
    """Экспортирует 4 раздельных файла подписок: прямые и цепочечные для AGY-OK и ALIVE."""
    ok_candidates = _collect_export_candidates(
        cache,
        fallback_servers,
        alive_only=False,
        visibility=visibility,
    )
    ok_deduped = deduplicate_by_endpoint(ok_candidates, alive_only=False)
    ok_deduped.sort(
        key=lambda s: (s.has_visibility(Visibility.PRIVATE) if prioritize_private else False, s.export_rank),
        reverse=True,
    )

    alive_candidates = _collect_export_candidates(
        cache,
        fallback_servers,
        alive_only=True,
        visibility=visibility,
    )
    alive_deduped = deduplicate_by_endpoint(alive_candidates, alive_only=True)
    alive_deduped.sort(
        key=lambda s: (s.has_visibility(Visibility.PRIVATE) if prioritize_private else False, s.export_rank),
        reverse=True,
    )

    return SplitExportResult(
        ok_direct=_write_single_import_file(
            [s for s in ok_deduped if not s.via_chain],
            out_dir / OK_DIRECT_FILENAME,
            include_score=include_ok_score,
            include_private_badge=include_private_badge,
            preserve_non_empty=preserve_non_empty,
        ),
        ok_chain=_write_single_import_file(
            [s for s in ok_deduped if s.via_chain],
            out_dir / OK_CHAIN_FILENAME,
            include_score=include_ok_score,
            include_private_badge=include_private_badge,
            preserve_non_empty=preserve_non_empty,
        ),
        alive_direct=_write_single_import_file(
            [s for s in alive_deduped if not s.via_chain],
            out_dir / ALIVE_DIRECT_FILENAME,
            include_score=False,
            include_private_badge=include_private_badge,
            preserve_non_empty=preserve_non_empty,
        ),
        alive_chain=_write_single_import_file(
            [s for s in alive_deduped if s.via_chain],
            out_dir / ALIVE_CHAIN_FILENAME,
            include_score=False,
            include_private_badge=include_private_badge,
            preserve_non_empty=preserve_non_empty,
        ),
    )


def write_scoped_split_import_files(
    cache: ResultCache | None,
    out_dir: Path,
    fallback_servers: list[Server] | None = None,
    *,
    private_include_public: bool = False,
    preserve_non_empty: bool = False,
) -> ScopedSplitExportResult:
    """Экспортирует комплекты 4-файловых списков в private/ и public/."""
    return ScopedSplitExportResult(
        private=write_split_import_files(
            cache,
            out_dir / Visibility.PRIVATE.value,
            fallback_servers=fallback_servers,
            visibility=None if private_include_public else Visibility.PRIVATE,
            prioritize_private=private_include_public,
            include_ok_score=True,
            include_private_badge=True,
            preserve_non_empty=preserve_non_empty,
        ),
        public=write_split_import_files(
            cache,
            out_dir / Visibility.PUBLIC.value,
            fallback_servers=fallback_servers,
            visibility=Visibility.PUBLIC,
            include_ok_score=False,
            include_private_badge=False,
            preserve_non_empty=preserve_non_empty,
        ),
    )
