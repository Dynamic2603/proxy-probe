"""Снимок состояния незавершённого прогона для паузы и возобновления (--resume)."""

from __future__ import annotations

import contextlib
import dataclasses
import datetime as _dt
import hashlib
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import argparse
    from collections.abc import Sequence

    from .cache import ResultCache
    from .models import ThroneGroup

from loguru import logger

from .cache import utcnow
from .cli_runtime import ServerSelection, _collect_and_select_servers
from .engines import default_data_dir
from .models import RESULT_ALIVE, RESULT_DEAD, Server, Stage2Mode, normalize_visibilities
from .sources import default_subs_path
from .ui_prompts import prompt_resume_interactive

RUN_STATE_VERSION = 1
DEFAULT_RUN_STATE_FILENAME = "run_state.json"
DEFAULT_RESUME_MAX_AGE_S = 43200


@dataclasses.dataclass(frozen=True, slots=True)
class RunState:
    version: int
    created_at: str
    updated_at: str
    scope_hash: str
    subs_hash: str
    stage: str
    stage3_done_keys: frozenset[str]
    servers: tuple[Server, ...]


@dataclasses.dataclass(frozen=True, slots=True)
class ResumedMergeResult:
    servers: list[Server]
    restored_count: int


@dataclasses.dataclass(frozen=True, slots=True)
class ResumeResolution:
    selection: ServerSelection | None
    scope_hash: str
    subs_hash: str
    created_at: str
    stage3_done_keys: frozenset[str]
    aborted: bool = False


def default_run_state_path(out_dir: Path | None = None) -> Path:
    """Возвращает путь к файлу состояния прерванного прогона (data/run_state.json)."""
    return (out_dir or default_data_dir()) / DEFAULT_RUN_STATE_FILENAME


def compute_scope_hash(
    *,
    selected_groups: set[int] | Sequence[int],
    stage2_mode: Stage2Mode,
    chain: bool,
    chain_tcp_dead: bool,
    use_tcp_prefilter: bool,
    use_payload_check: bool,
    use_geo_precheck: bool,
    auto_warp: bool,
    check_web: bool,
) -> str:
    """Вычисляет детерминированный хэш области и режима проверки без секретов."""
    blob = json.dumps(
        {
            "groups": sorted(int(g) for g in selected_groups),
            "stage2_mode": stage2_mode.value,
            "chain": bool(chain),
            "chain_tcp_dead": bool(chain_tcp_dead),
            "use_tcp_prefilter": bool(use_tcp_prefilter),
            "use_payload_check": bool(use_payload_check),
            "use_geo_precheck": bool(use_geo_precheck),
            "auto_warp": bool(auto_warp),
            "check_web": bool(check_web),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def compute_subs_fingerprint(subs_path: Path | None) -> str:
    """Вычисляет SHA-256 от содержимого subscriptions.json (или пустую строку при отсутствии)."""
    if subs_path is None or not subs_path.is_file():
        return ""
    try:
        return hashlib.sha256(subs_path.read_bytes()).hexdigest()[:16]
    except OSError:
        return ""


def _serialize_server(srv: Server) -> dict[str, Any]:
    return {
        "group_id": srv.group_id,
        "group_name": srv.group_name,
        "name": srv.name,
        "engine": srv.engine,
        "server": srv.server,
        "server_port": srv.server_port,
        "import_obj": srv.import_obj,
        "source": srv.source,
        "index": srv.index,
        "result": srv.result,
        "country": srv.country,
        "ip_out": srv.ip_out,
        "country_code": srv.country_code,
        "city": srv.city,
        "org": srv.org,
        "latency_ms": srv.latency_ms,
        "note": srv.note,
        "score": srv.score,
        "state": srv.state,
        "consecutive_fails": srv.consecutive_fails,
        "web_status": srv.web_status,
        "ingress_country_code": srv.ingress_country_code,
        "ingress_ip": srv.ingress_ip,
        "via_chain": srv.via_chain,
        "was_agy_ok": srv.was_agy_ok,
        "from_cache": srv.from_cache,
        "visibilities": [v.value for v in normalize_visibilities(srv.visibilities)],
    }


def _deserialize_server(rec: dict[str, Any]) -> Server | None:
    if not isinstance(rec, dict):
        return None
    raw_obj = rec.get("import_obj")
    if not isinstance(raw_obj, dict):
        return None
    try:
        return Server(
            group_id=int(rec.get("group_id", 0)),
            group_name=str(rec.get("group_name") or ""),
            name=str(rec.get("name") or ""),
            engine=str(rec.get("engine") or "sing-box"),
            server=str(rec.get("server") or ""),
            server_port=int(rec.get("server_port", 0)),
            import_obj=raw_obj,
            source=str(rec.get("source") or "fresh"),
            index=int(rec.get("index", 0)),
            result=str(rec.get("result") or ""),
            country=str(rec.get("country") or ""),
            ip_out=str(rec.get("ip_out") or ""),
            country_code=str(rec.get("country_code") or ""),
            city=str(rec.get("city") or ""),
            org=str(rec.get("org") or ""),
            latency_ms=int(rec.get("latency_ms", 0)),
            note=str(rec.get("note") or ""),
            score=int(rec.get("score", 0)),
            state=str(rec.get("state") or "ACTIVE"),
            consecutive_fails=int(rec.get("consecutive_fails", 0)),
            web_status=str(rec.get("web_status") or ""),
            ingress_country_code=str(rec.get("ingress_country_code") or ""),
            ingress_ip=str(rec.get("ingress_ip") or ""),
            via_chain=bool(rec.get("via_chain", False)),
            was_agy_ok=bool(rec.get("was_agy_ok", True)),
            from_cache=bool(rec.get("from_cache", False)),
            visibilities=normalize_visibilities(rec.get("visibilities")),
        )
    except (TypeError, ValueError):
        return None


def save_run_state(
    path: Path,
    *,
    created_at: str,
    scope_hash: str,
    subs_hash: str,
    stage: str,
    stage3_done_keys: set[str] | frozenset[str],
    servers: Sequence[Server],
    now: _dt.datetime | None = None,
) -> None:
    """Атомарно сохраняет снимок активного прогона на диск."""
    now_dt = now or utcnow()
    now_s = now_dt.isoformat(timespec="seconds")
    payload = {
        "version": RUN_STATE_VERSION,
        "created_at": created_at or now_s,
        "updated_at": now_s,
        "scope_hash": scope_hash,
        "subs_hash": subs_hash,
        "stage": stage,
        "stage3_done_keys": sorted(stage3_done_keys),
        "servers": [_serialize_server(s) for s in servers],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    tmp.replace(path)


def load_run_state(
    path: Path,
    *,
    max_age_s: int = DEFAULT_RESUME_MAX_AGE_S,
    expected_scope_hash: str = "",
    now: _dt.datetime | None = None,
) -> RunState | None:
    """Загружает и валидирует снимок прогона; возвращает None если он отсутствует, устарел или несовместим."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("version") != RUN_STATE_VERSION:
        return None

    scope_hash = str(data.get("scope_hash") or "")
    if expected_scope_hash and scope_hash != expected_scope_hash:
        return None

    created_s = str(data.get("created_at") or "")
    try:
        created_dt = _dt.datetime.fromisoformat(created_s)
    except ValueError:
        return None
    now_dt = now or utcnow()
    if max_age_s > 0 and (now_dt - created_dt).total_seconds() > max_age_s:
        return None

    raw_servers = data.get("servers")
    if not isinstance(raw_servers, list) or not raw_servers:
        return None
    servers = [
        srv
        for item in raw_servers
        if isinstance(item, dict) and (srv := _deserialize_server(item)) is not None
    ]
    if not servers:
        return None

    raw_done = data.get("stage3_done_keys")
    done_keys = (
        frozenset(str(k) for k in raw_done if isinstance(k, str))
        if isinstance(raw_done, list)
        else frozenset()
    )
    return RunState(
        version=RUN_STATE_VERSION,
        created_at=created_s,
        updated_at=str(data.get("updated_at") or created_s),
        scope_hash=scope_hash,
        subs_hash=str(data.get("subs_hash") or ""),
        stage=str(data.get("stage") or "stage1"),
        stage3_done_keys=done_keys,
        servers=tuple(servers),
    )


def clear_run_state(path: Path) -> None:
    """Удаляет файл снимка завершённого или отменённого прогона."""
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def server_needs_probe(
    server: Server,
    *,
    stage2_mode: Stage2Mode,
    chain_enabled: bool,
    chain_tcp_dead: bool,
    stage3_done_keys: set[str] | frozenset[str],
) -> bool:
    """Определяет, должен ли сервер быть допроверен при возобновлении прогона."""
    if not server.result:
        return True
    if stage2_mode == Stage2Mode.AGY and server.result == RESULT_ALIVE and not server.via_chain:
        return True
    if chain_enabled and server.result == RESULT_DEAD and server.cache_key not in stage3_done_keys:
        note = (server.note or "").lower()
        if "preflight:" in note:
            return True
        if chain_tcp_dead and server.is_tcp_protocol and note.startswith("tcp:") and "dns" not in note:
            return True
    return False


def merge_resumed_servers(
    fresh_servers: list[Server],
    saved_servers: Sequence[Server],
) -> ResumedMergeResult:
    """Переносит уже полученные в прерванном прогоне статусы на свежий список подписок по cache_key."""
    by_key = {s.cache_key: s for s in saved_servers if s.result}
    restored = 0
    for idx, srv in enumerate(fresh_servers, 1):
        srv.index = idx
        prev = by_key.get(srv.cache_key)
        if prev is None:
            continue
        srv.result = prev.result
        srv.country = prev.country
        srv.ip_out = prev.ip_out
        srv.country_code = prev.country_code
        srv.city = prev.city
        srv.org = prev.org
        srv.latency_ms = prev.latency_ms
        srv.note = prev.note
        srv.score = prev.score
        srv.state = prev.state
        srv.consecutive_fails = prev.consecutive_fails
        srv.web_status = prev.web_status
        srv.ingress_country_code = prev.ingress_country_code
        srv.ingress_ip = prev.ingress_ip
        srv.via_chain = prev.via_chain
        srv.was_agy_ok = prev.was_agy_ok
        srv.from_cache = prev.from_cache
        restored += 1
    return ResumedMergeResult(servers=fresh_servers, restored_count=restored)


def resolve_probe_selection(
    run_args: argparse.Namespace,
    groups: list[ThroneGroup],
    preloaded_cache: ResultCache | None,
    *,
    out_dir_preview: Path,
    extra_group_servers: dict[int, list[Server]],
    conf_warnings: list[str],
    interactive_loop: bool,
) -> ResumeResolution:
    """Подбирает список серверов с учётом сохранённого run_state.json и --resume."""
    subs_file_arg = getattr(run_args, "subs_file", None)
    subs_path_for_hash = (
        Path(subs_file_arg)
        if subs_file_arg is not None
        else (default_subs_path() if default_subs_path().is_file() else None)
    )
    subs_hash = compute_subs_fingerprint(subs_path_for_hash)
    run_state_path = default_run_state_path(out_dir_preview)
    resume_arg = getattr(run_args, "resume", None)
    resume_max_age_s = max(0, int(getattr(run_args, "resume_max_age", DEFAULT_RESUME_MAX_AGE_S)))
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
        auto_warp=bool(getattr(run_args, "auto_warp", False)),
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
                return ResumeResolution(
                    selection=None,
                    scope_hash=scope_hash,
                    subs_hash=subs_hash,
                    created_at="",
                    stage3_done_keys=frozenset(),
                    aborted=True,
                )
            if not choice:
                clear_run_state(run_state_path)
                loaded_run_state = None
        elif loaded_run_state is not None and resume_arg is None and not interactive_loop:
            loaded_run_state = None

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
        logger.bind(
            stage=loaded_run_state.stage, remaining=len(resumed_to_probe), total=len(resumed_servers)
        ).info("Возобновление прерванного прогона из run_state.json")
        return ResumeResolution(
            selection=ServerSelection(
                servers=resumed_servers,
                to_probe=resumed_to_probe,
                cached_counts={},
                cached_unique_hosts={},
                warnings=list(conf_warnings),
            ),
            scope_hash=scope_hash,
            subs_hash=subs_hash,
            created_at=loaded_run_state.created_at,
            stage3_done_keys=loaded_run_state.stage3_done_keys,
        )

    collected = _collect_and_select_servers(
        run_args,
        groups,
        preloaded_cache,
        extra_group_servers=extra_group_servers,
        interactive_loop=interactive_loop,
    )
    if collected is None:
        return ResumeResolution(
            selection=None,
            scope_hash=scope_hash,
            subs_hash=subs_hash,
            created_at="",
            stage3_done_keys=frozenset(),
        )

    selection = collected
    resume_stage3_done_keys: frozenset[str] = frozenset()
    resume_created_at = ""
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

    return ResumeResolution(
        selection=selection,
        scope_hash=scope_hash,
        subs_hash=subs_hash,
        created_at=resume_created_at,
        stage3_done_keys=resume_stage3_done_keys,
    )


__all__ = [
    "DEFAULT_RESUME_MAX_AGE_S",
    "DEFAULT_RUN_STATE_FILENAME",
    "RUN_STATE_VERSION",
    "ResumeResolution",
    "ResumedMergeResult",
    "RunState",
    "clear_run_state",
    "compute_scope_hash",
    "compute_subs_fingerprint",
    "default_run_state_path",
    "load_run_state",
    "merge_resumed_servers",
    "resolve_probe_selection",
    "save_run_state",
    "server_needs_probe",
]
