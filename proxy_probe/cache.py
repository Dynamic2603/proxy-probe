from __future__ import annotations

import datetime as _dt
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import (
    DEFAULT_TTLS,
    MAX_CONSECUTIVE_FAILS,
    RESULT_ALIVE,
    RESULT_DEAD,
    RESULT_OK,
    RESULT_PRIORITIES,
    STATE_ACTIVE,
    STATE_DEAD,
    STATE_DEGRADED,
    TERMINAL_FAILURES,
    EngineType,
    GeoLocation,
    Server,
    is_alive_exportable,
    normalize_visibilities,
)
from .parsers import extract_host_port
from .security import is_insecure_server

CACHE_VERSION = 1
DEFAULT_CACHE_NAME = "results.json"


def calculate_score(
    ok_count: int,
    consecutive_fails: int,
    latency_ms: int,
) -> int:
    """Вычисляет рейтинг надежности сервера (0..100)."""
    if ok_count <= 0 or consecutive_fails >= MAX_CONSECUTIVE_FAILS:
        return 0
    base = 70
    bonus_history = min(20, max(0, ok_count - 1) * 3)
    penalty_latency = min(15, max(0, (latency_ms - 150) // 20)) if latency_ms > 0 else 0
    penalty_fails = consecutive_fails * 30
    score = base + bonus_history - penalty_latency - penalty_fails
    return max(1, min(100, score))


@dataclass(frozen=True, slots=True)
class LifecycleDecision:
    state: str
    consecutive_fails: int
    ok_count: int


def resolve_lifecycle(
    ok_count: int,
    consecutive_fails: int,
    probe_result: str,
) -> LifecycleDecision:
    """Определяет решение жизненного цикла (state, consecutive_fails, ok_count).

    Рейтинг ok_count начисляется строго за AGY-OK (AO).
    При переходе в AGY-BLOCK (AB) рейтинг AO сбрасывается (ok_count=0), но туннель остаётся
    STATE_ACTIVE для пула ALIVE. При переходе AO -> ALIVE даётся Grace Period (DEGRADED)
    без увеличения ok_count; чистый ALIVE с ok_count=0 остаётся STATE_ACTIVE со score=0.
    """
    if probe_result == RESULT_OK:
        return LifecycleDecision(state=STATE_ACTIVE, consecutive_fails=0, ok_count=ok_count + 1)

    if probe_result in TERMINAL_FAILURES:
        return LifecycleDecision(state=STATE_ACTIVE, consecutive_fails=0, ok_count=0)

    if probe_result == RESULT_ALIVE:
        if ok_count <= 0:
            return LifecycleDecision(state=STATE_ACTIVE, consecutive_fails=0, ok_count=0)
        new_fails = consecutive_fails + 1
        if new_fails < MAX_CONSECUTIVE_FAILS:
            return LifecycleDecision(state=STATE_DEGRADED, consecutive_fails=new_fails, ok_count=ok_count)
        return LifecycleDecision(state=STATE_ACTIVE, consecutive_fails=0, ok_count=0)

    new_fails = consecutive_fails + 1
    if ok_count >= 1 and new_fails < MAX_CONSECUTIVE_FAILS:
        return LifecycleDecision(state=STATE_DEGRADED, consecutive_fails=new_fails, ok_count=ok_count)

    return LifecycleDecision(state=STATE_DEAD, consecutive_fails=new_fails, ok_count=ok_count)


def _normalize_entry(rec: dict[str, Any]) -> dict[str, Any]:
    """Обеспечивает нормализацию записей кэша results.json."""
    res = rec.get("result", "")
    is_ok = res == RESULT_OK
    is_tunnel_alive = is_alive_exportable(res)
    rec.setdefault("state", STATE_ACTIVE if is_tunnel_alive else STATE_DEAD)
    rec.setdefault("score", 70 if is_ok else 0)
    rec.setdefault("consecutive_fails", 0)
    rec.setdefault("ok_count", 1 if is_ok else 0)
    rec.setdefault("check_count", 1)
    rec.setdefault("first_seen", rec.get("checked", ""))
    rec.setdefault("last_ok", rec.get("checked", "") if is_ok else "")
    rec.setdefault("was_agy_ok", is_ok or bool(rec.get("last_ok")))
    rec.setdefault("via_chain", False)
    rec.setdefault("web_status", "")
    rec.setdefault("ingress_country_code", "")
    rec.setdefault("ingress_ip", "")
    rec["visibilities"] = [v.value for v in normalize_visibilities(rec.get("visibilities"))]

    if res in TERMINAL_FAILURES:
        rec["state"] = STATE_ACTIVE
        rec["score"] = 0
        rec["ok_count"] = 0
        rec["consecutive_fails"] = 0

    return rec


_REAL_OUTBOUND_KEYS: frozenset[str] = frozenset({
    "uuid",
    "method",
    "password",
    "tls",
    "streamSettings",
    "private_key",
    "peers",
})


def _has_real_security_fields(raw_obj: dict[str, Any]) -> bool:
    if any(k in raw_obj for k in _REAL_OUTBOUND_KEYS):
        return True
    sett = raw_obj.get("settings")
    return isinstance(sett, dict) and bool(sett)


def _is_legacy_or_insecure_entry(rec: dict[str, Any]) -> bool:
    """Выявляет устаревшие записи Zapret и небезопасные конфигурации (weak ciphers / insecure TLS)."""
    if rec.get("antidpi_strategy") is not None:
        return True
    note_lower = str(rec.get("note") or "").lower()
    if "zapret" in note_lower:
        return True
    raw_obj = rec.get("import_obj")
    if isinstance(raw_obj, dict) and _has_real_security_fields(raw_obj):
        eng = str(rec.get("engine") or (EngineType.XRAY if raw_obj.get("protocol") else EngineType.SINGBOX))
        if is_insecure_server(raw_obj, engine=eng):
            return True
    return False


def server_from_cache_entry(
    entry: dict[str, Any],
    *,
    require_endpoint: bool = False,
) -> Server | None:
    """Восстанавливает объект Server из записи кэша results.json (SSOT)."""
    if _is_legacy_or_insecure_entry(entry):
        return None
    raw_obj = entry.get("import_obj")
    if not isinstance(raw_obj, dict):
        return None
    hp = extract_host_port(raw_obj)
    if require_endpoint and (not hp.host or not hp.port):
        return None
    eng = str(entry.get("engine") or "")
    if not eng:
        eng = EngineType.XRAY if raw_obj.get("protocol") else EngineType.SINGBOX
    res = str(entry.get("result", ""))
    is_ok = res == RESULT_OK
    is_tunnel_alive = is_alive_exportable(res)
    state = str(entry.get("state", STATE_ACTIVE if is_tunnel_alive else STATE_DEGRADED))
    was_agy_ok = bool(entry.get("was_agy_ok", is_ok or bool(entry.get("last_ok"))))
    return Server(
        group_id=0,
        group_name="",
        name=str(raw_obj.get("tag", "")),
        engine=eng,
        server=hp.host,
        server_port=hp.port,
        import_obj=raw_obj,
        source="cache",
        result=res,
        country=str(entry.get("country", "")),
        ip_out=str(entry.get("ip_out", "")),
        country_code=str(entry.get("country_code", "")),
        city=str(entry.get("city", "")),
        org=str(entry.get("org", "")),
        ingress_country_code=str(entry.get("ingress_country_code", "")),
        ingress_ip=str(entry.get("ingress_ip", "")),
        via_chain=bool(entry.get("via_chain", False)),
        was_agy_ok=was_agy_ok,
        score=int(entry.get("score", 70 if is_ok else 0)),
        state=state,
        consecutive_fails=int(entry.get("consecutive_fails", 0)),
        note=str(entry.get("note") or ""),
        visibilities=normalize_visibilities(entry.get("visibilities")),
    )


def default_cache_path() -> Path:
    from .engines import default_data_dir

    return default_data_dir() / DEFAULT_CACHE_NAME


def utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.UTC).replace(tzinfo=None)


class ResultCache:
    def __init__(self, path: Path | None = None, ttl_map: dict[str, int] | None = None) -> None:
        self.path = Path(path) if path else default_cache_path()
        self.ttl_map = ttl_map or dict(DEFAULT_TTLS)
        self.entries: dict[str, dict[str, Any]] = {}
        self.meta: dict[str, Any] = {}

    @classmethod
    def from_file(cls, path: Path | None = None, ttl_map: dict[str, int] | None = None) -> ResultCache:
        """Создаёт экземпляр ResultCache и загружает записи с диска (P.3.7)."""
        instance = cls(path=path, ttl_map=ttl_map)
        instance.load()
        return instance

    def get_meta(self, key: str, default: Any = None) -> Any:
        return self.meta.get(key, default)

    def set_meta(self, key: str, value: Any) -> None:
        self.meta[key] = value

    def load(self) -> None:
        if not self.path.exists():
            self.entries = {}
            self.meta = {}
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                raw_meta = data.get("meta")
                self.meta = dict(raw_meta) if isinstance(raw_meta, dict) else {}
                servers = data.get("servers")
                if isinstance(servers, dict):
                    self.entries = {
                        k: _normalize_entry(v)
                        for k, v in servers.items()
                        if isinstance(k, str)
                        and isinstance(v, dict)
                        and not _is_legacy_or_insecure_entry(v)
                    }
                else:
                    self.entries = {}
            else:
                self.entries = {}
                self.meta = {}
        except (OSError, json.JSONDecodeError):
            self.entries = {}
            self.meta = {}

    def get_valid(self, server_key: str, now: _dt.datetime | None = None) -> dict[str, Any] | None:
        rec = self.entries.get(server_key)
        if not rec:
            return None
        res = rec.get("result")
        if not isinstance(res, str) or res not in self.ttl_map:
            return None
        ttl = self.ttl_map[res]
        if res == RESULT_DEAD and str(rec.get("state") or "") == STATE_DEGRADED:
            alive_ttl = self.ttl_map.get(RESULT_ALIVE, 0)
            if alive_ttl > 0:
                ttl = min(ttl, alive_ttl) if ttl > 0 else alive_ttl
        checked_s = rec.get("checked")
        if not isinstance(checked_s, str):
            return None
        try:
            checked = _dt.datetime.fromisoformat(checked_s)
        except ValueError:
            return None
        now_dt = now or utcnow()
        if ttl <= 0 or (now_dt - checked).total_seconds() <= ttl:
            return rec
        return None

    def is_valid(self, server_key: str, now: _dt.datetime | None = None) -> bool:
        return self.get_valid(server_key, now=now) is not None

    def get_valid_server(self, server: Server, now: _dt.datetime | None = None) -> dict[str, Any] | None:
        return self.get_valid(server.cache_key, now=now)

    def put(
        self,
        server_key: str,
        record: dict[str, Any],
        force: bool = False,
        now: _dt.datetime | None = None,
    ) -> None:
        if not force:
            cur = self.get_valid(server_key, now=now)
            if cur:
                cur_prio = RESULT_PRIORITIES.get(str(cur.get("result", "")), 0)
                new_prio = RESULT_PRIORITIES.get(str(record.get("result", "")), 0)
                if cur_prio >= new_prio:
                    return
        self.entries[server_key] = record

    def update_from_server(self, server: Server, now: _dt.datetime | None = None) -> None:
        if server.result not in self.ttl_map:
            return
        now_dt = now or utcnow()
        now_s = now_dt.isoformat(timespec="seconds")
        cur_raw = self.entries.get(server.cache_key) or {}
        cur = _normalize_entry(dict(cur_raw)) if cur_raw else {}

        cur_is_ok = cur.get("result") == RESULT_OK
        cur_ok_count = int(cur.get("ok_count", 1 if cur_is_ok else 0))
        cur_check_count = int(cur.get("check_count", 0)) + 1
        cur_fails = int(cur.get("consecutive_fails", 0))

        decision = resolve_lifecycle(
            ok_count=cur_ok_count,
            consecutive_fails=cur_fails,
            probe_result=server.result,
        )
        new_state = decision.state
        new_fails = decision.consecutive_fails
        new_ok_count = decision.ok_count
        new_score = calculate_score(
            ok_count=new_ok_count,
            consecutive_fails=new_fails,
            latency_ms=server.latency_ms,
        )

        first_seen = cur.get("first_seen") or now_s
        last_ok = now_s if server.result == RESULT_OK else (cur.get("last_ok") or "")
        was_agy_ok = (
            True
            if server.result == RESULT_OK
            else (False if server.result in TERMINAL_FAILURES else bool(cur.get("was_agy_ok", False)))
        )

        if is_alive_exportable(server.result):
            effective_via_chain = server.via_chain
        elif new_state == STATE_DEGRADED:
            effective_via_chain = server.via_chain or bool(cur.get("via_chain", False))
        else:
            effective_via_chain = server.via_chain

        server.state = new_state
        server.score = new_score
        server.consecutive_fails = new_fails
        norm_vis = normalize_visibilities(server.visibilities)
        server.was_agy_ok = was_agy_ok
        server.via_chain = effective_via_chain
        server.visibilities = norm_vis

        rec: dict[str, Any] = {
            "checked": now_s,
            "result": server.result,
            "country": server.country or cur.get("country", ""),
            "ip_out": server.ip_out or cur.get("ip_out", ""),
            "country_code": server.country_code or cur.get("country_code", ""),
            "city": server.city or cur.get("city", ""),
            "org": server.org or cur.get("org", ""),
            "latency_ms": server.latency_ms,
            "note": server.note,
            "web_status": server.web_status or cur.get("web_status", ""),
            "ingress_country_code": server.ingress_country_code or cur.get("ingress_country_code", ""),
            "ingress_ip": server.ingress_ip or cur.get("ingress_ip", ""),
            "via_chain": effective_via_chain,
            "was_agy_ok": was_agy_ok,
            "state": new_state,
            "score": new_score,
            "consecutive_fails": new_fails,
            "ok_count": new_ok_count,
            "check_count": cur_check_count,
            "first_seen": first_seen,
            "last_ok": last_ok,
            "visibilities": [v.value for v in norm_vis],
        }
        if is_alive_exportable(server.result, new_state) or new_state == STATE_DEGRADED:
            rec["engine"] = server.engine or cur.get("engine", "")
            rec["import_obj"] = server.import_obj or cur.get("import_obj")
        self.put(server.cache_key, rec, force=True, now=now_dt)

    def enrich_from_server(self, server: Server) -> bool:
        rec = self.entries.get(server.cache_key)
        if not rec:
            return False
        changed = False
        if server.source != "cache":
            new_vis = [v.value for v in normalize_visibilities(server.visibilities)]
            if rec.get("visibilities") != new_vis:
                rec["visibilities"] = new_vis
                changed = True
        if not is_alive_exportable(str(rec.get("result", ""))):
            return changed
        if server.import_obj and not rec.get("import_obj"):
            rec["engine"] = server.engine
            rec["import_obj"] = server.import_obj
            changed = True
        if server.country_code and not rec.get("country_code"):
            rec["country_code"] = server.country_code
            rec["city"] = server.city
            rec["org"] = server.org
            changed = True
        if server.ingress_country_code and not rec.get("ingress_country_code"):
            rec["ingress_country_code"] = server.ingress_country_code
            rec["ingress_ip"] = server.ingress_ip
            changed = True
        return changed

    def enrich_geo_from_ips(self, ip_map: dict[str, GeoLocation]) -> int:
        """Обогащает записи кэша живых туннелей гео-метаданными из словаря {ip: GeoLocation}."""
        changed_count = 0
        for rec in self.entries.values():
            if not is_alive_exportable(str(rec.get("result", ""))):
                continue
            ip = str(rec.get("ip_out") or "").strip()
            if not ip or ip not in ip_map:
                continue
            geo = ip_map[ip]
            if not geo.country_code and not geo.country:
                continue
            rec_changed = False
            if not rec.get("country_code") and geo.country_code:
                rec["country_code"] = geo.country_code
                rec_changed = True
            if not rec.get("city") and geo.city:
                rec["city"] = geo.city
                rec_changed = True
            if not rec.get("org") and geo.org:
                rec["org"] = geo.org
                rec_changed = True
            if not rec.get("country") and geo.country:
                rec["country"] = geo.country
                rec_changed = True
            if rec_changed:
                changed_count += 1
        return changed_count

    def prune_expired_dead(self, now: _dt.datetime | None = None) -> int:
        """Удаляет из кэша истёкшие по TTL записи DEAD в финальном состоянии STATE_DEAD."""
        ttl = self.ttl_map.get(RESULT_DEAD, 0)
        if ttl <= 0:
            return 0
        now_dt = now or utcnow()
        expired_keys: list[str] = []
        for key, rec in self.entries.items():
            if rec.get("result") != RESULT_DEAD or rec.get("state") != STATE_DEAD:
                continue
            checked_s = rec.get("checked")
            if not isinstance(checked_s, str):
                expired_keys.append(key)
                continue
            try:
                checked = _dt.datetime.fromisoformat(checked_s)
            except ValueError:
                expired_keys.append(key)
                continue
            if (now_dt - checked).total_seconds() > ttl:
                expired_keys.append(key)

        for key in expired_keys:
            del self.entries[key]
        return len(expired_keys)

    def clear_dead(self) -> int:
        """Удаляет из кэша все записи со статусом DEAD и сохраняет файл."""
        before = len(self.entries)
        self.entries = {k: v for k, v in self.entries.items() if v.get("result") != RESULT_DEAD}
        removed = before - len(self.entries)
        if removed:
            self.save()
        return removed

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        payload = {"version": CACHE_VERSION, "meta": self.meta, "servers": self.entries}
        tmp.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        tmp.replace(self.path)
