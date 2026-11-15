from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path

from .engines import DEFAULT_SINGBOX_VERSION, DEFAULT_XRAY_VERSION, app_bin_dir
from .models import EngineType, Server, ThroneGroup, ThroneVersions
from .parsers import extract_host_port, extract_proxy_outbounds_from_config, extract_tag

APP_NAME = "proxy-probe"
_snapshot_path: Path | None = None
_snapshot_source_dir: Path | None = None
_custom_throne_dir: Path | None = None


def set_throne_dir(path: Path | str | None) -> None:
    global _custom_throne_dir, _snapshot_path, _snapshot_source_dir
    _custom_throne_dir = Path(path).resolve() if path else None
    _snapshot_path = None
    _snapshot_source_dir = None


def find_throne_dir(custom_path: Path | str | None = None) -> Path:
    if custom_path:
        p = Path(custom_path).resolve()
        if p.exists():
            return p
    if _custom_throne_dir and _custom_throne_dir.exists():
        return _custom_throne_dir

    env_dir = os.environ.get("THRONE_DIR")
    if env_dir:
        p = Path(env_dir).resolve()
        if p.exists():
            return p

    candidates: list[Path] = []
    for var in ("LOCALAPPDATA", "APPDATA", "ProgramFiles", "ProgramFiles(x86)"):
        val = os.environ.get(var)
        if val:
            candidates.append(Path(val) / "Throne")

    for c in candidates:
        if (c / "ThroneCore.exe").is_file() or (c / "config" / "throne.db").is_file():
            return c.resolve()

    for c in candidates:
        if c.is_dir():
            return c.resolve()

    if candidates:
        first_cand, *_ = candidates
        return first_cand
    return Path.home() / "AppData" / "Local" / "Throne"


def default_throne_dir() -> Path:
    return find_throne_dir()


def detect_throne_versions(throne_dir: Path) -> ThroneVersions:
    exe = throne_dir / "ThroneCore.exe"
    if exe.exists():
        try:
            out = subprocess.run(
                [str(exe)],
                capture_output=True,
                timeout=10,
                cwd=str(throne_dir),
                check=False,
            )
            txt = (out.stdout or b"").decode("utf-8", "replace")
            m_sb = re.search(r"sing-box:\s*v?([0-9a-zA-Z.-]+)", txt)
            m_xr = re.search(r"Xray-core:\s*v?([0-9a-zA-Z.-]+)", txt)
            if m_sb and m_xr:
                return ThroneVersions(singbox=m_sb.group(1), xray=m_xr.group(1))
        except (OSError, subprocess.SubprocessError):
            pass

    manifest = app_bin_dir() / "current.json"
    if manifest.is_file():
        try:
            data = json.loads(manifest.read_text("utf-8"))
            sb = data.get("singbox")
            xr = data.get("xray")
            if sb and xr:
                return ThroneVersions(singbox=str(sb), xray=str(xr))
        except (OSError, json.JSONDecodeError):
            pass

    return ThroneVersions(singbox=DEFAULT_SINGBOX_VERSION, xray=DEFAULT_XRAY_VERSION)


def get_db_snapshot(throne_dir: Path | None = None, force_refresh: bool = False) -> Path:
    global _snapshot_path, _snapshot_source_dir
    base_dir = throne_dir or default_throne_dir()
    if (
        _snapshot_path is not None
        and not force_refresh
        and _snapshot_source_dir == base_dir
        and _snapshot_path.exists()
    ):
        return _snapshot_path

    src = base_dir / "config" / "throne.db"
    if not src.exists():
        raise SystemExit(
            f"throne.db не найден: {src}\nУкажите путь к Throne через --throne-dir <путь> или переменную THRONE_DIR"
        )
    dst = Path(tempfile.gettempdir()) / APP_NAME / "snapshot" / "throne.db"
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    for ext in ("-wal", "-shm"):
        s = src.with_name(src.name + ext)
        d = dst.with_name(dst.name + ext)
        if s.exists():
            shutil.copy2(s, d)
        elif d.exists():
            d.unlink()
    _snapshot_path = dst
    _snapshot_source_dir = base_dir
    return dst


def read_groups(throne_dir: Path | None = None) -> list[ThroneGroup]:
    db = get_db_snapshot(throne_dir)
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        try:
            rows = con.execute(
                """
                SELECT g.id, g.name, g.url, g.sub_options_json
                FROM groups g
                LEFT JOIN groups_order go ON g.id = go.group_id
                WHERE g.archive = 0
                ORDER BY COALESCE(go.display_order, 999999) ASC, g.id ASC
                """
            ).fetchall()
        except sqlite3.OperationalError:
            rows = con.execute(
                "SELECT id, name, url, sub_options_json FROM groups WHERE archive=0 ORDER BY id"
            ).fetchall()
        result: list[ThroneGroup] = []
        for r in rows:
            raw_opt = r["sub_options_json"]
            remove_insecure = False
            if raw_opt:
                try:
                    opts = json.loads(raw_opt)
                    if isinstance(opts, dict):
                        remove_insecure = bool(opts.get("remove_insecure", False))
                except (json.JSONDecodeError, TypeError):
                    pass
            result.append(
                ThroneGroup(
                    id=int(r["id"]),
                    name=str(r["name"] or ""),
                    url=str(r["url"] or ""),
                    remove_insecure=remove_insecure,
                )
            )
        return result
    finally:
        con.close()


def read_profiles_for_group(gid: int, group_name: str = "", throne_dir: Path | None = None) -> list[Server]:
    db = get_db_snapshot(throne_dir)
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        profiles_order: list[int] = []
        try:
            grow = con.execute("SELECT profiles_json FROM groups WHERE id=?", (gid,)).fetchone()
            if grow and grow["profiles_json"]:
                raw_pj = json.loads(grow["profiles_json"])
                if isinstance(raw_pj, list):
                    profiles_order = [int(x) for x in raw_pj if isinstance(x, (int, str)) and str(x).isdigit()]
        except (sqlite3.Error, json.JSONDecodeError, ValueError):
            profiles_order = []

        rows = con.execute("SELECT id, type, name, outbound_json FROM profiles WHERE gid=?", (gid,)).fetchall()
    finally:
        con.close()

    if profiles_order:
        order_map = {pid: idx for idx, pid in enumerate(profiles_order)}
        rows = sorted(rows, key=lambda r: (order_map.get(r["id"], 999999), r["id"]))
    else:
        rows = sorted(rows, key=lambda r: r["id"])

    out: list[Server] = []
    for r in rows:
        try:
            obj = json.loads(r["outbound_json"])
        except (json.JSONDecodeError, TypeError):
            continue
        engine: str = EngineType.XRAY if r["type"] == "xrayvless" else EngineType.SINGBOX
        if obj.get("type") == "custom" and isinstance(obj.get("config"), str):
            try:
                inner_cfg = json.loads(obj["config"])
            except (json.JSONDecodeError, TypeError):
                continue
            proxy_obs = extract_proxy_outbounds_from_config(inner_cfg)
            if not proxy_obs:
                continue
            if len(proxy_obs) > 1 and (
                inner_cfg.get("routing", {}).get("balancers")
                or inner_cfg.get("burstObservatory")
            ):
                continue
            engine = EngineType.XRAY
            for po in proxy_obs:
                hp = extract_host_port(po)
                if not hp.host:
                    continue
                name = (
                    r["name"]
                    or inner_cfg.get("remarks")
                    or obj.get("name")
                    or extract_tag(po)
                    or f"{hp.host}:{hp.port}"
                )
                out.append(
                    Server(
                        group_id=gid,
                        group_name=group_name,
                        name=name,
                        engine=engine,
                        server=hp.host,
                        server_port=hp.port,
                        import_obj=po,
                        source="db",
                    )
                )
            continue

        hp = extract_host_port(obj)
        if not hp.host:
            continue
        out.append(
            Server(
                group_id=gid,
                group_name=group_name,
                name=r["name"] or extract_tag(obj) or f"{hp.host}:{hp.port}",
                engine=engine,
                server=hp.host,
                server_port=hp.port,
                import_obj=obj,
                source="db",
            )
        )
    return out
