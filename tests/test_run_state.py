from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from proxy_probe.cache import ResultCache
from proxy_probe.cli import _run_probe_pipeline, build_arg_parser
from proxy_probe.models import (
    RESULT_ALIVE,
    RESULT_DEAD,
    RESULT_OK,
    EngineBinaries,
    ProbeOutcome,
    Server,
    Stage2Mode,
    ThroneVersions,
)
from proxy_probe.orchestrator import GatheredSources
from proxy_probe.run_state import (
    compute_scope_hash,
    load_run_state,
    save_run_state,
    server_needs_probe,
)


def _srv(idx: int, host: str, *, result: str = "", note: str = "") -> Server:
    return Server(
        group_id=1,
        group_name="Sub",
        name=f"s{idx}",
        engine="sing-box",
        server=host,
        server_port=443,
        import_obj={
            "type": "vless",
            "server": host,
            "server_port": 443,
            "uuid": f"u-{idx}",
            "tls": {"enabled": True},
        },
        source="fresh",
        index=idx,
        result=result,
        note=note,
    )


def test_run_state_save_load_scope_and_expiry(tmp_path: Path) -> None:
    state_path = tmp_path / "run_state.json"
    t0 = _dt.datetime(2026, 12, 26, 10, 0, 0)
    s1 = _srv(1, "1.1.1.1", result=RESULT_OK)
    save_run_state(
        state_path,
        created_at=t0.isoformat(timespec="seconds"),
        scope_hash="abc123",
        subs_hash="sub1",
        stage="stage3a",
        stage3_done_keys={s1.cache_key},
        servers=[s1],
        now=t0,
    )

    loaded = load_run_state(
        state_path,
        max_age_s=3600,
        expected_scope_hash="abc123",
        now=t0 + _dt.timedelta(seconds=1800),
    )
    assert loaded is not None
    assert loaded.stage == "stage3a"
    assert s1.cache_key in loaded.stage3_done_keys
    assert loaded.servers[0].server == "1.1.1.1"

    assert load_run_state(state_path, max_age_s=3600, expected_scope_hash="other", now=t0) is None
    assert (
        load_run_state(
            state_path,
            max_age_s=3600,
            expected_scope_hash="abc123",
            now=t0 + _dt.timedelta(seconds=4000),
        )
        is None
    )


def test_server_needs_probe_distinguishes_settled_stage3_dead() -> None:
    s_done_dead = _srv(1, "1.1.1.1", result=RESULT_DEAD, note="preflight: timeout")
    s_pending_dpi = _srv(2, "2.2.2.2", result=RESULT_DEAD, note="preflight: timeout")
    s_alive_wait_agy = _srv(3, "3.3.3.3", result=RESULT_ALIVE)
    done = {s_done_dead.cache_key}

    assert (
        server_needs_probe(
            s_done_dead,
            stage2_mode=Stage2Mode.TOKENLESS,
            chain_enabled=True,
            chain_tcp_dead=False,
            stage3_done_keys=done,
        )
        is False
    )
    assert (
        server_needs_probe(
            s_pending_dpi,
            stage2_mode=Stage2Mode.TOKENLESS,
            chain_enabled=True,
            chain_tcp_dead=False,
            stage3_done_keys=done,
        )
        is True
    )
    assert (
        server_needs_probe(
            s_alive_wait_agy,
            stage2_mode=Stage2Mode.AGY,
            chain_enabled=True,
            chain_tcp_dead=False,
            stage3_done_keys=done,
        )
        is True
    )
    assert (
        server_needs_probe(
            s_alive_wait_agy,
            stage2_mode=Stage2Mode.TOKENLESS,
            chain_enabled=True,
            chain_tcp_dead=False,
            stage3_done_keys=done,
        )
        is False
    )


def test_resume_pipeline_continues_stage3_without_reprobing_settled_nodes(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    subs_file = tmp_path / "subs.json"
    subs_payload = {"subscriptions": [{"id": 101, "name": "S", "url": "https://example.com/s", "visibility": "public"}]}
    subs_file.write_text(json.dumps(subs_payload), encoding="utf-8")
    conf_dir = tmp_path / "conf"
    conf_dir.mkdir()
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    cache_file = out_dir / "results.json"

    s_direct_ok = _srv(1, "1.1.1.1", result=RESULT_OK)
    s_dpi_done_dead = _srv(2, "2.2.2.2", result=RESULT_DEAD, note="preflight: timeout")
    s_dpi_remaining = _srv(3, "3.3.3.3", result=RESULT_DEAD, note="preflight: timeout")

    from proxy_probe.run_state import compute_subs_fingerprint

    scope_hash = compute_scope_hash(
        selected_groups={101, -1},
        stage2_mode=Stage2Mode.TOKENLESS,
        chain=True,
        chain_tcp_dead=False,
        use_tcp_prefilter=False,
        use_payload_check=True,
        use_geo_precheck=True,
        auto_warp=False,
        check_web=False,
    )
    subs_hash = compute_subs_fingerprint(subs_file)
    state_path = out_dir / "run_state.json"
    save_run_state(
        state_path,
        created_at=_dt.datetime.now(_dt.UTC).replace(tzinfo=None).isoformat(timespec="seconds"),
        scope_hash=scope_hash,
        subs_hash=subs_hash,
        stage="stage3a",
        stage3_done_keys={s_dpi_done_dead.cache_key},
        servers=[s_direct_ok, s_dpi_done_dead, s_dpi_remaining],
    )

    monkeypatch.setattr("proxy_probe.cli.read_groups", MagicMock(side_effect=SystemExit("no db")))
    monkeypatch.setattr(
        "proxy_probe.cli_runtime.detect_throne_versions", lambda _d: ThroneVersions("1.14.7", "26.11.9")
    )
    monkeypatch.setattr(
        "proxy_probe.cli_runtime.ensure_binaries", lambda *_a, **_kw: EngineBinaries(Path("sb"), Path("xr"))
    )
    monkeypatch.setattr("proxy_probe.cli_report.print_results_table", lambda *_a, **_kw: None)
    monkeypatch.setattr("proxy_probe.cli_report.print_summary_panel", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        "proxy_probe.cli_runtime.gather_sources",
        MagicMock(side_effect=AssertionError("gather_sources must not run when subs_hash matches")),
    )

    probed_hosts: list[tuple[str, int | None]] = []

    def fake_live(
        _bin: str, _xr: bool, objs: list[dict[str, Any]], _tm: Any, chain_port: int | None = None, **_kw: Any
    ) -> list[ProbeOutcome]:
        out: list[ProbeOutcome] = []
        for obj in objs:
            host = str(obj.get("server"))
            probed_hosts.append((host, chain_port))
            out.append(ProbeOutcome(result=RESULT_OK, country_code="NL", ip_out=host, latency_ms=80, via_chain=True))
        return out

    mock_bridge = MagicMock()
    mock_bridge.__enter__.return_value.port = 20980
    args = build_arg_parser().parse_args(
        [
            "--all-groups",
            "--stage2-mode",
            "tokenless",
            "--subs-file",
            str(subs_file),
            "--conf-dir",
            str(conf_dir),
            "--out",
            str(out_dir),
            "--cache",
            str(cache_file),
            "--no-tcp-prefilter",
            "--no-rep-filter",
            "--resume",
            "--no-pause",
        ]
    )
    with (
        patch("proxy_probe.cli_stages._liveness_batch_worker", side_effect=fake_live),
        patch("proxy_probe.cli_pool.ChainBridge", return_value=mock_bridge),
    ):
        _run_probe_pipeline(args, interactive_loop=False)

    assert probed_hosts == [("3.3.3.3", 20980)]
    assert not state_path.exists()
    ok_chain = json.loads((out_dir / "private" / "proxy-ok-chain.txt").read_text("utf-8"))
    assert [x["server"] for x in ok_chain] == ["3.3.3.3"]


def test_resume_merges_progress_when_subscriptions_change_and_no_resume_clears(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    subs_file = tmp_path / "subs.json"
    subs_payload = {"subscriptions": [{"id": 101, "name": "S", "url": "https://example.com/s", "visibility": "public"}]}
    subs_file.write_text(json.dumps(subs_payload), encoding="utf-8")
    conf_dir = tmp_path / "conf"
    conf_dir.mkdir()
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    cache_file = out_dir / "results.json"

    s1_done = _srv(1, "1.1.1.1", result=RESULT_OK)

    scope_hash = compute_scope_hash(
        selected_groups={101, -1},
        stage2_mode=Stage2Mode.TOKENLESS,
        chain=False,
        chain_tcp_dead=False,
        use_tcp_prefilter=False,
        use_payload_check=True,
        use_geo_precheck=True,
        auto_warp=False,
        check_web=False,
    )
    state_path = out_dir / "run_state.json"
    save_run_state(
        state_path,
        created_at=_dt.datetime.now(_dt.UTC).replace(tzinfo=None).isoformat(timespec="seconds"),
        scope_hash=scope_hash,
        subs_hash="old-subs-hash",
        stage="stage1",
        stage3_done_keys=set(),
        servers=[s1_done],
    )

    monkeypatch.setattr("proxy_probe.cli.read_groups", MagicMock(side_effect=SystemExit("no db")))
    monkeypatch.setattr(
        "proxy_probe.cli_runtime.detect_throne_versions", lambda _d: ThroneVersions("1.14.7", "26.11.9")
    )
    monkeypatch.setattr(
        "proxy_probe.cli_runtime.ensure_binaries", lambda *_a, **_kw: EngineBinaries(Path("sb"), Path("xr"))
    )
    monkeypatch.setattr("proxy_probe.cli_report.print_results_table", lambda *_a, **_kw: None)
    monkeypatch.setattr("proxy_probe.cli_report.print_summary_panel", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        "proxy_probe.cli_runtime.gather_sources",
        lambda *_a, **_kw: GatheredSources([_srv(1, "1.1.1.1"), _srv(2, "4.4.4.4")], []),
    )

    probed_hosts: list[str] = []

    def fake_live(_bin: str, _xr: bool, objs: list[dict[str, Any]], _tm: Any, **_kw: Any) -> list[ProbeOutcome]:
        out: list[ProbeOutcome] = []
        for obj in objs:
            host = str(obj.get("server"))
            probed_hosts.append(host)
            out.append(ProbeOutcome(result=RESULT_OK, country_code="DE", ip_out=host, latency_ms=50))
        return out

    args_resume = build_arg_parser().parse_args(
        [
            "--all-groups",
            "--stage2-mode",
            "tokenless",
            "--subs-file",
            str(subs_file),
            "--conf-dir",
            str(conf_dir),
            "--out",
            str(out_dir),
            "--cache",
            str(cache_file),
            "--no-tcp-prefilter",
            "--no-rep-filter",
            "--no-chain",
            "--resume",
            "--no-pause",
        ]
    )
    with patch("proxy_probe.cli_stages._liveness_batch_worker", side_effect=fake_live):
        _run_probe_pipeline(args_resume, interactive_loop=False)

    assert probed_hosts == ["4.4.4.4"]
    assert not state_path.exists()

    # Проверка сброса --no-resume
    save_run_state(
        state_path,
        created_at=_dt.datetime.now(_dt.UTC).replace(tzinfo=None).isoformat(timespec="seconds"),
        scope_hash=scope_hash,
        subs_hash="old-subs-hash",
        stage="stage1",
        stage3_done_keys=set(),
        servers=[s1_done],
    )
    ResultCache(path=cache_file).save()
    probed_hosts.clear()
    args_fresh = build_arg_parser().parse_args(
        [
            "--all-groups",
            "--stage2-mode",
            "tokenless",
            "--subs-file",
            str(subs_file),
            "--conf-dir",
            str(conf_dir),
            "--out",
            str(out_dir),
            "--cache",
            str(cache_file),
            "--no-tcp-prefilter",
            "--no-rep-filter",
            "--no-chain",
            "--no-resume",
            "--no-pause",
        ]
    )
    with patch("proxy_probe.cli_stages._liveness_batch_worker", side_effect=fake_live):
        _run_probe_pipeline(args_fresh, interactive_loop=False)
    assert probed_hosts == ["1.1.1.1", "4.4.4.4"]
    assert not state_path.exists()
