from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from conftest import make_runtime_context

from proxy_probe.cli import _execute_probe_pool, _is_chain_retry_candidate, build_arg_parser
from proxy_probe.models import (
    RESULT_ALIVE,
    RESULT_DEAD,
    RESULT_OK,
    EngineBinaries,
    ProbeOutcome,
    Server,
    ThroneGroup,
    ThroneVersions,
)
from proxy_probe.orchestrator import GatheredSources


def test_wireguard_chain_retry_allowed_and_lock_file(tmp_path: Path) -> None:
    import pytest

    from proxy_probe.cli import _acquire_run_lock

    wg_dead = Server(
        -3,
        "WARP",
        "wg1",
        "sing-box",
        "162.159.192.1",
        2408,
        {"type": "wireguard"},
        "fresh",
        result=RESULT_DEAD,
        note="preflight: обрыв payload",
    )
    assert _is_chain_retry_candidate(wg_dead) is True

    lock_path = tmp_path / ".pxp.lock"
    with (
        _acquire_run_lock(lock_path),
        pytest.raises(SystemExit, match="уже запущенный экземпляр"),
        _acquire_run_lock(lock_path),
    ):
        pass


def test_run_probe_pipeline_autonomous_without_throne_db(tmp_path: Path, monkeypatch: Any) -> None:
    import json

    from proxy_probe.cli import _run_probe_pipeline

    subs_file = tmp_path / "subs.json"
    subs_file.write_text(
        json.dumps(
            {
                "subscriptions": [
                    {
                        "id": 1001,
                        "name": "TestSub",
                        "url": "https://example.com/sub",
                        "visibility": "public",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    conf_dir = tmp_path / "conf"
    conf_dir.mkdir()
    cache_file = tmp_path / "results.json"

    monkeypatch.setattr("proxy_probe.cli.read_groups", MagicMock(side_effect=SystemExit("no throne.db")))
    monkeypatch.setattr(
        "proxy_probe.cli_runtime.detect_throne_versions", lambda _d: ThroneVersions("1.14.7", "26.11.9")
    )
    monkeypatch.setattr(
        "proxy_probe.cli_runtime.ensure_binaries", lambda *_a, **_kw: EngineBinaries(Path("sb"), Path("xr"))
    )

    captured_groups: list[int] = []

    def fake_gather(groups: list[ThroneGroup], selected: set[int], **_kw: Any) -> GatheredSources:
        captured_groups.extend(g.id for g in groups if g.id in selected)
        return GatheredSources([], [])

    monkeypatch.setattr("proxy_probe.cli_runtime.gather_sources", fake_gather)
    monkeypatch.setattr("proxy_probe.cli_report.print_results_table", lambda *_a, **_kw: None)
    monkeypatch.setattr("proxy_probe.cli_report.print_summary_panel", lambda *_a, **_kw: None)

    args = build_arg_parser().parse_args(
        [
            "--stage2-mode",
            "tokenless",
            "--subs-file",
            str(subs_file),
            "--conf-dir",
            str(conf_dir),
            "--out",
            str(tmp_path),
            "--cache",
            str(cache_file),
            "--all-groups",
            "--no-pause",
        ]
    )
    _run_probe_pipeline(args, interactive_loop=False)

    assert 1001 in captured_groups
    for vis_sub in ("private", "public"):
        assert (tmp_path / vis_sub / "proxy-ok-direct.txt").is_file()
        assert (tmp_path / vis_sub / "proxy-ok-chain.txt").is_file()
        assert (tmp_path / vis_sub / "proxy-alive-direct.txt").is_file()
        assert (tmp_path / vis_sub / "proxy-alive-chain.txt").is_file()
    assert (tmp_path / "proxy-probe.jsonl").is_file()
    assert not (tmp_path / "report.md").exists()


def test_execute_probe_pool_runs_auto_warp_when_to_probe_empty(tmp_path: Path) -> None:
    from proxy_probe.models import Stage2Mode
    from proxy_probe.sources import WARP_GROUP_ID

    warp_srv = Server(
        WARP_GROUP_ID,
        "WARP (локальный)",
        "warp1",
        "sing-box",
        "162.159.192.1",
        2408,
        {
            "type": "wireguard",
            "address": ["172.16.0.2/32"],
            "private_key": "SYNTHETIC_PRIV_KEY_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",  # pragma: allowlist secret
            "peers": [{"address": "162.159.192.1", "port": 2408, "public_key": "pub="}],
        },
        "fresh",
        result=RESULT_OK,
    )
    warp_file = tmp_path / "warp-awg.txt"
    ctx = make_runtime_context(
        out_dir=tmp_path,
        stage2_mode=Stage2Mode.TOKENLESS,
        auto_warp=True,
        warp_min=5,
        warp_batch=2,
        warp_workers=1,
        warp_awg_file=warp_file,
    )
    with patch("proxy_probe.cli_pool.generate_and_probe_warp_candidates", return_value=[warp_srv]) as mock_warp:
        summary = _execute_probe_pool(
            to_probe=[],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
            all_servers=[],
        )

    assert summary.interrupted is False
    assert summary.completed == 1
    mock_warp.assert_called_once()
    assert warp_file.is_file()
    assert (tmp_path / "private" / "proxy-ok-direct.txt").is_file()


def test_execute_probe_pool_exports_and_checkpoints_before_auto_warp_and_stage3(tmp_path: Path) -> None:
    import json

    from proxy_probe.cache import ResultCache
    from proxy_probe.cli import _finalize_and_report
    from proxy_probe.models import Stage2Mode
    from proxy_probe.sources import WARP_GROUP_ID

    cache_file = tmp_path / "results.json"
    cache = ResultCache(path=cache_file)
    s_ok = Server(
        1,
        "Sub",
        "ok1",
        "sing-box",
        "1.1.1.1",
        443,
        {"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh",
        index=1,
    )
    s_dpi = Server(
        1,
        "Sub",
        "dpi1",
        "sing-box",
        "2.2.2.2",
        443,
        {"type": "vless", "server": "2.2.2.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh",
        index=2,
    )

    observed_during_warp: dict[str, Any] = {}

    def fake_live(
        _bin: str,
        _xr: bool,
        objs: list[dict[str, Any]],
        _tm: Any,
        chain_port: int | None = None,
        **_kw: Any,
    ) -> list[ProbeOutcome]:
        out: list[ProbeOutcome] = []
        for obj in objs:
            if obj.get("server") == "1.1.1.1" and chain_port is None:
                out.append(ProbeOutcome(result=RESULT_OK, country_code="DE", ip_out="1.1.1.1", latency_ms=50))
            elif obj.get("server") == "2.2.2.2" and chain_port is not None:
                out.append(
                    ProbeOutcome(
                        result=RESULT_OK,
                        country_code="NL",
                        ip_out="2.2.2.2",
                        latency_ms=110,
                        via_chain=True,
                    )
                )
            else:
                out.append(ProbeOutcome(result=RESULT_DEAD, note="preflight: обрыв payload (16/64 КБ)"))
        return out

    def fake_warp(**_kw: Any) -> list[Server]:
        ok_txt = tmp_path / "private" / "proxy-ok-direct.txt"
        observed_during_warp["ok_direct_exists"] = ok_txt.is_file()
        observed_during_warp["ok_direct_content"] = ok_txt.read_text(encoding="utf-8") if ok_txt.is_file() else ""
        observed_during_warp["cache_exists"] = cache_file.is_file()
        observed_during_warp["cache_keys"] = set(json.loads(cache_file.read_text(encoding="utf-8"))["servers"].keys())
        return [
            Server(
                WARP_GROUP_ID,
                "WARP",
                "w1",
                "sing-box",
                "162.159.192.1",
                2408,
                {
                    "type": "wireguard",
                    "address": ["172.16.0.2/32"],
                    "private_key": "SYNTHETIC_WARP_PRIV_KEY_AAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",  # pragma: allowlist secret
                    "peers": [{"address": "162.159.192.1", "port": 2408, "public_key": "pub="}],
                },
                "fresh",
                result=RESULT_ALIVE,
            )
        ]

    mock_bridge = MagicMock()
    mock_bridge.__enter__.return_value.port = 20950
    ctx = make_runtime_context(
        cache=cache,
        cache_path=cache_file,
        out_dir=tmp_path,
        stage2_mode=Stage2Mode.TOKENLESS,
        auto_warp=True,
        warp_min=5,
        chain=True,
        use_rep_filter=False,
        table_mode="none",
    )
    with (
        patch("proxy_probe.cli_stages._liveness_batch_worker", side_effect=fake_live),
        patch("proxy_probe.cli_pool.generate_and_probe_warp_candidates", side_effect=fake_warp),
        patch("proxy_probe.cli_pool.ChainBridge", return_value=mock_bridge),
    ):
        summary = _execute_probe_pool(
            to_probe=[s_ok, s_dpi],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
            all_servers=[s_ok, s_dpi],
        )
        _finalize_and_report(
            ctx=ctx,
            servers=[s_ok, s_dpi],
            to_probe=[s_ok, s_dpi],
            warnings=[],
            dt=1.0,
            cached_counts={},
        )

    assert summary.interrupted is False
    assert observed_during_warp["ok_direct_exists"] is True
    assert "1.1.1.1" in observed_during_warp["ok_direct_content"]
    assert observed_during_warp["cache_exists"] is True
    assert s_ok.cache_key in observed_during_warp["cache_keys"]
    assert s_dpi.cache_key not in observed_during_warp["cache_keys"]
    assert cache.entries[s_ok.cache_key]["ok_count"] == 1
    assert cache.entries[s_ok.cache_key]["check_count"] == 1
    assert cache.entries[s_dpi.cache_key]["result"] == RESULT_OK
    assert cache.entries[s_dpi.cache_key]["via_chain"] is True


def test_run_probe_pipeline_tui_without_throne_db_skips_early_agy_health(tmp_path: Path, monkeypatch: Any) -> None:
    import json

    from proxy_probe.cli import _run_probe_pipeline

    subs_file = tmp_path / "subs.json"
    subs_file.write_text(
        json.dumps(
            {
                "subscriptions": [
                    {
                        "id": 1001,
                        "name": "TestSub",
                        "url": "https://example.com/sub",
                        "visibility": "public",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    conf_dir = tmp_path / "conf"
    conf_dir.mkdir()
    cache_file = tmp_path / "results.json"

    monkeypatch.setattr("proxy_probe.cli.read_groups", MagicMock(side_effect=SystemExit("no throne.db")))
    monkeypatch.setattr(
        "proxy_probe.cli_runtime.read_profiles_for_group",
        MagicMock(side_effect=SystemExit("throne.db не найден")),
    )
    monkeypatch.setattr("proxy_probe.cli_runtime.interactive_select", lambda *_a, **_kw: set())
    mock_health = MagicMock(side_effect=AssertionError("check_agy_health must not run before selection"))
    monkeypatch.setattr("proxy_probe.cli_runtime.check_agy_health", mock_health)

    args = build_arg_parser().parse_args(
        [
            "--subs-file",
            str(subs_file),
            "--conf-dir",
            str(conf_dir),
            "--out",
            str(tmp_path),
            "--cache",
            str(cache_file),
            "--no-pause",
        ]
    )
    _run_probe_pipeline(args, interactive_loop=True)
    mock_health.assert_not_called()


def test_execute_probe_pool_representative_filter_isolates_distinct_sni(tmp_path: Path) -> None:
    s_dead_sni = Server(
        1,
        "g",
        "dead-worker",
        "sing-box",
        "104.21.1.1",
        443,
        {"type": "vless", "server": "104.21.1.1", "server_port": 443, "tls": {"server_name": "dead.workers.dev"}},
        "fresh",
    )
    s_alive_sni = Server(
        1,
        "g",
        "alive-worker",
        "sing-box",
        "104.21.1.1",
        443,
        {"type": "vless", "server": "104.21.1.1", "server_port": 443, "tls": {"server_name": "alive.workers.dev"}},
        "fresh",
    )

    def fake_live(_bin: str, _xr: bool, objs: list[dict[str, Any]], _tm: Any, **_kw: Any) -> list[ProbeOutcome]:
        out: list[ProbeOutcome] = []
        for obj in objs:
            sni = str((obj.get("tls") or {}).get("server_name") or "")
            if sni == "dead.workers.dev":
                out.append(ProbeOutcome(result=RESULT_DEAD, note="preflight: сброс"))
            else:
                out.append(ProbeOutcome(result=RESULT_OK, country_code="DE", ip_out="1.2.3.4", latency_ms=90))
        return out

    from proxy_probe.models import Stage2Mode

    ctx = make_runtime_context(
        use_tcp_prefilter=False,
        use_rep_filter=True,
        chain=False,
        out_dir=tmp_path,
        stage2_mode=Stage2Mode.TOKENLESS,
    )
    with patch("proxy_probe.cli_stages._liveness_batch_worker", side_effect=fake_live):
        summary = _execute_probe_pool(
            to_probe=[s_dead_sni, s_alive_sni],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
        )

    assert summary.interrupted is False
    assert s_dead_sni.result == RESULT_DEAD
    assert s_alive_sni.result == RESULT_OK


def test_setup_environment_api_key_mode_and_missing_key(tmp_path: Path, monkeypatch: Any) -> None:
    import pytest

    from proxy_probe.cli import _has_direct_cli_mode, _setup_environment
    from proxy_probe.models import Stage2Mode

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    parser = build_arg_parser()
    args_missing = parser.parse_args(["--stage2-mode", "api-key", "--out", str(tmp_path), "--no-cache"])
    assert _has_direct_cli_mode(args_missing, []) is True

    with (
        patch("proxy_probe.cli_runtime._resolve_agy_bin", side_effect=AssertionError("agy must not be resolved")),
        patch("proxy_probe.cli_runtime.check_agy_health", side_effect=AssertionError("agy health must not run")),
        pytest.raises(SystemExit, match="GEMINI_API_KEY"),
    ):
        _setup_environment(args_missing)

    monkeypatch.setenv("GEMINI_API_KEY", "synthetic-cli-key")  # pragma: allowlist secret
    args_ok = parser.parse_args(["--stage2-mode", "api-key", "--out", str(tmp_path), "--no-cache"])
    with (
        patch("proxy_probe.cli_runtime._resolve_agy_bin", side_effect=AssertionError("agy must not be resolved")),
        patch("proxy_probe.cli_runtime.check_agy_health", side_effect=AssertionError("agy health must not run")),
        patch("proxy_probe.cli_runtime.detect_throne_versions", return_value=ThroneVersions("1.14.7", "26.11.9")),
        patch("proxy_probe.cli_runtime.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
    ):
        ctx = _setup_environment(args_ok)

    assert ctx.stage2_mode == Stage2Mode.API_KEY
    assert ctx.gemini_api_key == "synthetic-cli-key"  # pragma: allowlist secret
    assert ctx.agy_bin == ""


