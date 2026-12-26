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
    monkeypatch.setattr("proxy_probe.cli_pool.print_results_table", lambda *_a, **_kw: None)
    monkeypatch.setattr("proxy_probe.cli_pool.print_summary_panel", lambda *_a, **_kw: None)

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


def test_build_ttl_map_env_and_cli_precedence(monkeypatch: Any) -> None:
    from proxy_probe.cli import _build_ttl_map
    from proxy_probe.models import DEFAULT_TTLS, RESULT_BLOCK

    monkeypatch.setenv("PROXY_PROBE_TTL_OK", "10800")
    monkeypatch.setenv("PROXY_PROBE_TTL_ALIVE", "7200")
    monkeypatch.setenv("PROXY_PROBE_TTL_BLOCKED", "3600")
    monkeypatch.delenv("PROXY_PROBE_TTL_DEAD", raising=False)

    args_env = build_arg_parser().parse_args([])
    ttl_env = _build_ttl_map(args_env)
    assert ttl_env[RESULT_OK] == 10800
    assert ttl_env[RESULT_ALIVE] == 7200
    assert ttl_env[RESULT_BLOCK] == 3600
    assert ttl_env[RESULT_DEAD] == DEFAULT_TTLS[RESULT_DEAD]

    args_cli = build_arg_parser().parse_args(["--ttl-ok", "1800", "--ttl-dead", "0"])
    ttl_cli = _build_ttl_map(args_cli)
    assert ttl_cli[RESULT_OK] == 1800
    assert ttl_cli[RESULT_ALIVE] == 7200
    assert ttl_cli[RESULT_DEAD] == 0


def test_cli_gist_private_public_and_sub_url_public(tmp_path: Path) -> None:
    from proxy_probe.cli import _finalize_and_report, _has_direct_cli_mode
    from proxy_probe.gist import GistSyncResult
    from proxy_probe.models import Visibility

    parser = build_arg_parser()
    args = parser.parse_args(
        [
            "--sub-url",
            "https://priv.example.com/s",
            "--sub-url-public",
            "https://pub.example.com/s",
            "--gist-private",
            "priv_gist_1",
            "--gist-public",
            "pub_gist_2",
        ]
    )
    assert args.sub_url == ["https://priv.example.com/s"]
    assert args.sub_url_public == ["https://pub.example.com/s"]
    assert args.gist_private == "priv_gist_1"
    assert args.gist_public == "pub_gist_2"
    assert _has_direct_cli_mode(parser.parse_args(["--sub-url-public", "https://pub.example.com/s"]), []) is True

    s_priv = Server(
        1,
        "Priv",
        "p1",
        "sing-box",
        "10.0.0.1",
        443,
        {"type": "vless", "server": "10.0.0.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh",
        index=1,
        result=RESULT_OK,
        visibilities=(Visibility.PRIVATE,),
    )
    s_pub = Server(
        2,
        "Pub",
        "p2",
        "sing-box",
        "10.0.0.2",
        443,
        {"type": "vless", "server": "10.0.0.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh",
        index=2,
        result=RESULT_OK,
        visibilities=(Visibility.PUBLIC,),
    )
    ctx = make_runtime_context(
        out_dir=tmp_path,
        gist_private_id="priv_gist_1",
        gist_public_id="pub_gist_2",
        table_mode="none",
    )
    calls: list[tuple[str, str, list[str]]] = []

    def fake_sync(file_paths: Any, gist_id: str, **kw: Any) -> GistSyncResult:
        calls.append((kw.get("scope", ""), gist_id, [Path(p).parent.name for p in file_paths]))
        return GistSyncResult(success=True, gist_id=gist_id, scope=kw.get("scope", ""))

    with patch("proxy_probe.cli_pool.sync_files_to_gist", side_effect=fake_sync):
        _finalize_and_report(
            ctx=ctx,
            servers=[s_priv, s_pub],
            to_probe=[s_priv, s_pub],
            warnings=[],
            dt=1.0,
            cached_counts={},
        )

    assert calls == [
        ("private", "priv_gist_1", ["private", "private", "private", "private"]),
        ("public", "pub_gist_2", ["public", "public", "public", "public"]),
    ]


def test_cli_private_include_public_flag_and_env(tmp_path: Path, monkeypatch: Any) -> None:
    import json

    import pytest

    from proxy_probe.cli import _finalize_and_report, _resolve_bool_option
    from proxy_probe.models import Visibility

    parser = build_arg_parser()
    monkeypatch.delenv("PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC", raising=False)
    assert (
        _resolve_bool_option(
            parser.parse_args([]).private_include_public,
            "PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC",
        )
        is False
    )

    monkeypatch.setenv("PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC", "true")
    assert (
        _resolve_bool_option(
            parser.parse_args([]).private_include_public,
            "PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC",
        )
        is True
    )
    assert (
        _resolve_bool_option(
            parser.parse_args(["--no-private-include-public"]).private_include_public,
            "PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC",
        )
        is False
    )

    monkeypatch.setenv("PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC", "maybe")
    with pytest.raises(SystemExit, match="PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC"):
        _resolve_bool_option(None, "PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC")

    s_priv = Server(
        1,
        "Priv",
        "p1",
        "sing-box",
        "10.0.0.1",
        443,
        {"type": "vless", "server": "10.0.0.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh",
        index=1,
        result=RESULT_OK,
        score=70,
        latency_ms=250,
        visibilities=(Visibility.PRIVATE,),
    )
    s_pub = Server(
        2,
        "Pub",
        "p2",
        "sing-box",
        "10.0.0.2",
        443,
        {"type": "vless", "server": "10.0.0.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh",
        index=2,
        result=RESULT_OK,
        score=95,
        latency_ms=50,
        visibilities=(Visibility.PUBLIC,),
    )
    ctx = make_runtime_context(
        out_dir=tmp_path,
        private_include_public=True,
        table_mode="none",
    )
    _finalize_and_report(
        ctx=ctx,
        servers=[s_pub, s_priv],
        to_probe=[s_pub, s_priv],
        warnings=[],
        dt=1.0,
        cached_counts={},
    )
    priv_ok = json.loads((tmp_path / "private" / "proxy-ok-direct.txt").read_text("utf-8"))
    pub_ok = json.loads((tmp_path / "public" / "proxy-ok-direct.txt").read_text("utf-8"))
    assert [x["server"] for x in priv_ok] == ["10.0.0.1", "10.0.0.2"]
    assert [x["server"] for x in pub_ok] == ["10.0.0.2"]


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


def test_stage3_incremental_checkpoint_and_deferred_prune(tmp_path: Path) -> None:
    import datetime as _dt
    import json
    import threading

    from proxy_probe.cache import ResultCache
    from proxy_probe.cli import _finalize_and_report, _run_liveness_stage
    from proxy_probe.models import DEFAULT_TTLS, STATE_DEAD, ProbeTimeouts, Stage2Mode
    from proxy_probe.prober import ProcessRegistry

    cache_file = tmp_path / "results.json"
    cache = ResultCache(path=cache_file, ttl_map=dict(DEFAULT_TTLS))
    old_ts = (_dt.datetime.now(_dt.UTC).replace(tzinfo=None) - _dt.timedelta(hours=30)).isoformat(timespec="seconds")
    cache.entries["expired_old_dead"] = {
        "checked": old_ts,
        "result": RESULT_DEAD,
        "state": STATE_DEAD,
    }
    cache.save()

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
    s_dpi_dead = Server(
        1,
        "Sub",
        "dpi-dead",
        "sing-box",
        "2.2.2.2",
        443,
        {"type": "vless", "server": "2.2.2.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh",
        index=2,
    )
    s_dpi_ok = Server(
        1,
        "Sub",
        "dpi-ok",
        "sing-box",
        "3.3.3.3",
        443,
        {"type": "vless", "server": "3.3.3.3", "server_port": 443, "uuid": "u3", "tls": {"enabled": True}},
        "fresh",
        index=3,
    )

    def fake_live(
        _bin: str, _xr: bool, objs: list[dict[str, Any]], _tm: Any, chain_port: int | None = None, **_kw: Any
    ) -> list[ProbeOutcome]:
        out: list[ProbeOutcome] = []
        for obj in objs:
            host = obj.get("server")
            if host == "1.1.1.1" and chain_port is None:
                out.append(ProbeOutcome(result=RESULT_OK, country_code="DE", ip_out="1.1.1.1", latency_ms=50))
            elif host == "3.3.3.3" and chain_port is not None:
                out.append(
                    ProbeOutcome(
                        result=RESULT_OK,
                        country_code="NL",
                        ip_out="3.3.3.3",
                        latency_ms=110,
                        via_chain=True,
                    )
                )
            else:
                out.append(ProbeOutcome(result=RESULT_DEAD, note="preflight: туннель не пропускает трафик"))
        return out

    mock_bridge = MagicMock()
    mock_bridge.__enter__.return_value.port = 20960
    ctx = make_runtime_context(
        cache=cache,
        cache_path=cache_file,
        out_dir=tmp_path,
        stage2_mode=Stage2Mode.API_KEY,
        gemini_api_key="synthetic-key",  # pragma: allowlist secret
        chain=True,
        use_rep_filter=False,
        table_mode="none",
    )
    all_srvs = [s_ok, s_dpi_dead, s_dpi_ok]
    with (
        patch("proxy_probe.cli_stages._liveness_batch_worker", side_effect=fake_live),
        patch("proxy_probe.cli_pool.ChainBridge", return_value=mock_bridge),
    ):
        summary = _execute_probe_pool(
            to_probe=all_srvs,
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
            all_servers=all_srvs,
        )

    assert summary.interrupted is False
    saved_mid = json.loads(cache_file.read_text(encoding="utf-8"))["servers"]
    assert "expired_old_dead" in saved_mid
    assert saved_mid[s_dpi_dead.cache_key]["result"] == RESULT_DEAD
    assert saved_mid[s_dpi_ok.cache_key]["result"] == RESULT_OK
    assert saved_mid[s_dpi_ok.cache_key]["via_chain"] is True

    # Проверка порога сброса в _run_liveness_stage до завершения волны
    cp_calls: list[int] = []
    batch_items = [
        Server(
            1,
            "Sub",
            f"n{i}",
            "sing-box",
            f"4.4.4.{i}",
            443,
            {"type": "vless", "server": f"4.4.4.{i}", "server_port": 443},
            "fresh",
            result=RESULT_DEAD,
        )
        for i in range(1, 4)
    ]
    with patch(
        "proxy_probe.cli_stages._liveness_batch_worker",
        return_value=[ProbeOutcome(result=RESULT_DEAD, note="preflight: fail")],
    ):
        _run_liveness_stage(
            batch_items,
            jobs=1,
            timeouts=ProbeTimeouts(),
            ctx=make_runtime_context(batch_size=1, stage2_mode=Stage2Mode.API_KEY),
            stop_event=threading.Event(),
            registry=ProcessRegistry(),
            chain_port=20960,
            on_checkpoint=lambda chunk: cp_calls.append(len(chunk)),
            checkpoint_batch_count=2,
        )
    assert cp_calls == [2, 1]

    _finalize_and_report(
        ctx=ctx,
        servers=all_srvs,
        to_probe=all_srvs,
        warnings=[],
        dt=1.0,
        cached_counts={},
    )
    saved_final = json.loads(cache_file.read_text(encoding="utf-8"))["servers"]
    assert "expired_old_dead" not in saved_final
    assert saved_final[s_dpi_ok.cache_key]["ok_count"] == 1


def test_cli_no_gist_disables_gist_targets_from_env_and_args(tmp_path: Path, monkeypatch: Any) -> None:
    from proxy_probe.cli import _finalize_and_report, _setup_environment

    monkeypatch.setenv("PROXY_PROBE_GIST_PRIVATE_ID", "env_priv_gist_1")
    monkeypatch.setenv("PROXY_PROBE_GIST_PUBLIC_ID", "env_pub_gist_2")

    parser = build_arg_parser()
    common = ["--skip-precheck", "--no-cache", "--out", str(tmp_path)]
    args_default = parser.parse_args(common)
    assert args_default.no_gist is False

    with (
        patch("proxy_probe.cli_runtime._resolve_agy_bin", return_value="agy"),
        patch("proxy_probe.cli_runtime.detect_best_agy_model", return_value="gemini-3-flash"),
        patch("proxy_probe.cli_runtime.detect_throne_versions", return_value=ThroneVersions("1.0", "1.0")),
        patch("proxy_probe.cli_runtime.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
    ):
        ctx_default = _setup_environment(args_default)
    assert ctx_default.gist_private_id == "env_priv_gist_1"
    assert ctx_default.gist_public_id == "env_pub_gist_2"

    args_no_gist = parser.parse_args(
        [
            *common,
            "--no-gist",
            "--gist-private",
            "cli_priv_3",
            "--gist-public",
            "cli_pub_4",
        ]
    )
    assert args_no_gist.no_gist is True
    with (
        patch("proxy_probe.cli_runtime._resolve_agy_bin", return_value="agy"),
        patch("proxy_probe.cli_runtime.detect_best_agy_model", return_value="gemini-3-flash"),
        patch("proxy_probe.cli_runtime.detect_throne_versions", return_value=ThroneVersions("1.0", "1.0")),
        patch("proxy_probe.cli_runtime.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
    ):
        ctx_no_gist = _setup_environment(args_no_gist)
    assert ctx_no_gist.gist_private_id is None
    assert ctx_no_gist.gist_public_id is None

    with patch("proxy_probe.cli_pool.sync_files_to_gist") as sync_mock:
        _finalize_and_report(
            ctx=ctx_no_gist,
            servers=[],
            to_probe=[],
            warnings=[],
            dt=1.0,
            cached_counts={},
        )
    sync_mock.assert_not_called()


def test_stage3_checkpoint_exports_txt_and_throttles_partial_gist(tmp_path: Path) -> None:
    import json

    from proxy_probe.cache import ResultCache
    from proxy_probe.gist import GistSyncResult
    from proxy_probe.models import Stage2Mode

    cache_file = tmp_path / "results.json"
    cache = ResultCache(path=cache_file)
    s_hop = Server(
        1,
        "Sub",
        "hop-ok",
        "sing-box",
        "1.1.1.1",
        443,
        {"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh",
        index=1,
    )
    s_dpi_alive = Server(
        1,
        "Sub",
        "dpi-alive",
        "sing-box",
        "3.3.3.3",
        443,
        {"type": "vless", "server": "3.3.3.3", "server_port": 443, "uuid": "u3", "tls": {"enabled": True}},
        "fresh",
        index=2,
    )

    clock = {"t": 0.0}

    def fake_live(
        _bin: str, _xr: bool, objs: list[dict[str, Any]], _tm: Any, chain_port: int | None = None, **_kw: Any
    ) -> list[ProbeOutcome]:
        out: list[ProbeOutcome] = []
        for obj in objs:
            host = obj.get("server")
            if chain_port is None and host == "1.1.1.1":
                out.append(ProbeOutcome(result=RESULT_OK, country_code="DE", ip_out="1.1.1.1", latency_ms=45))
            elif chain_port is None:
                out.append(ProbeOutcome(result=RESULT_DEAD, note="preflight: timeout"))
            else:
                clock["t"] = 2000.0
                out.append(
                    ProbeOutcome(
                        result=RESULT_ALIVE,
                        country_code="NL",
                        ip_out="3.3.3.3",
                        latency_ms=95,
                        via_chain=True,
                    )
                )
        return out

    mock_bridge = MagicMock()
    mock_bridge.__enter__.return_value.port = 20970
    gist_calls: list[dict[str, Any]] = []

    def fake_sync(file_paths: Any, gist_id: str, **kw: Any) -> GistSyncResult:
        gist_calls.append({
            "gist_id": gist_id,
            "files": [Path(p).name for p in file_paths],
            "include_readme": kw.get("include_readme", True),
            "remove_filenames": kw.get("remove_filenames", ()),
        })
        return GistSyncResult(success=True, gist_id=gist_id, scope=str(kw.get("scope", "")))

    ctx = make_runtime_context(
        cache=cache,
        cache_path=cache_file,
        out_dir=tmp_path,
        stage2_mode=Stage2Mode.TOKENLESS,
        chain=True,
        use_rep_filter=False,
        gist_private_id="priv_gist_mid",
        gist_sync_interval_s=1800,
        table_mode="none",
    )
    with (
        patch("proxy_probe.cli_stages._liveness_batch_worker", side_effect=fake_live),
        patch("proxy_probe.cli_pool.ChainBridge", return_value=mock_bridge),
        patch("proxy_probe.cli_pool.sync_files_to_gist", side_effect=fake_sync),
        patch("proxy_probe.cli_pool.time.monotonic", side_effect=lambda: clock["t"]),
    ):
        summary = _execute_probe_pool(
            to_probe=[s_hop, s_dpi_alive],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
            all_servers=[s_hop, s_dpi_alive],
        )

    assert summary.interrupted is False
    alive_chain_data = json.loads((tmp_path / "private" / "proxy-alive-chain.txt").read_text("utf-8"))
    assert [x["server"] for x in alive_chain_data] == ["3.3.3.3"]
    assert (tmp_path / "private" / "proxy-ok-chain.txt").read_text("utf-8").strip() == "[]"
    assert len(gist_calls) == 1
    assert gist_calls[0]["files"] == ["proxy-ok-direct.txt", "proxy-alive-direct.txt", "proxy-alive-chain.txt"]
    assert gist_calls[0]["include_readme"] is False
    assert gist_calls[0]["remove_filenames"] == ()
