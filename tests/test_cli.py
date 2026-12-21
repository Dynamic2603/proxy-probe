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
    TcpProbeResult,
    ThroneGroup,
    ThroneVersions,
)
from proxy_probe.orchestrator import GatheredSources


def test_execute_probe_pool_interrupted() -> None:
    servers = [
        Server(
            group_id=1,
            group_name="Test",
            name=f"s{i}",
            engine="sing-box",
            server=f"1.1.1.{i}",
            server_port=443,
            import_obj={},
            source="fresh",
        )
        for i in range(1, 6)
    ]

    def mock_as_completed(_futures: Any) -> Any:
        raise KeyboardInterrupt

    with patch("proxy_probe.cli.concurrent.futures.as_completed", side_effect=mock_as_completed):
        summary = _execute_probe_pool(
            to_probe=servers,
            jobs=2,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=make_runtime_context(use_tcp_prefilter=False),
            print_timeout="5s",
        )

    assert summary.interrupted is True
    assert summary.completed == 0


def test_execute_probe_pool_success_with_cached_counts(tmp_path: Path) -> None:
    s1 = Server(
        group_id=1,
        group_name="Test",
        name="s1",
        engine="sing-box",
        server="1.1.1.1",
        server_port=443,
        import_obj={"type": "vless", "server": "1.1.1.1", "server_port": 443},
        source="fresh",
    )

    live_res = [ProbeOutcome(result=RESULT_ALIVE, country="US", ip_out="1.1.1.1", latency_ms=80, note="alive")]
    agy_res = ProbeOutcome(result=RESULT_OK, country="US", ip_out="1.1.1.1", latency_ms=80, note="ok")

    ctx = make_runtime_context(
        use_tcp_prefilter=False,
        alive_path=tmp_path / "proxy-alive.txt",
        import_path=tmp_path / "proxy-ok.txt",
    )
    with (
        patch("proxy_probe.cli._liveness_batch_worker", return_value=live_res),
        patch("proxy_probe.cli._agy_worker", return_value=agy_res),
    ):
        summary = _execute_probe_pool(
            to_probe=[s1],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
            cached_counts={"AGY-OK": 32, "AGY-BLOCK": 5},
        )

    assert summary.interrupted is False
    assert summary.completed == 1
    assert s1.result == RESULT_OK
    assert (tmp_path / "private" / "proxy-alive-direct.txt").is_file()
    assert (tmp_path / "private" / "proxy-ok-direct.txt").is_file()
    assert (tmp_path / "public" / "proxy-ok-direct.txt").is_file()


def test_execute_probe_pool_stage0_dead_filtered() -> None:
    server = Server(
        group_id=1,
        group_name="Test",
        name="dead_host",
        engine="sing-box",
        server="192.0.2.1",
        server_port=443,
        import_obj={"type": "vless"},
        source="fresh",
    )

    mock_tcp_results = {
        ("192.0.2.1", 443): TcpProbeResult(False, 0, "tcp: таймаут соединения (хост не отвечает)"),
    }

    with (
        patch("proxy_probe.cli.batch_probe_tcp", return_value=mock_tcp_results),
        patch("proxy_probe.cli._liveness_batch_worker") as mock_live,
    ):
        summary = _execute_probe_pool(
            to_probe=[server],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=make_runtime_context(use_tcp_prefilter=True),
            print_timeout="5s",
        )

    assert summary.interrupted is False
    assert summary.completed == 1
    assert server.result == RESULT_DEAD
    assert "tcp: таймаут соединения" in server.note
    mock_live.assert_not_called()


def test_execute_probe_pool_stage0_alive_passed_to_engine(tmp_path: Path) -> None:
    server = Server(
        group_id=1,
        group_name="Test",
        name="alive_host",
        engine="sing-box",
        server="1.1.1.1",
        server_port=443,
        import_obj={"type": "vless", "server": "1.1.1.1", "server_port": 443},
        source="fresh",
    )

    mock_tcp_results = {
        ("1.1.1.1", 443): TcpProbeResult(True, 50, ""),
    }
    live_res = [ProbeOutcome(result=RESULT_ALIVE, country="US", ip_out="1.1.1.1", latency_ms=100, note="alive")]
    agy_res = ProbeOutcome(result=RESULT_OK, country="US", ip_out="1.1.1.1", latency_ms=120, note="ok")

    ctx = make_runtime_context(
        use_tcp_prefilter=True,
        alive_path=tmp_path / "proxy-alive.txt",
        import_path=tmp_path / "proxy-ok.txt",
    )
    with (
        patch("proxy_probe.cli.batch_probe_tcp", return_value=mock_tcp_results),
        patch("proxy_probe.cli._liveness_batch_worker", return_value=live_res),
        patch("proxy_probe.cli._agy_worker", return_value=agy_res),
    ):
        summary = _execute_probe_pool(
            to_probe=[server],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
        )

    assert summary.interrupted is False
    assert summary.completed == 1
    assert server.result == RESULT_OK


def test_execute_probe_pool_stage3_chain_rescues_dead(tmp_path: Path) -> None:
    s_direct = Server(
        group_id=1,
        group_name="Test",
        name="direct_ok",
        engine="sing-box",
        server="1.1.1.1",
        server_port=443,
        import_obj={"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u1"},
        source="fresh",
        index=1,
    )
    s_blocked = Server(
        group_id=1,
        group_name="Test",
        name="isp_blocked",
        engine="sing-box",
        server="2.2.2.2",
        server_port=443,
        import_obj={"type": "vless", "server": "2.2.2.2", "server_port": 443, "uuid": "u2"},
        source="fresh",
        index=2,
    )
    s_broken_cfg = Server(
        group_id=1,
        group_name="Test",
        name="broken_cfg",
        engine="sing-box",
        server="3.3.3.3",
        server_port=443,
        import_obj={"type": "vless", "server": "3.3.3.3", "server_port": 443, "uuid": "u3"},
        source="fresh",
        index=3,
    )

    def fake_live_batch(
        _bin: str,
        _is_xr: bool,
        objs: list[dict[str, Any]],
        _tm: Any,
        chain_port: int | None = None,
        **_kw: Any,
    ) -> list[ProbeOutcome]:
        res: list[ProbeOutcome] = []
        for obj in objs:
            srv_host = obj.get("server")
            if srv_host == "1.1.1.1" and chain_port is None:
                res.append(ProbeOutcome(result=RESULT_ALIVE, country_code="DE", ip_out="1.1.1.1", latency_ms=60))
            elif srv_host == "2.2.2.2" and chain_port is not None:
                res.append(
                    ProbeOutcome(
                        result=RESULT_ALIVE,
                        country_code="NL",
                        ip_out="2.2.2.2",
                        latency_ms=110,
                        via_chain=True,
                    )
                )
            elif srv_host == "3.3.3.3":
                res.append(ProbeOutcome(result=RESULT_DEAD, note="движок не поднял порт: bad key"))
            else:
                res.append(ProbeOutcome(result=RESULT_DEAD, note="preflight: туннель не пропускает трафик"))
        return res

    def fake_agy(
        _bin: str,
        _is_xr: bool,
        _obj: dict[str, Any],
        base_out: ProbeOutcome,
        *_args: Any,
        **_kw: Any,
    ) -> ProbeOutcome:
        return ProbeOutcome(
            result=RESULT_OK,
            country_code=base_out.country_code,
            ip_out=base_out.ip_out,
            latency_ms=base_out.latency_ms,
            via_chain=base_out.via_chain,
        )

    ctx = make_runtime_context(
        use_tcp_prefilter=False,
        use_rep_filter=False,
        chain=True,
        alive_path=tmp_path / "proxy-alive.txt",
        import_path=tmp_path / "proxy-ok.txt",
    )
    mock_bridge = MagicMock()
    mock_bridge.__enter__.return_value.port = 20888

    with (
        patch("proxy_probe.cli._liveness_batch_worker", side_effect=fake_live_batch),
        patch("proxy_probe.cli._agy_worker", side_effect=fake_agy),
        patch("proxy_probe.cli.ChainBridge", return_value=mock_bridge),
    ):
        summary = _execute_probe_pool(
            to_probe=[s_direct, s_blocked, s_broken_cfg],
            jobs=2,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
            all_servers=[s_direct, s_blocked, s_broken_cfg],
        )

    assert summary.interrupted is False
    assert s_direct.result == RESULT_OK and s_direct.via_chain is False
    assert s_blocked.result == RESULT_OK and s_blocked.via_chain is True
    assert "[chain]" not in s_blocked.formatted_tag
    assert s_broken_cfg.result == RESULT_DEAD
    assert not _is_chain_retry_candidate(s_broken_cfg)


def test_cli_parser_tcp_and_chain_flags() -> None:
    parser = build_arg_parser()
    args = parser.parse_args([
        "--no-tcp-prefilter",
        "--tcp-timeout",
        "2.5",
        "--tcp-concurrency",
        "50",
        "--no-chain",
        "--chain-proxy",
        "1.2.3.4:443",
        "--chain-top",
        "3",
    ])
    assert args.no_tcp_prefilter is True
    assert args.tcp_timeout == 2.5
    assert args.tcp_concurrency == 50
    assert args.chain is False
    assert args.chain_proxy == "1.2.3.4:443"
    assert args.chain_top == 3


def test_cli_parser_table_flags() -> None:
    parser = build_arg_parser()
    default_args = parser.parse_args([])
    assert default_args.table == "ok"
    assert default_args.table_limit == 20

    args = parser.parse_args(["--table", "none", "--table-limit", "100"])
    assert args.table == "none"
    assert args.table_limit == 100


def test_execute_probe_pool_stage0_deduplicates_endpoint_failures() -> None:
    s1 = Server(1, "T", "s1", "sing-box", "10.0.0.1", 443, {}, "fresh")
    s2 = Server(1, "T", "s2", "sing-box", "10.0.0.1", 443, {}, "fresh")

    mock_tcp_results = {
        ("10.0.0.1", 443): TcpProbeResult(False, 0, "tcp: таймаут"),
    }

    with patch("proxy_probe.cli.batch_probe_tcp", return_value=mock_tcp_results) as mock_tcp:
        summary = _execute_probe_pool(
            to_probe=[s1, s2],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=make_runtime_context(use_tcp_prefilter=True),
            print_timeout="5s",
        )

    assert summary.completed == 2
    assert s1.result == RESULT_DEAD
    assert s2.result == RESULT_DEAD
    mock_tcp.assert_called_once()
    first_arg, *_ = mock_tcp.call_args.args
    assert first_arg == {("10.0.0.1", 443)}


def test_execute_probe_pool_representative_filter_dead() -> None:
    s1 = Server(1, "g", "s1", "sing-box", "1.2.3.4", 443, {}, "fresh")
    s2 = Server(1, "g", "s2", "sing-box", "1.2.3.4", 443, {}, "fresh")
    s3 = Server(1, "g", "s3", "sing-box", "1.2.3.4", 443, {}, "fresh")

    mock_dead_result = [
        ProbeOutcome(
            result=RESULT_DEAD,
            latency_ms=2500,
            note="preflight: туннель не пропускает трафик",
        )
    ]

    with patch("proxy_probe.cli._liveness_batch_worker", return_value=mock_dead_result) as mock_live:
        summary = _execute_probe_pool(
            to_probe=[s1, s2, s3],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=make_runtime_context(use_tcp_prefilter=False, use_rep_filter=True),
            print_timeout="5s",
        )

    assert summary.interrupted is False
    assert summary.completed == 3
    assert mock_live.call_count == 1
    assert s1.result == RESULT_DEAD
    assert s2.result == RESULT_DEAD
    assert s3.result == RESULT_DEAD
    assert "отсев по узлу" in s2.note
    assert "отсев по узлу" in s3.note


def test_execute_probe_pool_representative_filter_alive(tmp_path: Path) -> None:
    s1 = Server(1, "g", "s1", "sing-box", "1.2.3.4", 443, {}, "fresh")
    s2 = Server(1, "g", "s2", "sing-box", "1.2.3.4", 443, {}, "fresh")

    live_res = [ProbeOutcome(result=RESULT_ALIVE, country="US", ip_out="1.2.3.4", latency_ms=150, note="alive")]
    agy_res = ProbeOutcome(result=RESULT_OK, country="US", ip_out="1.2.3.4", latency_ms=150, note="ok")

    ctx = make_runtime_context(
        use_tcp_prefilter=False,
        use_rep_filter=True,
        alive_path=tmp_path / "proxy-alive.txt",
        import_path=tmp_path / "proxy-ok.txt",
    )
    with (
        patch("proxy_probe.cli._liveness_batch_worker", return_value=live_res) as mock_live,
        patch("proxy_probe.cli._agy_worker", return_value=agy_res),
    ):
        summary = _execute_probe_pool(
            to_probe=[s1, s2],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
        )

    assert summary.interrupted is False
    assert summary.completed == 2
    assert mock_live.call_count == 2
    assert s1.result == RESULT_OK
    assert s2.result == RESULT_OK


def test_main_calls_load_dotenv_safely() -> None:
    import pytest

    from proxy_probe.cli import main

    with (
        patch("proxy_probe.cli.load_dotenv", side_effect=PermissionError("denied")) as mock_load_dotenv,
        patch("proxy_probe.cli._run_clear_dead") as mock_clear,
    ):
        rc = main(["--clear-dead"])
        assert rc == 0
        mock_load_dotenv.assert_called_once()
        mock_clear.assert_called_once()

    with (
        patch("proxy_probe.cli.load_dotenv") as mock_help_dotenv,
        pytest.raises(SystemExit) as exc_info,
    ):
        main(["--help"])
    assert exc_info.value.code == 0
    mock_help_dotenv.assert_not_called()


def test_cli_geo_precheck_and_web_flags() -> None:
    parser = build_arg_parser()
    args = parser.parse_args([])
    assert args.no_geo_precheck is False
    assert args.geo_precheck_timeout == 8.0
    assert args.check_web is False

    custom_args = parser.parse_args(["--no-geo-precheck", "--geo-precheck-timeout", "4.0", "--check-web"])
    assert custom_args.no_geo_precheck is True
    assert custom_args.geo_precheck_timeout == 4.0
    assert custom_args.check_web is True


def test_setup_environment_geo_precheck_flags(tmp_path: Path) -> None:
    from proxy_probe.cli import _setup_environment

    parser = build_arg_parser()
    args = parser.parse_args([
        "--geo-precheck-timeout",
        "3.0",
        "--check-web",
        "--skip-precheck",
        "--no-cache",
        "--out",
        str(tmp_path),
    ])

    with (
        patch("proxy_probe.cli._resolve_agy_bin", return_value="agy"),
        patch("proxy_probe.cli.detect_best_agy_model", return_value="gemini-3-flash"),
        patch("proxy_probe.cli.detect_throne_versions", return_value=ThroneVersions("1.0", "1.0")),
        patch("proxy_probe.cli.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
    ):
        ctx = _setup_environment(args)

    assert ctx.use_geo_precheck is True
    assert ctx.geo_precheck_timeout == 3.0
    assert ctx.check_web is True
    assert ctx.log_path == tmp_path / "proxy-probe.jsonl"


def test_sync_and_save_cache_flushes_to_disk(tmp_path: Path) -> None:
    from proxy_probe.cache import ResultCache
    from proxy_probe.cli import _sync_and_save_cache

    cache_file = tmp_path / "results.json"
    cache = ResultCache(path=cache_file)
    s = Server(
        group_id=1,
        group_name="G",
        name="s1",
        engine="sing-box",
        server="1.2.3.4",
        server_port=443,
        import_obj={"server": "1.2.3.4", "server_port": 443},
        source="fresh",
        result=RESULT_OK,
        country_code="DE",
    )

    dummy_ctx = make_runtime_context(cache=cache, cache_path=cache_file)
    _sync_and_save_cache(dummy_ctx, [s], [s], label="Stage 1")

    assert cache_file.is_file()
    assert s.cache_key in cache.entries
    assert cache.entries[s.cache_key]["result"] == RESULT_OK


def test_collect_and_select_servers_refresh_dead() -> None:
    from proxy_probe.cli import _collect_and_select_servers
    from proxy_probe.models import RESULT_BLOCK

    s_ok = Server(1, "g", "s_ok", "sing-box", "1.1.1.1", 443, {"server": "1.1.1.1", "server_port": 443}, "fresh")
    s_block = Server(
        1, "g", "s_block", "sing-box", "2.2.2.2", 443, {"server": "2.2.2.2", "server_port": 443}, "fresh"
    )
    s_dead = Server(
        1, "g", "s_dead", "sing-box", "3.3.3.3", 443, {"server": "3.3.3.3", "server_port": 443}, "fresh"
    )

    cache_entries = {
        s_ok.cache_key: {"result": RESULT_OK, "country_code": "DE", "score": 70, "state": "ACTIVE"},
        s_block.cache_key: {"result": RESULT_BLOCK, "score": 0, "state": "DEAD"},
        s_dead.cache_key: {"result": RESULT_DEAD, "score": 0, "state": "DEAD"},
    }

    mock_cache = MagicMock()
    mock_cache.get_valid_server.side_effect = lambda s: cache_entries.get(s.cache_key)

    with patch(
        "proxy_probe.cli.gather_sources",
        return_value=GatheredSources([s_ok, s_block, s_dead], []),
    ):
        args_default = build_arg_parser().parse_args(["--group", "1"])
        res1 = _collect_and_select_servers(
            args=args_default, groups=[ThroneGroup(id=1, name="g")], cache=mock_cache
        )
        assert res1 is not None
        assert len(res1.to_probe) == 0
        assert res1.cached_counts.get(RESULT_OK) == 1
        assert res1.cached_counts.get(RESULT_BLOCK) == 1
        assert res1.cached_counts.get(RESULT_DEAD) == 1

        s_ok.result = ""
        s_block.result = ""
        s_dead.result = ""
        args_refresh = build_arg_parser().parse_args(["--group", "1", "--refresh-dead"])
        res2 = _collect_and_select_servers(
            args=args_refresh, groups=[ThroneGroup(id=1, name="g")], cache=mock_cache
        )
        assert res2 is not None
        assert len(res2.to_probe) == 1
        (only_probe,) = res2.to_probe
        assert only_probe.server == "3.3.3.3"
        assert res2.cached_counts.get(RESULT_OK) == 1
        assert res2.cached_counts.get(RESULT_BLOCK) == 1
        assert res2.cached_counts.get(RESULT_DEAD) is None


def test_cli_clear_dead_flag(tmp_path: Path) -> None:
    from proxy_probe.cache import ResultCache
    from proxy_probe.cli import main

    cache_file = tmp_path / "test_results.json"
    cache = ResultCache(path=cache_file)
    cache.entries = {
        "ok": {"result": RESULT_OK},
        "dead": {"result": RESULT_DEAD},
    }
    cache.save()

    test_args = ["pxp", "--cache", str(cache_file), "--clear-dead"]
    with patch("sys.argv", test_args):
        main()

    reloaded = ResultCache.from_file(path=cache_file)
    assert len(reloaded.entries) == 1
    assert "ok" in reloaded.entries
    assert "dead" not in reloaded.entries


def test_sync_and_save_cache_mass_outage_guard(tmp_path: Path) -> None:
    from proxy_probe.cache import ResultCache
    from proxy_probe.cli import _sync_and_save_cache
    from proxy_probe.models import STATE_ACTIVE

    cache_file = tmp_path / "results.json"
    cache = ResultCache(path=cache_file)

    servers = [
        Server(
            group_id=1,
            group_name="G",
            name=f"s{i}",
            engine="sing-box",
            server=f"10.0.0.{i}",
            server_port=443,
            import_obj={"server": f"10.0.0.{i}", "server_port": 443},
            source="fresh",
            result=RESULT_OK,
            latency_ms=80,
        )
        for i in range(1, 7)
    ]
    for s in servers:
        cache.update_from_server(s)
    cache.save()

    for s in servers:
        s.result = RESULT_DEAD
        s.note = "tcp: таймаут"

    ctx = make_runtime_context(cache=cache, cache_path=cache_file)
    outage = _sync_and_save_cache(ctx, servers, servers)
    assert outage is True

    for s in servers:
        rec = cache.entries[s.cache_key]
        assert rec["state"] == STATE_ACTIVE
        assert rec["consecutive_fails"] == 0
        assert rec["score"] == 70


def test_main_interactive_tui_loop(monkeypatch: Any) -> None:
    from proxy_probe.cli import main

    actions = iter(["clear_dead", "exit"])
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("proxy_probe.cli.select_main_action_interactive", lambda: next(actions))

    called: list[str] = []

    def _mock_clear(_args: object) -> None:
        called.append("clear_dead")

    monkeypatch.setattr("proxy_probe.cli._run_clear_dead", _mock_clear)

    rc = main([])
    assert rc == 0
    assert called == ["clear_dead"]


def test_default_timeouts_and_block_ttl() -> None:
    from proxy_probe.models import DEFAULT_TTLS, RESULT_BLOCK, ProbeTimeouts

    args = build_arg_parser().parse_args([])
    assert args.timeout == 60.0
    assert args.preflight_timeout == 5.0
    assert args.print_timeout == "60s"
    assert DEFAULT_TTLS[RESULT_BLOCK] == 3 * 86400
    tm = ProbeTimeouts()
    assert tm.preflight == 5.0
    assert tm.probe == 60.0


def test_collect_and_select_servers_refresh_alive_and_blocked() -> None:
    from proxy_probe.cli import _collect_and_select_servers
    from proxy_probe.models import RESULT_BLOCK

    s_ok = Server(1, "g", "s_ok", "sing-box", "1.1.1.1", 443, {"server": "1.1.1.1", "server_port": 443}, "fresh")
    s_alive = Server(1, "g", "s_alive", "sing-box", "2.2.2.2", 443, {"server": "2.2.2.2", "server_port": 443}, "fresh")
    s_block = Server(1, "g", "s_block", "sing-box", "3.3.3.3", 443, {"server": "3.3.3.3", "server_port": 443}, "fresh")
    s_dead = Server(1, "g", "s_dead", "sing-box", "4.4.4.4", 443, {"server": "4.4.4.4", "server_port": 443}, "fresh")

    cache_entries = {
        s_ok.cache_key: {"result": RESULT_OK, "country_code": "DE", "score": 70, "state": "ACTIVE"},
        s_alive.cache_key: {"result": RESULT_ALIVE, "score": 70, "state": "ACTIVE"},
        s_block.cache_key: {"result": RESULT_BLOCK, "score": 0, "state": "DEAD"},
        s_dead.cache_key: {"result": RESULT_DEAD, "score": 0, "state": "DEAD"},
    }

    mock_cache = MagicMock()
    mock_cache.get_valid_server.side_effect = lambda s: cache_entries.get(s.cache_key)

    with patch(
        "proxy_probe.cli.gather_sources",
        return_value=GatheredSources([s_ok, s_alive, s_block, s_dead], []),
    ):
        args_refresh = build_arg_parser().parse_args(["--group", "1", "--refresh-alive", "--refresh-blocked"])
        res = _collect_and_select_servers(
            args=args_refresh, groups=[ThroneGroup(id=1, name="g")], cache=mock_cache
        )
        assert res is not None
        assert {s.server for s in res.to_probe} == {"2.2.2.2", "3.3.3.3"}
        assert res.cached_counts.get(RESULT_OK) == 1
        assert res.cached_counts.get(RESULT_DEAD) == 1


def test_collect_and_select_servers_interactive_persists_meta(tmp_path: Path, monkeypatch: Any) -> None:
    from proxy_probe.cache import ResultCache
    from proxy_probe.cli import _collect_and_select_servers
    from proxy_probe.ui import ProbeRunOptions

    cache = ResultCache(path=tmp_path / "results.json")
    cache.set_meta("last_groups", [2])
    cache.set_meta("last_chain_proxy", "100.64.0.10:1080")
    cache.set_meta("last_refresh_mode", "dead")

    s1 = Server(
        2, "user", "local-socks", "sing-box", "100.64.0.10", 1080,
        {"type": "socks", "server": "100.64.0.10", "server_port": 1080}, "db",
    )

    seen_defaults: dict[str, Any] = {}

    def _fake_select(groups: Any, counts: Any, *, default_selected: set[int] | None = None) -> set[int]:
        seen_defaults["groups"] = default_selected
        return {2}

    def _fake_opts(**kwargs: Any) -> ProbeRunOptions:
        seen_defaults["opts_kwargs"] = kwargs
        return ProbeRunOptions(refresh_mode="alive_blocked", chain_enabled=True, chain_proxy="100.64.0.10:1080")

    monkeypatch.setattr("proxy_probe.cli.read_profiles_for_group", lambda gid, name: [s1] if gid == 2 else [])
    monkeypatch.setattr("proxy_probe.cli.interactive_select", _fake_select)
    monkeypatch.setattr("proxy_probe.cli.prompt_probe_options_interactive", _fake_opts)
    monkeypatch.setattr("proxy_probe.cli._suggested_chain_proxies", lambda: [("100.64.0.10:1080", "local-socks")])
    monkeypatch.setattr("proxy_probe.cli.gather_sources", lambda *a, **_kw: GatheredSources([s1], []))

    args = build_arg_parser().parse_args([])
    res = _collect_and_select_servers(
        args=args,
        groups=[ThroneGroup(id=1, name="g1"), ThroneGroup(id=2, name="user")],
        cache=cache,
        interactive_loop=True,
    )
    assert res is not None
    assert seen_defaults["groups"] == {2}
    assert seen_defaults["opts_kwargs"]["default_chain_proxy"] == "100.64.0.10:1080"
    assert seen_defaults["opts_kwargs"]["default_refresh_mode"] == "dead"
    assert args.refresh_alive is True
    assert args.refresh_blocked is True
    assert args.refresh_dead is False
    assert args.chain_proxy == "100.64.0.10:1080"
    assert cache.get_meta("last_groups") == [2]
    assert cache.get_meta("last_refresh_mode") == "alive_blocked"
    assert cache.get_meta("last_chain_proxy") == "100.64.0.10:1080"


def test_resolve_chain_proxies_finds_external_db_proxy(monkeypatch: Any) -> None:
    import threading

    from proxy_probe.cli import _resolve_chain_proxies
    from proxy_probe.prober import ProcessRegistry

    pool_srv = Server(
        1, "sub", "target", "sing-box", "1.1.1.1", 443,
        {"type": "vless", "server": "1.1.1.1", "server_port": 443}, "fresh", result=RESULT_DEAD,
    )
    ext_srv = Server(
        14,
        "user",
        "local-socks",
        "sing-box",
        "100.64.0.10",
        1080,
        {"type": "socks", "server": "100.64.0.10", "server_port": 1080},
        "db",
    )

    monkeypatch.setattr("proxy_probe.cli.read_all_db_servers", lambda: [ext_srv])

    def _fake_liveness(srvs: list[Server], **kwargs: Any) -> Any:
        from proxy_probe.cli import _StageResult

        for item in srvs:
            item.result = RESULT_ALIVE
        return _StageResult(servers=srvs, count=len(srvs), interrupted=False)

    monkeypatch.setattr("proxy_probe.cli._run_liveness_stage", _fake_liveness)

    ctx = make_runtime_context(chain=True, chain_proxy="100.64.0.10:1080")
    resolved = _resolve_chain_proxies(
        ctx,
        [pool_srv],
        timeouts={"start": 1.0, "preflight": 1.0},
        stop_event=threading.Event(),
        registry=ProcessRegistry(),
    )
    assert len(resolved) == 1
    (only,) = resolved
    assert only.host_port == "100.64.0.10:1080"
    assert only.result == RESULT_ALIVE


def test_parse_group_formats_and_all_groups(monkeypatch: Any) -> None:
    import pytest

    from proxy_probe.cli import _collect_and_select_servers, _has_direct_cli_mode

    parser = build_arg_parser()

    assert parser.parse_args(["--group", "14,3,26"]).group == [14, 3, 26]
    assert parser.parse_args(["--group", "14", "3", "26"]).group == [14, 3, 26]
    assert parser.parse_args(["--group", "14,3", "--group", "26", "14"]).group == [14, 3, 26]
    assert parser.parse_args(["--group", "-1", "14"]).group == [-1, 14]
    assert parser.parse_args(["--group", "14,-1"]).group == [14, -1]

    with pytest.raises(SystemExit):
        parser.parse_args(["--group", "14,abc"])
    with pytest.raises(SystemExit):
        parser.parse_args(["--group", ","])

    args_all = parser.parse_args(["--all-groups"])
    assert args_all.all_groups is True
    assert _has_direct_cli_mode(args_all, ["--all-groups"]) is True

    captured_selected: set[int] = set()

    def _fake_gather(groups: Any, selected: set[int], **_kw: Any) -> GatheredSources:
        captured_selected.update(selected)
        return GatheredSources([], [])

    monkeypatch.setattr("proxy_probe.cli.gather_sources", _fake_gather)
    res = _collect_and_select_servers(
        args=args_all,
        groups=[ThroneGroup(id=3, name="sub-alpha"), ThroneGroup(id=14, name="user"), ThroneGroup(id=-1, name="conf")],
        cache=None,
        interactive_loop=False,
    )
    assert res is not None
    assert captured_selected == {3, 14, -1}


def test_payload_and_chain_tcp_dead_flags_and_stage3_tcp_rescue(tmp_path: Path) -> None:
    parser = build_arg_parser()
    defaults = parser.parse_args([])
    assert defaults.no_payload_check is False
    assert defaults.payload_timeout == 8.0
    assert defaults.chain_tcp_dead is False

    custom = parser.parse_args(["--no-payload-check", "--payload-timeout", "12.5", "--chain-tcp-dead"])
    assert custom.no_payload_check is True
    assert custom.payload_timeout == 12.5
    assert custom.chain_tcp_dead is True

    s_direct = Server(
        1, "T", "direct", "sing-box", "1.1.1.1", 443,
        {"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u1"}, "fresh", index=1,
    )
    s_ip_banned = Server(
        1, "T", "ip_banned", "sing-box", "2.2.2.2", 443,
        {"type": "vless", "server": "2.2.2.2", "server_port": 443, "uuid": "u2"}, "fresh", index=2,
    )

    def fake_batch_tcp(endpoints: set[tuple[str, int]], **_kw: Any) -> dict:
        out = {}
        for ep in endpoints:
            if ep == ("1.1.1.1", 443):
                out[ep] = TcpProbeResult(True, 20, "")
            else:
                out[ep] = TcpProbeResult(False, 0, "tcp: таймаут соединения")
        return out

    def fake_live(
        _bin: str, _xr: bool, objs: list[dict[str, Any]], _tm: Any, chain_port: int | None = None, **_kw: Any
    ) -> list[ProbeOutcome]:
        return [
            ProbeOutcome(
                result=RESULT_ALIVE,
                country_code="DE",
                ip_out=str(o.get("server")),
                latency_ms=50,
                via_chain=chain_port is not None,
            )
            for o in objs
        ]

    def fake_agy(
        _bin: str, _xr: bool, _obj: dict[str, Any], base_out: ProbeOutcome, *_a: Any, **_kw: Any
    ) -> ProbeOutcome:
        return ProbeOutcome(
            result=RESULT_OK,
            country_code=base_out.country_code,
            ip_out=base_out.ip_out,
            latency_ms=base_out.latency_ms,
            via_chain=base_out.via_chain,
        )

    mock_bridge = MagicMock()
    mock_bridge.__enter__.return_value.port = 20889
    ctx = make_runtime_context(
        use_tcp_prefilter=True,
        use_rep_filter=False,
        chain=True,
        chain_tcp_dead=True,
        alive_path=tmp_path / "alive.txt",
        import_path=tmp_path / "ok.txt",
    )
    with (
        patch("proxy_probe.cli.batch_probe_tcp", side_effect=fake_batch_tcp) as mock_tcp,
        patch("proxy_probe.cli._liveness_batch_worker", side_effect=fake_live),
        patch("proxy_probe.cli._agy_worker", side_effect=fake_agy),
        patch("proxy_probe.cli.ChainBridge", return_value=mock_bridge),
    ):
        summary = _execute_probe_pool(
            to_probe=[s_direct, s_ip_banned],
            jobs=2,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
            all_servers=[s_direct, s_ip_banned],
        )

    assert summary.interrupted is False
    assert mock_tcp.call_count == 1
    assert "chain_port" not in mock_tcp.call_args.kwargs
    assert s_direct.result == RESULT_OK and s_direct.via_chain is False
    assert s_ip_banned.result == RESULT_OK and s_ip_banned.via_chain is True


def test_setup_environment_tokenless_skips_agy(tmp_path: Path) -> None:
    from proxy_probe.cli import _setup_environment
    from proxy_probe.models import Stage2Mode

    parser = build_arg_parser()
    args = parser.parse_args([
        "--stage2-mode",
        "tokenless",
        "--batch-size",
        "16",
        "--auto-warp",
        "--out",
        str(tmp_path),
        "--no-cache",
    ])

    with (
        patch("proxy_probe.cli._resolve_agy_bin", side_effect=AssertionError("agy must not be resolved")),
        patch("proxy_probe.cli.check_agy_health", side_effect=AssertionError("agy health must not run")),
        patch("proxy_probe.cli.detect_throne_versions", return_value=ThroneVersions("1.14.7", "26.11.9")),
        patch("proxy_probe.cli.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
    ):
        ctx = _setup_environment(args)

    assert ctx.stage2_mode == Stage2Mode.TOKENLESS
    assert ctx.agy_bin == ""
    assert ctx.batch_size == 16
    assert ctx.auto_warp is True
    assert ctx.out_dir == tmp_path


def test_wireguard_excluded_from_chain_retry_and_lock_file(tmp_path: Path) -> None:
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
    assert _is_chain_retry_candidate(wg_dead) is False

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
    monkeypatch.setattr("proxy_probe.cli.detect_throne_versions", lambda _d: ThroneVersions("1.14.7", "26.11.9"))
    monkeypatch.setattr("proxy_probe.cli.ensure_binaries", lambda *_a, **_kw: EngineBinaries(Path("sb"), Path("xr")))

    captured_groups: list[int] = []

    def fake_gather(groups: list[ThroneGroup], selected: set[int], **_kw: Any) -> GatheredSources:
        captured_groups.extend(g.id for g in groups if g.id in selected)
        return GatheredSources([], [])

    monkeypatch.setattr("proxy_probe.cli.gather_sources", fake_gather)
    monkeypatch.setattr("proxy_probe.cli.print_results_table", lambda *_a, **_kw: None)
    monkeypatch.setattr("proxy_probe.cli.print_summary_panel", lambda *_a, **_kw: None)

    args = build_arg_parser().parse_args([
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
    ])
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
    with patch("proxy_probe.cli.generate_and_probe_warp_candidates", return_value=[warp_srv]) as mock_warp:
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
        patch("proxy_probe.cli._liveness_batch_worker", side_effect=fake_live),
        patch("proxy_probe.cli.generate_and_probe_warp_candidates", side_effect=fake_warp),
        patch("proxy_probe.cli.ChainBridge", return_value=mock_bridge),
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
        "proxy_probe.cli.read_profiles_for_group",
        MagicMock(side_effect=SystemExit("throne.db не найден")),
    )
    monkeypatch.setattr("proxy_probe.cli.interactive_select", lambda *_a, **_kw: set())
    mock_health = MagicMock(side_effect=AssertionError("check_agy_health must not run before selection"))
    monkeypatch.setattr("proxy_probe.cli.check_agy_health", mock_health)

    args = build_arg_parser().parse_args([
        "--subs-file",
        str(subs_file),
        "--conf-dir",
        str(conf_dir),
        "--out",
        str(tmp_path),
        "--cache",
        str(cache_file),
        "--no-pause",
    ])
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

    def fake_live(
        _bin: str, _xr: bool, objs: list[dict[str, Any]], _tm: Any, **_kw: Any
    ) -> list[ProbeOutcome]:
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
    with patch("proxy_probe.cli._liveness_batch_worker", side_effect=fake_live):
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
    args = parser.parse_args([
        "--sub-url",
        "https://priv.example.com/s",
        "--sub-url-public",
        "https://pub.example.com/s",
        "--gist-private",
        "priv_gist_1",
        "--gist-public",
        "pub_gist_2",
    ])
    assert args.sub_url == ["https://priv.example.com/s"]
    assert args.sub_url_public == ["https://pub.example.com/s"]
    assert args.gist_private == "priv_gist_1"
    assert args.gist_public == "pub_gist_2"
    assert _has_direct_cli_mode(parser.parse_args(["--sub-url-public", "https://pub.example.com/s"]), []) is True

    s_priv = Server(
        1, "Priv", "p1", "sing-box", "10.0.0.1", 443,
        {"type": "vless", "server": "10.0.0.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh", index=1, result=RESULT_OK, visibilities=(Visibility.PRIVATE,),
    )
    s_pub = Server(
        2, "Pub", "p2", "sing-box", "10.0.0.2", 443,
        {"type": "vless", "server": "10.0.0.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh", index=2, result=RESULT_OK, visibilities=(Visibility.PUBLIC,),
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

    with patch("proxy_probe.cli.sync_files_to_gist", side_effect=fake_sync):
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
        1, "Priv", "p1", "sing-box", "10.0.0.1", 443,
        {"type": "vless", "server": "10.0.0.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh", index=1, result=RESULT_OK, score=70, latency_ms=250, visibilities=(Visibility.PRIVATE,),
    )
    s_pub = Server(
        2, "Pub", "p2", "sing-box", "10.0.0.2", 443,
        {"type": "vless", "server": "10.0.0.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh", index=2, result=RESULT_OK, score=95, latency_ms=50, visibilities=(Visibility.PUBLIC,),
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
        patch("proxy_probe.cli._resolve_agy_bin", side_effect=AssertionError("agy must not be resolved")),
        patch("proxy_probe.cli.check_agy_health", side_effect=AssertionError("agy health must not run")),
        pytest.raises(SystemExit, match="GEMINI_API_KEY"),
    ):
        _setup_environment(args_missing)

    monkeypatch.setenv("GEMINI_API_KEY", "synthetic-cli-key")  # pragma: allowlist secret
    args_ok = parser.parse_args(["--stage2-mode", "api-key", "--out", str(tmp_path), "--no-cache"])
    with (
        patch("proxy_probe.cli._resolve_agy_bin", side_effect=AssertionError("agy must not be resolved")),
        patch("proxy_probe.cli.check_agy_health", side_effect=AssertionError("agy health must not run")),
        patch("proxy_probe.cli.detect_throne_versions", return_value=ThroneVersions("1.14.7", "26.11.9")),
        patch("proxy_probe.cli.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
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
        1, "Sub", "ok1", "sing-box", "1.1.1.1", 443,
        {"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh", index=1,
    )
    s_dpi_dead = Server(
        1, "Sub", "dpi-dead", "sing-box", "2.2.2.2", 443,
        {"type": "vless", "server": "2.2.2.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh", index=2,
    )
    s_dpi_ok = Server(
        1, "Sub", "dpi-ok", "sing-box", "3.3.3.3", 443,
        {"type": "vless", "server": "3.3.3.3", "server_port": 443, "uuid": "u3", "tls": {"enabled": True}},
        "fresh", index=3,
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
        patch("proxy_probe.cli._liveness_batch_worker", side_effect=fake_live),
        patch("proxy_probe.cli.ChainBridge", return_value=mock_bridge),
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
            1, "Sub", f"n{i}", "sing-box", f"4.4.4.{i}", 443,
            {"type": "vless", "server": f"4.4.4.{i}", "server_port": 443}, "fresh", result=RESULT_DEAD,
        )
        for i in range(1, 4)
    ]
    with patch(
        "proxy_probe.cli._liveness_batch_worker",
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
        patch("proxy_probe.cli._resolve_agy_bin", return_value="agy"),
        patch("proxy_probe.cli.detect_best_agy_model", return_value="gemini-3-flash"),
        patch("proxy_probe.cli.detect_throne_versions", return_value=ThroneVersions("1.0", "1.0")),
        patch("proxy_probe.cli.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
    ):
        ctx_default = _setup_environment(args_default)
    assert ctx_default.gist_private_id == "env_priv_gist_1"
    assert ctx_default.gist_public_id == "env_pub_gist_2"

    args_no_gist = parser.parse_args([
        *common,
        "--no-gist",
        "--gist-private",
        "cli_priv_3",
        "--gist-public",
        "cli_pub_4",
    ])
    assert args_no_gist.no_gist is True
    with (
        patch("proxy_probe.cli._resolve_agy_bin", return_value="agy"),
        patch("proxy_probe.cli.detect_best_agy_model", return_value="gemini-3-flash"),
        patch("proxy_probe.cli.detect_throne_versions", return_value=ThroneVersions("1.0", "1.0")),
        patch("proxy_probe.cli.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
    ):
        ctx_no_gist = _setup_environment(args_no_gist)
    assert ctx_no_gist.gist_private_id is None
    assert ctx_no_gist.gist_public_id is None

    with patch("proxy_probe.cli.sync_files_to_gist") as sync_mock:
        _finalize_and_report(
            ctx=ctx_no_gist,
            servers=[],
            to_probe=[],
            warnings=[],
            dt=1.0,
            cached_counts={},
        )
    sync_mock.assert_not_called()

