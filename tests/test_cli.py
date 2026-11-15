from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from conftest import make_runtime_context
from tqdm import tqdm

from proxy_probe.cli import _execute_probe_pool, build_arg_parser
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
            server="1.1.1.1",
            server_port=443,
            import_obj={},
            source="fresh",
        )
        for i in range(5)
    ]

    def mock_as_completed(_futures: Any) -> Any:
        raise KeyboardInterrupt()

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

    live_res = ProbeOutcome(result=RESULT_ALIVE, country="US", ip_out="1.1.1.1", latency_ms=80, note="alive")
    agy_res = ProbeOutcome(result=RESULT_OK, country="US", ip_out="1.1.1.1", latency_ms=80, note="ok")

    ctx = make_runtime_context(
        use_tcp_prefilter=False,
        alive_path=tmp_path / "proxy-alive.txt",
        import_path=tmp_path / "proxy-ok.txt",
    )
    with (
        patch("proxy_probe.cli._liveness_worker", return_value=live_res),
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
    assert (tmp_path / "proxy-alive.txt").is_file()
    assert (tmp_path / "proxy-ok.txt").is_file()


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
        patch("proxy_probe.cli._liveness_worker") as mock_live,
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
    live_res = ProbeOutcome(result=RESULT_ALIVE, country="US", ip_out="1.1.1.1", latency_ms=100, note="alive")
    agy_res = ProbeOutcome(result=RESULT_OK, country="US", ip_out="1.1.1.1", latency_ms=120, note="ok")

    ctx = make_runtime_context(
        use_tcp_prefilter=True,
        alive_path=tmp_path / "proxy-alive.txt",
        import_path=tmp_path / "proxy-ok.txt",
    )
    with (
        patch("proxy_probe.cli.batch_probe_tcp", return_value=mock_tcp_results),
        patch("proxy_probe.cli._liveness_worker", return_value=live_res),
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

    def fake_live(
        _bin: str,
        _is_xr: bool,
        obj: dict[str, Any],
        _tm: Any,
        chain_port: int | None = None,
        **_kw: Any,
    ) -> ProbeOutcome:
        if obj.get("server") == "1.1.1.1" and chain_port is None:
            return ProbeOutcome(result=RESULT_ALIVE, country_code="DE", ip_out="1.1.1.1", latency_ms=60)
        if obj.get("server") == "2.2.2.2" and chain_port is not None:
            return ProbeOutcome(
                result=RESULT_ALIVE,
                country_code="NL",
                ip_out="2.2.2.2",
                latency_ms=110,
                via_chain=True,
            )
        return ProbeOutcome(result=RESULT_DEAD, note="preflight drop")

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
        patch("proxy_probe.cli._liveness_worker", side_effect=fake_live),
        patch("proxy_probe.cli._agy_worker", side_effect=fake_agy),
        patch("proxy_probe.cli.ChainBridge", return_value=mock_bridge),
    ):
        summary = _execute_probe_pool(
            to_probe=[s_direct, s_blocked],
            jobs=2,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
            all_servers=[s_direct, s_blocked],
        )

    assert summary.interrupted is False
    assert s_direct.result == RESULT_OK and s_direct.via_chain is False
    assert s_blocked.result == RESULT_OK and s_blocked.via_chain is True
    assert "[chain]" in s_blocked.formatted_tag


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


def test_execute_probe_pool_engine_counters_isolated_from_cache(tmp_path: Path) -> None:
    server = Server(
        group_id=1,
        group_name="Test",
        name="s1",
        engine="sing-box",
        server="1.1.1.1",
        server_port=443,
        import_obj={},
        source="fresh",
    )

    live_res = ProbeOutcome(result=RESULT_ALIVE, country="US", ip_out="1.1.1.1", latency_ms=100, note="alive")
    agy_res = ProbeOutcome(result=RESULT_OK, country="US", ip_out="1.1.1.1", latency_ms=100, note="ok")

    postfix_calls: list[str] = []
    real_set_postfix = tqdm.set_postfix_str

    def fake_set_postfix(self: Any, s: str = "", refresh: bool = True) -> None:
        postfix_calls.append(s)
        real_set_postfix(self, s, refresh=refresh)

    ctx = make_runtime_context(
        use_tcp_prefilter=False,
        alive_path=tmp_path / "proxy-alive.txt",
        import_path=tmp_path / "proxy-ok.txt",
    )
    with (
        patch("proxy_probe.cli._liveness_worker", return_value=live_res),
        patch("proxy_probe.cli._agy_worker", return_value=agy_res),
        patch.object(tqdm, "set_postfix_str", side_effect=fake_set_postfix, autospec=True),
    ):
        summary = _execute_probe_pool(
            to_probe=[server],
            jobs=1,
            timeouts={"start": 1.0, "probe": 1.0, "geo": 1.0},
            ctx=ctx,
            print_timeout="5s",
            cached_counts={"AGY-OK": 50, "DEAD": 100},
        )

    assert summary.interrupted is False
    assert summary.completed == 1
    assert any("AGY-OK: 0" in call for call in postfix_calls)
    assert any("AGY-OK: 1" in call for call in postfix_calls)
    assert not any("AGY-OK: 50" in call or "AGY-OK: 51" in call for call in postfix_calls)


def test_execute_probe_pool_stage0_log_semantics() -> None:
    s1 = Server(1, "T", "s1", "sing-box", "10.0.0.1", 443, {}, "fresh")
    s2 = Server(1, "T", "s2", "sing-box", "10.0.0.1", 443, {}, "fresh")

    mock_tcp_results = {
        ("10.0.0.1", 443): TcpProbeResult(False, 0, "tcp: таймаут"),
    }

    printed_lines: list[str] = []
    with (
        patch("proxy_probe.cli.batch_probe_tcp", return_value=mock_tcp_results),
        patch("proxy_probe.cli.console.print", side_effect=lambda msg, **_kw: printed_lines.append(str(msg))),
    ):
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
    assert any("отсеяно 2 серверов (1 узлов)" in line for line in printed_lines)


def test_execute_probe_pool_representative_filter_dead() -> None:
    s1 = Server(1, "g", "s1", "sing-box", "1.2.3.4", 443, {}, "fresh")
    s2 = Server(1, "g", "s2", "sing-box", "1.2.3.4", 443, {}, "fresh")
    s3 = Server(1, "g", "s3", "sing-box", "1.2.3.4", 443, {}, "fresh")

    mock_dead_result = ProbeOutcome(
        result=RESULT_DEAD,
        latency_ms=2500,
        note="preflight: туннель не пропускает трафик",
    )

    with patch("proxy_probe.cli._liveness_worker", return_value=mock_dead_result) as mock_live:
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

    live_res = ProbeOutcome(result=RESULT_ALIVE, country="US", ip_out="1.2.3.4", latency_ms=150, note="alive")
    agy_res = ProbeOutcome(result=RESULT_OK, country="US", ip_out="1.2.3.4", latency_ms=150, note="ok")

    ctx = make_runtime_context(
        use_tcp_prefilter=False,
        use_rep_filter=True,
        alive_path=tmp_path / "proxy-alive.txt",
        import_path=tmp_path / "proxy-ok.txt",
    )
    with (
        patch("proxy_probe.cli._liveness_worker", return_value=live_res) as mock_live,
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


def test_main_calls_load_dotenv() -> None:
    with (
        patch("proxy_probe.cli.load_dotenv") as mock_load_dotenv,
        patch("proxy_probe.cli.build_arg_parser") as mock_parser,
    ):
        mock_parser.return_value.parse_args.side_effect = SystemExit(0)
        try:
            from proxy_probe.cli import main

            main()
        except SystemExit:
            pass
        mock_load_dotenv.assert_called_once()


def test_cli_geo_precheck_and_web_flags() -> None:
    parser = build_arg_parser()
    args = parser.parse_args([])
    assert args.no_geo_precheck is False
    assert args.geo_precheck_timeout == 2.5
    assert args.check_web is False

    custom_args = parser.parse_args(["--no-geo-precheck", "--geo-precheck-timeout", "4.0", "--check-web"])
    assert custom_args.no_geo_precheck is True
    assert custom_args.geo_precheck_timeout == 4.0
    assert custom_args.check_web is True


def test_setup_environment_geo_precheck_flags() -> None:
    from proxy_probe.cli import _setup_environment

    parser = build_arg_parser()
    args = parser.parse_args(["--geo-precheck-timeout", "3.0", "--check-web", "--skip-precheck", "--no-cache"])

    with (
        patch("proxy_probe.cli._resolve_agy_bin", return_value="agy"),
        patch("proxy_probe.cli.detect_throne_versions", return_value=ThroneVersions("1.0", "1.0")),
        patch("proxy_probe.cli.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
    ):
        ctx = _setup_environment(args)

    assert ctx.use_geo_precheck is True
    assert ctx.geo_precheck_timeout == 3.0
    assert ctx.check_web is True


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
            args=args_default, groups=[ThroneGroup(id=1, name="g")], cache=mock_cache, ttl_map={}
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
            args=args_refresh, groups=[ThroneGroup(id=1, name="g")], cache=mock_cache, ttl_map={}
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


def test_execute_probe_pool_rep_filter_bypassed_when_tcp_prefilter_enabled(tmp_path: Path) -> None:
    s1 = Server(1, "g", "s1", "sing-box", "1.2.3.4", 443, {"type": "vless", "uuid": "u1"}, "fresh")
    s2 = Server(1, "g", "s2", "sing-box", "1.2.3.4", 443, {"type": "vless", "uuid": "u2"}, "fresh")

    mock_tcp_results = {("1.2.3.4", 443): TcpProbeResult(True, 40, "")}
    live_results = [
        ProbeOutcome(result=RESULT_DEAD, note="preflight drop"),
        ProbeOutcome(result=RESULT_ALIVE, country="DE", ip_out="1.2.3.4", latency_ms=95),
    ]
    agy_res = ProbeOutcome(result=RESULT_OK, country="DE", ip_out="1.2.3.4", latency_ms=95, note="ok")

    ctx = make_runtime_context(
        use_tcp_prefilter=True,
        use_rep_filter=True,
        alive_path=tmp_path / "proxy-alive.txt",
        import_path=tmp_path / "proxy-ok.txt",
    )
    with (
        patch("proxy_probe.cli.batch_probe_tcp", return_value=mock_tcp_results),
        patch("proxy_probe.cli._liveness_worker", side_effect=live_results) as mock_live,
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
    assert s1.result == RESULT_DEAD
    assert s2.result == RESULT_OK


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
