from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from conftest import make_runtime_context

from proxy_probe.cli import build_arg_parser
from proxy_probe.models import (
    RESULT_ALIVE,
    RESULT_DEAD,
    RESULT_OK,
    EngineBinaries,
    Server,
    ThroneGroup,
    ThroneVersions,
)
from proxy_probe.orchestrator import GatheredSources


def test_cli_parser_tcp_and_chain_flags() -> None:
    parser = build_arg_parser()
    args = parser.parse_args(
        [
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
        ]
    )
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
    args = parser.parse_args(
        [
            "--geo-precheck-timeout",
            "3.0",
            "--check-web",
            "--skip-precheck",
            "--no-cache",
            "--out",
            str(tmp_path),
        ]
    )

    with (
        patch("proxy_probe.cli_runtime._resolve_agy_bin", return_value="agy"),
        patch("proxy_probe.cli_runtime.detect_best_agy_model", return_value="gemini-3-flash"),
        patch("proxy_probe.cli_runtime.detect_throne_versions", return_value=ThroneVersions("1.0", "1.0")),
        patch("proxy_probe.cli_runtime.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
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
    s_block = Server(1, "g", "s_block", "sing-box", "2.2.2.2", 443, {"server": "2.2.2.2", "server_port": 443}, "fresh")
    s_dead = Server(1, "g", "s_dead", "sing-box", "3.3.3.3", 443, {"server": "3.3.3.3", "server_port": 443}, "fresh")

    cache_entries = {
        s_ok.cache_key: {"result": RESULT_OK, "country_code": "DE", "score": 70, "state": "ACTIVE"},
        s_block.cache_key: {"result": RESULT_BLOCK, "score": 0, "state": "DEAD"},
        s_dead.cache_key: {"result": RESULT_DEAD, "score": 0, "state": "DEAD"},
    }

    mock_cache = MagicMock()
    mock_cache.get_valid_server.side_effect = lambda s: cache_entries.get(s.cache_key)

    with patch(
        "proxy_probe.cli_runtime.gather_sources",
        return_value=GatheredSources([s_ok, s_block, s_dead], []),
    ):
        args_default = build_arg_parser().parse_args(["--group", "1"])
        res1 = _collect_and_select_servers(args=args_default, groups=[ThroneGroup(id=1, name="g")], cache=mock_cache)
        assert res1 is not None
        assert len(res1.to_probe) == 0
        assert res1.cached_counts.get(RESULT_OK) == 1
        assert res1.cached_counts.get(RESULT_BLOCK) == 1
        assert res1.cached_counts.get(RESULT_DEAD) == 1

        s_ok.result = ""
        s_block.result = ""
        s_dead.result = ""
        args_refresh = build_arg_parser().parse_args(["--group", "1", "--refresh-dead"])
        res2 = _collect_and_select_servers(args=args_refresh, groups=[ThroneGroup(id=1, name="g")], cache=mock_cache)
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
        "proxy_probe.cli_runtime.gather_sources",
        return_value=GatheredSources([s_ok, s_alive, s_block, s_dead], []),
    ):
        args_refresh = build_arg_parser().parse_args(["--group", "1", "--refresh-alive", "--refresh-blocked"])
        res = _collect_and_select_servers(args=args_refresh, groups=[ThroneGroup(id=1, name="g")], cache=mock_cache)
        assert res is not None
        assert {s.server for s in res.to_probe} == {"2.2.2.2", "3.3.3.3"}
        assert res.cached_counts.get(RESULT_OK) == 1
        assert res.cached_counts.get(RESULT_DEAD) == 1


def test_collect_and_select_servers_interactive_persists_meta(tmp_path: Path, monkeypatch: Any) -> None:
    from proxy_probe.cache import ResultCache
    from proxy_probe.cli import _collect_and_select_servers
    from proxy_probe.ui_prompts import ProbeRunOptions

    cache = ResultCache(path=tmp_path / "results.json")
    cache.set_meta("last_groups", [2])
    cache.set_meta("last_chain_proxy", "100.64.0.10:1080")
    cache.set_meta("last_refresh_mode", "dead")

    s1 = Server(
        2,
        "user",
        "local-socks",
        "sing-box",
        "100.64.0.10",
        1080,
        {"type": "socks", "server": "100.64.0.10", "server_port": 1080},
        "db",
    )

    seen_defaults: dict[str, Any] = {}

    def _fake_select(groups: Any, counts: Any, *, default_selected: set[int] | None = None) -> set[int]:
        seen_defaults["groups"] = default_selected
        return {2}

    def _fake_opts(**kwargs: Any) -> ProbeRunOptions:
        seen_defaults["opts_kwargs"] = kwargs
        return ProbeRunOptions(refresh_mode="alive_blocked", chain_enabled=True, chain_proxy="100.64.0.10:1080")

    monkeypatch.setattr("proxy_probe.cli_runtime.read_profiles_for_group", lambda gid, name: [s1] if gid == 2 else [])
    monkeypatch.setattr("proxy_probe.cli_runtime.interactive_select", _fake_select)
    monkeypatch.setattr("proxy_probe.cli_runtime.prompt_probe_options_interactive", _fake_opts)
    monkeypatch.setattr(
        "proxy_probe.cli_runtime._suggested_chain_proxies", lambda: [("100.64.0.10:1080", "local-socks")]
    )
    monkeypatch.setattr("proxy_probe.cli_runtime.gather_sources", lambda *a, **_kw: GatheredSources([s1], []))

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

    monkeypatch.setattr("proxy_probe.cli_runtime.gather_sources", _fake_gather)
    res = _collect_and_select_servers(
        args=args_all,
        groups=[ThroneGroup(id=3, name="sub-alpha"), ThroneGroup(id=14, name="user"), ThroneGroup(id=-1, name="conf")],
        cache=None,
        interactive_loop=False,
    )
    assert res is not None
    assert captured_selected == {3, 14, -1}


def test_setup_environment_tokenless_skips_agy(tmp_path: Path) -> None:
    from proxy_probe.cli import _setup_environment
    from proxy_probe.models import Stage2Mode

    parser = build_arg_parser()
    args = parser.parse_args(
        [
            "--stage2-mode",
            "tokenless",
            "--batch-size",
            "16",
            "--auto-warp",
            "--out",
            str(tmp_path),
            "--no-cache",
        ]
    )

    with (
        patch("proxy_probe.cli_runtime._resolve_agy_bin", side_effect=AssertionError("agy must not be resolved")),
        patch("proxy_probe.cli_runtime.check_agy_health", side_effect=AssertionError("agy health must not run")),
        patch("proxy_probe.cli_runtime.detect_throne_versions", return_value=ThroneVersions("1.14.7", "26.11.9")),
        patch("proxy_probe.cli_runtime.ensure_binaries", return_value=EngineBinaries(Path("sb"), Path("xr"))),
    ):
        ctx = _setup_environment(args)

    assert ctx.stage2_mode == Stage2Mode.TOKENLESS
    assert ctx.agy_bin == ""
    assert ctx.batch_size == 16
    assert ctx.auto_warp is True
    assert ctx.out_dir == tmp_path


def test_collect_and_select_servers_refresh_ok() -> None:
    from proxy_probe.cli import _collect_and_select_servers, _has_direct_cli_mode
    from proxy_probe.models import RESULT_BLOCK

    s_ok = Server(1, "g", "s_ok", "sing-box", "1.1.1.1", 443, {"server": "1.1.1.1", "server_port": 443}, "fresh")
    s_alive = Server(1, "g", "s_alive", "sing-box", "2.2.2.2", 443, {"server": "2.2.2.2", "server_port": 443}, "fresh")
    s_block = Server(1, "g", "s_block", "sing-box", "3.3.3.3", 443, {"server": "3.3.3.3", "server_port": 443}, "fresh")
    s_dead = Server(1, "g", "s_dead", "sing-box", "4.4.4.4", 443, {"server": "4.4.4.4", "server_port": 443}, "fresh")

    cache_entries = {
        s_ok.cache_key: {"result": RESULT_OK, "country_code": "DE", "score": 70, "state": "ACTIVE"},
        s_alive.cache_key: {"result": RESULT_ALIVE, "score": 0, "state": "ACTIVE"},
        s_block.cache_key: {"result": RESULT_BLOCK, "score": 0, "state": "ACTIVE"},
        s_dead.cache_key: {"result": RESULT_DEAD, "score": 0, "state": "DEAD"},
    }

    mock_cache = MagicMock()
    mock_cache.get_valid_server.side_effect = lambda s: cache_entries.get(s.cache_key)

    args_refresh_ok = build_arg_parser().parse_args(["--group", "1", "--refresh-ok"])
    assert _has_direct_cli_mode(args_refresh_ok, []) is True

    with patch(
        "proxy_probe.cli_runtime.gather_sources",
        return_value=GatheredSources([s_ok, s_alive, s_block, s_dead], []),
    ):
        res = _collect_and_select_servers(args=args_refresh_ok, groups=[ThroneGroup(id=1, name="g")], cache=mock_cache)
    assert res is not None
    assert [s.server for s in res.to_probe] == ["1.1.1.1"]
    assert res.cached_counts.get(RESULT_ALIVE) == 1
    assert res.cached_counts.get(RESULT_BLOCK) == 1
    assert res.cached_counts.get(RESULT_DEAD) == 1
    assert res.cached_counts.get(RESULT_OK) is None

