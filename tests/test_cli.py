from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

from conftest import make_runtime_context

from proxy_probe.cli import _execute_probe_pool, _is_chain_retry_candidate, build_arg_parser
from proxy_probe.models import (
    RESULT_ALIVE,
    RESULT_DEAD,
    RESULT_OK,
    ProbeOutcome,
    Server,
    TcpProbeResult,
)

if TYPE_CHECKING:
    from pathlib import Path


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

    def mock_wait(_futures: Any, **_kwargs: Any) -> Any:
        raise KeyboardInterrupt

    with patch("proxy_probe.cli_stages.concurrent.futures.wait", side_effect=mock_wait):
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
        patch("proxy_probe.cli_stages._liveness_batch_worker", return_value=live_res),
        patch("proxy_probe.cli_stages._agy_worker", return_value=agy_res),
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
        patch("proxy_probe.cli_stages.batch_probe_tcp", return_value=mock_tcp_results),
        patch("proxy_probe.cli_stages._liveness_batch_worker") as mock_live,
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
        patch("proxy_probe.cli_stages.batch_probe_tcp", return_value=mock_tcp_results),
        patch("proxy_probe.cli_stages._liveness_batch_worker", return_value=live_res),
        patch("proxy_probe.cli_stages._agy_worker", return_value=agy_res),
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
        patch("proxy_probe.cli_stages._liveness_batch_worker", side_effect=fake_live_batch),
        patch("proxy_probe.cli_stages._agy_worker", side_effect=fake_agy),
        patch("proxy_probe.cli_pool.ChainBridge", return_value=mock_bridge),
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


def test_execute_probe_pool_stage0_deduplicates_endpoint_failures() -> None:
    s1 = Server(1, "T", "s1", "sing-box", "10.0.0.1", 443, {}, "fresh")
    s2 = Server(1, "T", "s2", "sing-box", "10.0.0.1", 443, {}, "fresh")

    mock_tcp_results = {
        ("10.0.0.1", 443): TcpProbeResult(False, 0, "tcp: таймаут"),
    }

    with patch("proxy_probe.cli_stages.batch_probe_tcp", return_value=mock_tcp_results) as mock_tcp:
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

    with patch("proxy_probe.cli_stages._liveness_batch_worker", return_value=mock_dead_result) as mock_live:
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
        patch("proxy_probe.cli_stages._liveness_batch_worker", return_value=live_res) as mock_live,
        patch("proxy_probe.cli_stages._agy_worker", return_value=agy_res),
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


def test_resolve_chain_proxies_finds_external_db_proxy(monkeypatch: Any) -> None:
    import threading

    from proxy_probe.cli import _resolve_chain_proxies
    from proxy_probe.prober import ProcessRegistry

    pool_srv = Server(
        1,
        "sub",
        "target",
        "sing-box",
        "1.1.1.1",
        443,
        {"type": "vless", "server": "1.1.1.1", "server_port": 443},
        "fresh",
        result=RESULT_DEAD,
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

    monkeypatch.setattr("proxy_probe.cli_stages.read_all_db_servers", lambda: [ext_srv])

    def _fake_liveness(srvs: list[Server], **kwargs: Any) -> Any:
        from proxy_probe.cli import _StageResult

        for item in srvs:
            item.result = RESULT_ALIVE
        return _StageResult(servers=srvs, count=len(srvs), interrupted=False)

    monkeypatch.setattr("proxy_probe.cli_stages._run_liveness_stage", _fake_liveness)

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
        1,
        "T",
        "direct",
        "sing-box",
        "1.1.1.1",
        443,
        {"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u1"},
        "fresh",
        index=1,
    )
    s_ip_banned = Server(
        1,
        "T",
        "ip_banned",
        "sing-box",
        "2.2.2.2",
        443,
        {"type": "vless", "server": "2.2.2.2", "server_port": 443, "uuid": "u2"},
        "fresh",
        index=2,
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
        patch("proxy_probe.cli_stages.batch_probe_tcp", side_effect=fake_batch_tcp) as mock_tcp,
        patch("proxy_probe.cli_stages._liveness_batch_worker", side_effect=fake_live),
        patch("proxy_probe.cli_stages._agy_worker", side_effect=fake_agy),
        patch("proxy_probe.cli_pool.ChainBridge", return_value=mock_bridge),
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


