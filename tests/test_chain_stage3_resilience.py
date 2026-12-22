from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unittest.mock import patch

from proxy_probe.cache import ResultCache
from proxy_probe.chain import build_chain_bridge_config, select_chain_proxies
from proxy_probe.cli import RuntimeContext, _execute_probe_pool, _sync_and_save_cache
from proxy_probe.models import (
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    STATE_ACTIVE,
    STATE_DEGRADED,
    EngineType,
    ProbeOutcome,
    ProbeTimeouts,
    Server,
    Stage2Mode,
    Visibility,
)

if TYPE_CHECKING:
    from pathlib import Path


def _make_vless_server(host: str, port: int = 443, *, latency_ms: int = 120, result: str = RESULT_OK) -> Server:
    return Server(
        group_id=1,
        group_name="g1",
        name=f"vless-{host}",
        engine=EngineType.SINGBOX,
        server=host,
        server_port=port,
        import_obj={
            "type": "vless",
            "server": host,
            "server_port": port,
            "uuid": "00000000-0000-0000-0000-000000000001",  # pragma: allowlist secret
            "tls": {"enabled": True, "server_name": "example.com"},
        },
        source="fresh",
        result=result,
        latency_ms=latency_ms,
        score=75,
        state=STATE_ACTIVE,
    )


def _make_wg_server(host: str = "162.159.195.56", port: int = 1701) -> Server:
    return Server(
        group_id=-3,
        group_name="WARP",
        name="WARP AWG",
        engine=EngineType.SINGBOX,
        server=host,
        server_port=port,
        import_obj={
            "type": "wireguard",
            "address": ["172.16.0.2/32"],
            "private_key": "fake-private-key",  # pragma: allowlist secret
            "peers": [{"address": host, "port": port, "public_key": "fake-public-key"}],  # pragma: allowlist secret
        },
        source="fresh",
        result=RESULT_OK,
        latency_ms=50,
        score=90,
        state=STATE_ACTIVE,
    )


def test_select_chain_proxies_skips_wireguard_on_auto_but_allows_explicit_query() -> None:
    wg = _make_wg_server()
    vless = _make_vless_server("10.0.0.10", latency_ms=200)

    selected_auto = select_chain_proxies([wg, vless], top_n=5)
    assert [s.server for s in selected_auto] == ["10.0.0.10"]

    selected_explicit = select_chain_proxies([wg, vless], query="162.159.195.56:1701")
    assert [s.server for s in selected_explicit] == ["162.159.195.56"]


def test_build_chain_bridge_config_places_wireguard_in_endpoints() -> None:
    wg = _make_wg_server()
    bridge_cfg = build_chain_bridge_config([wg], listen_port=21000)

    assert bridge_cfg.engine == EngineType.SINGBOX
    cfg = bridge_cfg.config
    assert all(ob.get("type") != "wireguard" for ob in cfg["outbounds"])
    endpoints: list[dict[str, Any]] = cfg["endpoints"]
    assert len(endpoints) == 1
    (wg_ep,) = endpoints
    assert wg_ep["type"] == "wireguard"
    assert wg_ep["tag"] == "chain-1"
    (peer,) = wg_ep["peers"]
    assert peer["allowed_ips"] == ["0.0.0.0/0", "::/0"]
    assert cfg["route"]["final"] == "chain-1"


def test_sync_and_save_cache_skips_dead_keys_when_stage3_failed(tmp_path: Path) -> None:
    cache_path = tmp_path / "results.json"
    cache = ResultCache(path=cache_path)
    srv = _make_vless_server("20.0.0.1", result=RESULT_OK)
    cache.update_from_server(srv)
    assert cache.entries[srv.cache_key]["result"] == RESULT_OK

    srv.result = RESULT_DEAD
    srv.note = "preflight: туннель не пропускает трафик"
    ctx = RuntimeContext(
        agy_bin="",
        agy_model=None,
        agy_concurrency=1,
        initial_circuit_breaker=None,
        cache=cache,
        cache_path=cache_path,
        ttl_map=cache.ttl_map,
        import_path=tmp_path / "proxy-ok-direct.txt",
        ver_sb="1.15.0",
        ver_xr="26.11.9",
        sb_exe=tmp_path / "sing-box",
        xr_exe=tmp_path / "xray",
        out_dir=tmp_path,
        stage2_mode=Stage2Mode.TOKENLESS,
    )

    _sync_and_save_cache(ctx, [srv], [srv], skip_dead_keys=frozenset({srv.cache_key}))
    assert cache.entries[srv.cache_key]["result"] == RESULT_OK


def test_execute_probe_pool_marks_dpi_candidates_skipped_on_bridge_start_error(tmp_path: Path) -> None:
    direct_ok = _make_vless_server("30.0.0.1", result="")
    dpi_drop = _make_vless_server("30.0.0.2", result="")
    ctx = RuntimeContext(
        agy_bin="",
        agy_model=None,
        agy_concurrency=1,
        initial_circuit_breaker=None,
        cache=None,
        cache_path=tmp_path / "results.json",
        ttl_map={},
        import_path=tmp_path / "proxy-ok-direct.txt",
        ver_sb="1.15.0",
        ver_xr="26.11.9",
        sb_exe=tmp_path / "sing-box",
        xr_exe=tmp_path / "xray",
        out_dir=tmp_path,
        use_tcp_prefilter=False,
        use_rep_filter=False,
        stage2_mode=Stage2Mode.TOKENLESS,
        chain=True,
    )

    outcomes = [
        ProbeOutcome(result=RESULT_OK, latency_ms=100, note="gemini-utls (DEU)"),
        ProbeOutcome(result=RESULT_DEAD, latency_ms=5000, note="preflight: туннель не пропускает трафик"),
    ]
    with (
        patch("proxy_probe.cli_stages._liveness_batch_worker", return_value=outcomes),
        patch("proxy_probe.cli_pool.ChainBridge", side_effect=RuntimeError("bridge failed")),
    ):
        summary = _execute_probe_pool(
            to_probe=[direct_ok, dpi_drop],
            jobs=2,
            timeouts=ProbeTimeouts(),
            ctx=ctx,
            print_timeout="30s",
            all_servers=[direct_ok, dpi_drop],
        )

    assert dpi_drop.cache_key in summary.stage3_skipped_keys
    assert direct_ok.cache_key not in summary.stage3_skipped_keys


def test_select_chain_proxies_prefers_quality_and_excludes_degraded_and_block() -> None:
    priv_fast = _make_vless_server("10.0.0.1", latency_ms=20)
    priv_fast.score = 95
    priv_fast.visibilities = (Visibility.PRIVATE,)

    pub_slower = _make_vless_server("10.0.0.2", latency_ms=150)
    pub_slower.score = 70
    pub_slower.visibilities = (Visibility.PUBLIC,)

    pub_alive_fast = _make_vless_server("10.0.0.3", latency_ms=10, result=RESULT_ALIVE)
    pub_alive_fast.score = 0
    pub_alive_fast.visibilities = (Visibility.PUBLIC,)

    pub_degraded = _make_vless_server("10.0.0.4", latency_ms=15, result=RESULT_OK)
    pub_degraded.state = STATE_DEGRADED
    pub_degraded.score = 99
    pub_degraded.visibilities = (Visibility.PUBLIC,)

    pub_blocked = _make_vless_server("10.0.0.5", latency_ms=12, result=RESULT_BLOCK)
    pub_blocked.score = 0
    pub_blocked.visibilities = (Visibility.PUBLIC,)

    pool = [pub_blocked, pub_degraded, pub_alive_fast, pub_slower, priv_fast]
    selected_one = select_chain_proxies(pool, top_n=1)
    assert [s.server for s in selected_one] == ["10.0.0.1"]

    selected_all = select_chain_proxies(pool, top_n=5)
    assert [s.server for s in selected_all] == ["10.0.0.1", "10.0.0.2"]

    priv_tie = _make_vless_server("10.0.0.6", latency_ms=100)
    priv_tie.score = 70
    priv_tie.visibilities = (Visibility.PRIVATE,)
    pub_tie = _make_vless_server("10.0.0.7", latency_ms=100)
    pub_tie.score = 70
    pub_tie.visibilities = (Visibility.PUBLIC,)
    assert [s.server for s in select_chain_proxies([priv_tie, pub_tie], top_n=1)] == ["10.0.0.7"]


def test_select_chain_proxies_uses_xray_ok_when_no_active_singbox_ok() -> None:
    sb_alive = _make_vless_server("10.0.1.1", latency_ms=30, result=RESULT_ALIVE)
    sb_alive.visibilities = (Visibility.PUBLIC,)

    sb_degraded_ok = _make_vless_server("10.0.1.2", latency_ms=25, result=RESULT_OK)
    sb_degraded_ok.state = STATE_DEGRADED
    sb_degraded_ok.visibilities = (Visibility.PUBLIC,)

    xr_active_ok = Server(
        group_id=1,
        group_name="Priv",
        name="xr-ok",
        engine=EngineType.XRAY,
        server="10.0.1.3",
        server_port=443,
        import_obj={"protocol": "vless", "settings": {"address": "10.0.1.3", "port": 443}},
        source="fresh",
        result=RESULT_OK,
        latency_ms=80,
        score=75,
        state=STATE_ACTIVE,
        visibilities=(Visibility.PRIVATE,),
    )

    selected = select_chain_proxies([sb_alive, sb_degraded_ok, xr_active_ok], top_n=5)
    assert [s.server for s in selected] == ["10.0.1.3"]


def test_probe_open_liveness_port_logs_engine_tail_on_preflight_and_payload_fail() -> None:
    from collections import deque

    from loguru import logger

    from proxy_probe.models import PayloadCheckResult
    from proxy_probe.prober import _probe_open_liveness_port

    captured: list[tuple[str, dict[str, Any]]] = []
    sink_id = logger.add(
        lambda msg: captured.append((msg.record["message"], dict(msg.record["extra"]))),
        level="DEBUG",
    )
    try:
        logs = deque(["info line", "reality verification failed | unexpected EOF"], maxlen=30)
        with patch("proxy_probe.prober_liveness.preflight_check", return_value=False):
            out_pf = _probe_open_liveness_port(
                31001,
                {"type": "vless"},
                ProbeTimeouts(),
                None,
                False,
                engine_logs=logs,
            )
        assert out_pf.result == RESULT_DEAD

        with (
            patch("proxy_probe.prober_liveness.preflight_check", return_value=True),
            patch(
                "proxy_probe.prober_liveness.payload_check",
                return_value=PayloadCheckResult(ok=False, bytes_read=1024, detail="EOF"),
            ),
        ):
            out_pl = _probe_open_liveness_port(
                31002,
                {"type": "vless"},
                ProbeTimeouts(),
                None,
                False,
                engine_logs=None,
            )
        assert out_pl.result == RESULT_DEAD
    finally:
        logger.remove(sink_id)

    pf_entries = [extra for msg, extra in captured if msg == "Сбой preflight туннеля"]
    pl_entries = [extra for msg, extra in captured if msg == "Обрыв payload туннеля"]
    assert len(pf_entries) == 1
    assert "reality verification failed" in pf_entries[0]["engine_tail"]
    assert len(pl_entries) == 1
    assert pl_entries[0]["engine_tail"] == ""
