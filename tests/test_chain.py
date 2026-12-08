from __future__ import annotations

import socket
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from proxy_probe.chain import (
    CHAIN_OUTBOUND_TAG,
    ChainBridge,
    apply_chain_detour,
    build_chain_bridge_config,
    probe_tcp_via_socks5,
    select_chain_proxies,
)
from proxy_probe.models import (
    LIVENESS_URL,
    RESULT_ALIVE,
    RESULT_DEAD,
    RESULT_OK,
    STATE_ACTIVE,
    EngineType,
    Server,
)
from proxy_probe.prober import run_agy_probe, run_liveness_probe


def _make_srv(
    idx: int,
    host: str,
    *,
    result: str = RESULT_OK,
    latency: int = 80,
    score: int = 75,
    via_chain: bool = False,
    engine: str = EngineType.SINGBOX,
) -> Server:
    obj = (
        {"protocol": "vless", "settings": {"address": host, "port": 443}}
        if engine == EngineType.XRAY
        else {"type": "vless", "server": host, "server_port": 443, "uuid": f"u-{idx}"}
    )
    return Server(
        group_id=1,
        group_name="G",
        name=f"srv-{idx}",
        engine=engine,
        server=host,
        server_port=443,
        import_obj=obj,
        source="fresh",
        index=idx,
        result=result,
        latency_ms=latency,
        score=score,
        state=STATE_ACTIVE,
        via_chain=via_chain,
    )


def test_select_chain_proxies_auto_top_n_and_deduplication() -> None:
    s1 = _make_srv(1, "1.1.1.1", result=RESULT_OK, latency=120, score=70)
    s2 = _make_srv(2, "2.2.2.2", result=RESULT_OK, latency=50, score=90)
    s3 = _make_srv(3, "3.3.3.3", result=RESULT_ALIVE, latency=40, score=80)
    s_chained = _make_srv(4, "4.4.4.4", result=RESULT_OK, latency=20, score=95, via_chain=True)
    s_dead = _make_srv(5, "5.5.5.5", result=RESULT_DEAD, latency=0, score=0)

    selected = select_chain_proxies([s1, s2, s3, s_chained, s_dead], top_n=2)
    assert [s.server for s in selected] == ["2.2.2.2", "1.1.1.1"]

    # При запросе по индексу или подстроке
    (by_idx_srv,) = select_chain_proxies([s1, s2, s3], query="3")
    assert by_idx_srv.server == "3.3.3.3"

    (by_host_srv,) = select_chain_proxies([s1, s2, s3], query="2.2.2.2")
    assert by_host_srv.server == "2.2.2.2"


def test_build_chain_bridge_config_urltest_and_single() -> None:
    s1 = _make_srv(1, "1.1.1.1")
    s2 = _make_srv(2, "2.2.2.2")

    # Несколько узлов -> urltest
    cfg_multi = build_chain_bridge_config([s1, s2], listen_port=20880)
    assert cfg_multi.engine == EngineType.SINGBOX
    assert cfg_multi.config["route"]["final"] == "chain-auto"
    first_ob, *_ = cfg_multi.config["outbounds"]
    assert first_ob["type"] == "urltest"
    assert first_ob["url"] == LIVENESS_URL
    assert first_ob["outbounds"] == ["chain-1", "chain-2"]

    # Один узел -> прямое указание chain-1
    cfg_single = build_chain_bridge_config([s1], listen_port=20881)
    assert cfg_single.config["route"]["final"] == "chain-1"

    # Xray fallback
    s_xr = _make_srv(3, "3.3.3.3", engine=EngineType.XRAY)
    cfg_xr = build_chain_bridge_config([s_xr], listen_port=20882)
    assert cfg_xr.engine == EngineType.XRAY

    with pytest.raises(ValueError, match="пуст"):
        build_chain_bridge_config([], listen_port=20883)


def test_apply_chain_detour_singbox_and_xray() -> None:
    sb_res = apply_chain_detour({"type": "vless", "server": "1.1.1.1"}, is_xray=False, chain_port=10855)
    assert sb_res.outbound["detour"] == CHAIN_OUTBOUND_TAG
    (sb_extra,) = sb_res.extra_outbounds
    assert sb_extra["server_port"] == 10855

    xr_res = apply_chain_detour({"protocol": "vless"}, is_xray=True, chain_port=10855)
    assert xr_res.outbound["streamSettings"]["sockopt"]["dialerProxy"] == CHAIN_OUTBOUND_TAG
    (xr_extra,) = xr_res.extra_outbounds
    assert xr_extra["protocol"] == "socks"


def test_probe_tcp_via_socks5_domain_and_ipv4() -> None:
    received_atyp: list[int] = []

    def _fake_socks_server(srv_sock: socket.socket) -> None:
        accepted = srv_sock.accept()
        conn, _ = accepted
        with conn:
            conn.recv(3)
            conn.sendall(b"\x05\x00")
            hdr = conn.recv(4)
            _ver, _cmd, _rsv, atyp = hdr
            received_atyp.append(atyp)
            if atyp == 1:
                conn.recv(6)
            elif atyp == 3:
                (dlen,) = conn.recv(1)
                conn.recv(dlen + 2)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x01\xbb")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        sock_addr = srv.getsockname()
        _, socks_port = sock_addr

        t1 = threading.Thread(target=_fake_socks_server, args=(srv,), daemon=True)
        t1.start()
        res_ip = probe_tcp_via_socks5("1.2.3.4", 443, socks_port, timeout=1.0)
        t1.join(timeout=1.0)
        assert res_ip.alive is True
        assert res_ip.latency_ms >= 1

        t2 = threading.Thread(target=_fake_socks_server, args=(srv,), daemon=True)
        t2.start()
        res_dom = probe_tcp_via_socks5("node.example.com", 443, socks_port, timeout=1.0)
        t2.join(timeout=1.0)
        assert res_dom.alive is True
        assert received_atyp == [1, 3]


def test_chain_bridge_context_manager() -> None:
    s1 = _make_srv(1, "1.1.1.1")
    with (
        patch("subprocess.Popen") as mock_popen,
        patch("proxy_probe.chain.wait_port", return_value=True),
    ):
        mock_popen.return_value.stdout.readline.return_value = b""
        with ChainBridge([s1], Path("sb.exe"), Path("xr.exe"), port=20999) as bridge:
            assert bridge.port == 20999
        mock_popen.return_value.terminate.assert_called_once()


def test_run_liveness_and_agy_probe_split() -> None:
    import sys

    from proxy_probe.models import GeoCheckResult, GeoLocation, PayloadCheckResult

    mock_proc = MagicMock()
    mock_proc.poll.return_value = None
    mock_proc.stdout.readline.return_value = b""

    with (
        patch("subprocess.Popen", return_value=mock_proc),
        patch("proxy_probe.prober.wait_port", return_value=True),
        patch("proxy_probe.prober.preflight_check", return_value=True),
        patch("proxy_probe.prober.payload_check", return_value=PayloadCheckResult(ok=True, bytes_read=65536)),
        patch("proxy_probe.prober.fetch_geo", return_value=GeoLocation("🇩🇪 DE", "1.2.3.4", "DE", "Berlin", "ISP")),
    ):
        live_out = run_liveness_probe(sys.executable, False, {"type": "direct"}, 21990, chain_port=20880)
        assert live_out.result == RESULT_ALIVE
        assert live_out.via_chain is True
        assert live_out.country_code == "DE"

    with (
        patch("subprocess.Popen", return_value=mock_proc),
        patch("proxy_probe.prober.wait_port", return_value=True),
        patch("proxy_probe.prober.geo_precheck", return_value=GeoCheckResult(blocked=False)),
        patch("proxy_probe.prober.agy_probe") as mock_agy,
    ):
        from proxy_probe.models import AgyCliResult

        mock_agy.return_value = AgyCliResult(output="OK", returncode=0)
        agy_out = run_agy_probe(
            sys.executable,
            False,
            {"type": "direct"},
            21991,
            base_outcome=live_out,
            agy_bin="dummy_agy",
            agy_model="gemini-3-flash",
            chain_port=20880,
        )
        assert agy_out.result == RESULT_OK
        assert agy_out.via_chain is True
        assert agy_out.country_code == "DE"

        s = _make_srv(1, "1.2.3.4", result=RESULT_DEAD)
        s.apply_outcome(agy_out)
        assert s.result == RESULT_OK
        assert s.via_chain is True
        assert "[chain]" not in s.formatted_tag
