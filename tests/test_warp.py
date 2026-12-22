from __future__ import annotations

import base64
import json
from typing import TYPE_CHECKING, Any, Self

from proxy_probe.cli import _chunk_servers_by_engine

if TYPE_CHECKING:
    from pathlib import Path

    import pytest
from proxy_probe.models import (
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    EngineBinaries,
    EngineType,
    ProbeOutcome,
    Server,
)
from proxy_probe.warp import (
    WarpAccount,
    WarpGenConfig,
    WarpKeyPair,
    build_sip_invite_i1,
    build_warp_outbound,
    generate_wg_keypair,
    pick_warp_endpoints,
    register_warp_account,
    run_warp_pipeline,
    write_warp_import_file,
)


def test_generate_wg_keypair_and_sip_i1(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_check_output(*_args: object, **_kwargs: object) -> str:
        return "PrivateKey: priv_abc=\nPublicKey: pub_xyz=\n"

    monkeypatch.setattr("proxy_probe.warp.subprocess.check_output", _fake_check_output)
    kp = generate_wg_keypair("sing-box.exe")
    assert kp == WarpKeyPair(private_key="priv_abc=", public_key="pub_xyz=")

    i1 = build_sip_invite_i1()
    assert i1.startswith("<b 0x") and i1.endswith(">")
    raw = bytes.fromhex(i1[5:-1]).decode("ascii")
    assert raw.startswith("INVITE sip:bob@biloxi.com SIP/2.0\r\n")
    assert raw.endswith("\r\n\r\n")


def test_register_warp_account_post_and_patch(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str, dict[str, Any]]] = []
    client_id_b64 = base64.b64encode(bytes([17, 180, 188, 99])).decode("ascii")
    peer_pub = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="  # pragma: allowlist secret

    class _FakeResp:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._raw = json.dumps(payload).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class _FakeOpener:
        def open(self, req: Any, timeout: float = 15.0) -> _FakeResp:
            _ = timeout
            body = json.loads(req.data.decode("utf-8"))
            calls.append((req.get_method(), req.full_url, body))
            if req.get_method() == "POST":
                return _FakeResp(
                    {
                        "id": "dev-123",
                        "token": "tok-abc",
                        "warp_enabled": False,
                        "config": {
                            "client_id": client_id_b64,
                            "interface": {"addresses": {"v4": "172.16.0.2", "v6": "fd00::2"}},
                            "peers": [
                                {
                                    "public_key": peer_pub,
                                    "endpoint": {"v4": "162.159.192.10:0", "ports": [2408, 4500]},
                                }
                            ],
                        },
                    }
                )
            return _FakeResp({"warp_enabled": True})

    monkeypatch.setattr("proxy_probe.warp_api._build_opener", lambda _proxy: _FakeOpener())

    acc = register_warp_account(WarpKeyPair(private_key="priv=", public_key="pub="))
    assert [c[0] for c in calls] == ["POST", "PATCH"]
    assert calls[1][1].endswith("/reg/dev-123")
    assert calls[1][2] == {"warp_enabled": True}
    assert acc.reserved == (17, 180, 188)
    assert acc.assigned_endpoint_host == "162.159.192.10"
    assert acc.assigned_ports == (2408, 4500)


def test_pick_warp_endpoints_and_build_outbound() -> None:
    eps = pick_warp_endpoints(6, assigned_host="162.159.192.10", assigned_ports=[2408, 500])
    assert len(eps) == 6
    assert eps[0] == ("162.159.192.10", 2408)
    assert len({host for host, _ in eps}) == 6

    acc = WarpAccount(
        account_id="dev-1",
        private_key="priv=",  # pragma: allowlist secret
        ipv4="172.16.0.2",
        peer_public_key="peer_pub=",
        reserved=(1, 2, 3),
    )
    ob_awg = build_warp_outbound(acc, "162.159.192.10", 2408, awg=True)
    assert ob_awg["type"] == "wireguard"
    assert ob_awg["peers"][0]["reserved"] == [1, 2, 3]
    assert "amnezia_wg" in ob_awg

    ob_plain = build_warp_outbound(acc, "162.159.192.10", 2408, awg=False)
    assert "amnezia_wg" not in ob_plain


def test_write_warp_import_file_and_pipeline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out_file = tmp_path / "warp-awg.txt"
    bins = EngineBinaries(singbox=tmp_path / "sing-box.exe", xray=tmp_path / "xray.exe")

    monkeypatch.setattr("proxy_probe.warp.generate_wg_keypair", lambda _b: WarpKeyPair("priv=", "pub="))
    monkeypatch.setattr(
        "proxy_probe.warp.register_warp_with_fallback",
        lambda _kp, _bins, **_kw: WarpAccount(
            account_id="id1",
            private_key="priv=",  # pragma: allowlist secret
            ipv4="172.16.0.2",
            peer_public_key="peer=",
            reserved=(1, 2, 3),
            assigned_endpoint_host="162.159.192.10",
            assigned_ports=(2408, 4500),
        ),
    )

    def fake_liveness(_bin: str, _xr: bool, objs: list[dict[str, Any]], **_kw: Any) -> list[ProbeOutcome]:
        assert len(objs) == 1  # WireGuard isolated per sing-box process
        peer = objs[0]["peers"][0]
        if peer["address"] == "162.159.192.10":
            return [
                ProbeOutcome(
                    result=RESULT_ALIVE,
                    latency_ms=320,
                    country_code="DE",
                    city="Frankfurt",
                    org="Cloudflare",
                )
            ]
        return [ProbeOutcome(result=RESULT_DEAD, note="timeout")]

    monkeypatch.setattr("proxy_probe.warp.run_liveness_batch", fake_liveness)

    summary = run_warp_pipeline(
        WarpGenConfig(count=2, awg=True, out_path=out_file, workers=1),
        bins=bins,
    )
    assert summary.tested == 2
    assert summary.alive == 1
    assert summary.agy_ok == 0
    assert summary.exported == 1
    assert out_file.is_file()
    data = json.loads(out_file.read_text("utf-8").strip())
    assert len(data) == 1
    assert data[0]["type"] == "wireguard"
    assert data[0]["peers"][0]["port"] == 2408

    # Nothing written when 0 servers alive on empty path
    empty_file = tmp_path / "empty-warp.txt"
    assert write_warp_import_file([], empty_file) == 0
    assert not empty_file.exists()

    # With accumulate=False and existing file, 0 alive servers resets file to []
    existing_reset = tmp_path / "reset-warp.txt"
    existing_reset.write_text("[{" + '"type":"wireguard"' + "}]\n", encoding="utf-8")
    assert write_warp_import_file([], existing_reset, accumulate=False) == 0
    assert existing_reset.read_text("utf-8").strip() == "[]"

    # Accumulation: new alive endpoint is merged with existing, preserving old & deduplicating same (ip, port)
    srv_dup = Server(
        group_id=0,
        group_name="warp-awg",
        name="dup",
        engine=EngineType.SINGBOX,
        server="162.159.192.10",
        server_port=2408,
        import_obj={
            "type": "wireguard",
            "peers": [{"address": "162.159.192.10", "port": 2408, "public_key": "p="}],
        },
        source="fresh",
        result=RESULT_ALIVE,
        latency_ms=111,
    )
    srv_new = Server(
        group_id=0,
        group_name="warp-awg",
        name="new",
        engine=EngineType.SINGBOX,
        server="188.114.99.5",
        server_port=4500,
        import_obj={
            "type": "wireguard",
            "peers": [{"address": "188.114.99.5", "port": 4500, "public_key": "p="}],
        },
        source="fresh",
        result=RESULT_ALIVE,
        latency_ms=222,
    )
    # Seed out_file already has (162.159.192.10, 2408); let's keep existing (162.159.192.10, 4500) + add new
    old_only = Server(
        group_id=0,
        group_name="warp-awg",
        name="old4500",
        engine=EngineType.SINGBOX,
        server="162.159.192.10",
        server_port=4500,
        import_obj={
            "type": "wireguard",
            "peers": [{"address": "162.159.192.10", "port": 4500, "public_key": "p="}],
        },
        source="fresh",
        result=RESULT_ALIVE,
        latency_ms=300,
    )
    assert write_warp_import_file([old_only], out_file) == 2
    assert write_warp_import_file([srv_dup, srv_new], out_file) == 3
    merged_data = json.loads(out_file.read_text("utf-8").strip())
    merged_eps = {(item["peers"][0]["address"], item["peers"][0]["port"]) for item in merged_data}
    assert merged_eps == {
        ("162.159.192.10", 2408),
        ("162.159.192.10", 4500),
        ("188.114.99.5", 4500),
    }

    # pick_warp_endpoints respects exclude list and keeps <= 1 port per unique IP
    picked = pick_warp_endpoints(
        2,
        assigned_host="162.159.192.10",
        assigned_ports=[2408, 4500, 500],
        exclude=[("162.159.192.10", 2408)],
    )
    assert ("162.159.192.10", 2408) not in picked
    assert picked[0] == ("162.159.192.10", 4500)
    assert len({host for host, _ in picked}) == 2


def test_chunk_servers_isolates_wireguard() -> None:
    def _srv(idx: int, proto: str, engine: str = EngineType.SINGBOX) -> Server:
        return Server(
            group_id=1,
            group_name="g",
            name=f"s{idx}",
            engine=engine,
            server="1.1.1.1",
            server_port=443 + idx,
            import_obj={"type": proto},
            source="db",
        )

    servers = [_srv(1, "vless"), _srv(2, "wireguard"), _srv(3, "vless"), _srv(4, "wireguard")]
    batches = _chunk_servers_by_engine(servers, batch_size=64)
    assert len(batches) == 3
    assert [len(b) for b in batches] == [2, 1, 1]
    assert batches[1][0].name == "s2"
    assert batches[2][0].name == "s4"


def test_run_warp_pipeline_check_agy_passes_base_outcome_and_filters_export(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out_file = tmp_path / "warp-awg.txt"
    bins = EngineBinaries(singbox=tmp_path / "sing-box.exe", xray=tmp_path / "xray.exe")

    monkeypatch.setattr("proxy_probe.warp.generate_wg_keypair", lambda _b: WarpKeyPair("priv=", "pub="))
    monkeypatch.setattr(
        "proxy_probe.warp.register_warp_with_fallback",
        lambda _kp, _bins, **_kw: WarpAccount(
            account_id="id1",
            private_key="priv=",  # pragma: allowlist secret
            ipv4="172.16.0.2",
            peer_public_key="peer=",
            reserved=(1, 2, 3),
            assigned_endpoint_host="162.159.192.10",
            assigned_ports=(2408, 4500),
        ),
    )

    def fake_liveness(_bin: str, _xr: bool, objs: list[dict[str, Any]], **_kw: Any) -> list[ProbeOutcome]:
        host = objs[0]["peers"][0]["address"]
        return [
            ProbeOutcome(
                result=RESULT_ALIVE,
                latency_ms=100 if host == "162.159.192.10" else 200,
                country_code="DE",
                city="Frankfurt",
                org="Cloudflare",
            )
        ]

    seen_calls: list[dict[str, Any]] = []

    def fake_agy(_bin: str, _xr: bool, obj: dict[str, Any], _port: int, **kw: Any) -> ProbeOutcome:
        seen_calls.append(kw)
        base = kw["base_outcome"]
        host = obj["peers"][0]["address"]
        res = RESULT_OK if host == "162.159.192.10" else RESULT_BLOCK
        return ProbeOutcome(
            result=res,
            latency_ms=base.latency_ms,
            country_code=base.country_code,
            city=base.city,
            org=base.org,
        )

    monkeypatch.setattr("proxy_probe.warp.run_liveness_batch", fake_liveness)
    monkeypatch.setattr("proxy_probe.warp.run_agy_probe", fake_agy)

    summary = run_warp_pipeline(
        WarpGenConfig(
            count=2,
            awg=True,
            check_agy=True,
            out_path=out_file,
            probe_timeout=75.0,
            print_timeout="75s",
            workers=1,
        ),
        bins=bins,
        agy_bin="fake-agy",
    )
    assert summary.tested == 2
    assert summary.alive == 2
    assert summary.agy_ok == 1
    assert summary.exported == 1
    assert len(seen_calls) == 2
    assert all(c["base_outcome"] is not None for c in seen_calls)
    assert all(c["timeouts"].probe == 75.0 for c in seen_calls)
    assert all(c["print_timeout"] == "75s" for c in seen_calls)
    data = json.loads(out_file.read_text("utf-8").strip())
    assert len(data) == 1
    assert data[0]["peers"][0]["port"] == 2408


def test_collect_bootstrap_outbounds_falls_back_to_default_data_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proxy_probe.warp_api import _collect_bootstrap_outbounds

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    outbound = {"type": "socks", "tag": "s1", "server": "10.0.0.1", "server_port": 1080}
    (data_dir / "proxy-alive-direct.txt").write_text(json.dumps([outbound]), encoding="utf-8")
    monkeypatch.setenv("PROXY_PROBE_DATA_DIR", str(data_dir))
    monkeypatch.chdir(tmp_path)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    collected = _collect_bootstrap_outbounds(cache_path=tmp_path / "missing.json", out_dir=scratch)
    assert collected
    assert collected[0][1].get("server") == "10.0.0.1"
