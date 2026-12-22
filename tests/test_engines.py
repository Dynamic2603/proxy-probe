from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from pathlib import Path

from proxy_probe.engines import (
    alloc_port,
    build_singbox_config,
    build_xray_config,
    xray_shorthand_to_v2ray,
)


def test_alloc_port() -> None:
    p1 = alloc_port()
    p2 = alloc_port()
    assert p2 > p1


def test_build_singbox_config() -> None:
    ob = {"type": "vless", "server": "1.1.1.1", "server_port": 443}
    cfg = build_singbox_config(ob, 20050, "engine.log")
    assert cfg["inbounds"][0]["listen_port"] == 20050
    assert cfg["outbounds"][0]["tag"] == "probe"
    assert cfg["route"]["final"] == "probe"


def test_build_xray_config() -> None:
    ob = {"protocol": "vless", "settings": {}}
    cfg = build_xray_config(ob, 20060, "engine.log")
    assert cfg["inbounds"][0]["port"] == 20060
    assert cfg["outbounds"][0]["protocol"] == "vless"


def test_xray_shorthand_to_v2ray() -> None:
    short = {
        "settings": {"address": "1.2.3.4", "port": 443, "id": "uuid-xyz"},
        "streamSettings": {
            "network": "ws",
            "security": "reality",
            "wsSettings": {"path": "/ws", "host": "example.com"},
        },
    }
    v2 = xray_shorthand_to_v2ray(short)
    assert v2["protocol"] == "vless"
    assert v2["settings"]["vnext"][0]["address"] == "1.2.3.4"
    assert v2["settings"]["vnext"][0]["users"][0]["id"] == "uuid-xyz"
    assert v2["streamSettings"]["wsSettings"]["path"] == "/ws"
    assert v2["streamSettings"]["wsSettings"]["host"] == "example.com"


def test_build_singbox_config_mixed() -> None:
    ob = {"type": "vless", "server": "1.1.1.1", "server_port": 443}
    cfg = build_singbox_config(ob, 20050, "engine.log")
    assert cfg["inbounds"][0]["type"] == "mixed"
    assert cfg["inbounds"][0]["listen_port"] == 20050


def test_build_configs_in_memory() -> None:
    ob_sb = {"type": "vless", "server": "1.1.1.1", "server_port": 443}
    cfg_sb = build_singbox_config(ob_sb, 20050)
    assert cfg_sb["log"] == {"level": "error"}

    ob_xr = {"protocol": "vless", "settings": {}}
    cfg_xr = build_xray_config(ob_xr, 20060)
    assert cfg_xr["log"] == {"loglevel": "error", "access": ""}


def test_app_bin_dir(tmp_path: Path) -> None:
    from proxy_probe.engines import app_bin_dir

    custom = tmp_path / "custom_bin"
    b = app_bin_dir(custom_dir=custom)
    assert b.is_dir()
    assert b == custom


def test_default_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from proxy_probe.engines import default_data_dir

    custom = tmp_path / "custom_data"
    d1 = default_data_dir(custom_dir=custom)
    assert d1.is_dir()
    assert d1 == custom.resolve()

    env_dir = tmp_path / "env_data"
    monkeypatch.setenv("PROXY_PROBE_DATA_DIR", str(env_dir))
    d2 = default_data_dir()
    assert d2.is_dir()
    assert d2 == env_dir.resolve()


def test_extract_binary_least_nested(tmp_path: Path) -> None:
    import zipfile

    from proxy_probe.engines import _extract_binary

    zip_file = tmp_path / "test.zip"
    with zipfile.ZipFile(zip_file, "w") as z:
        z.writestr("deep/nested/folder/sing-box.exe", b"nested")
        z.writestr("sing-box-v1/sing-box.exe", b"root_exe")

    dst = tmp_path / "sing-box.exe"
    _extract_binary(dst, zip_file)
    assert dst.read_bytes() == b"root_exe"


def test_verify_file_hash(tmp_path: Path) -> None:
    from proxy_probe.engines import compute_file_sha256, verify_file_hash

    test_file = tmp_path / "hello.txt"
    test_file.write_bytes(b"hello world")
    expected = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"  # pragma: allowlist secret
    assert compute_file_sha256(test_file) == expected
    assert verify_file_hash(test_file, expected)
    assert verify_file_hash(test_file, expected.upper())
    assert not verify_file_hash(test_file, "wrong_hash")


def test_extract_sha256_from_text() -> None:
    from proxy_probe.engines import extract_sha256_from_text

    h = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"  # pragma: allowlist secret
    # DGST format
    assert extract_sha256_from_text(f"MD5= 123\nSHA2-256= {h}\nSHA1= abc") == h
    # checksums.txt format with asset name
    assert extract_sha256_from_text(f"{h}  *my-file.zip", "my-file.zip") == h
    # Plain hash
    assert extract_sha256_from_text(h) == h
    # No hash
    assert extract_sha256_from_text("no valid hash here") is None


def test_verify_file_against_upstream(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from proxy_probe.engines import verify_file_against_upstream

    test_file = tmp_path / "app.zip"
    test_file.write_bytes(b"hello world")
    good_hash = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"  # pragma: allowlist secret

    # 1. Upstream has no checksum -> passes gracefully
    monkeypatch.setattr("proxy_probe.engines_base.fetch_upstream_sha256", lambda *args: None)
    assert verify_file_against_upstream(test_file, "repo", "tag", "app.zip") is True

    # 2. Upstream hash matches -> passes
    monkeypatch.setattr("proxy_probe.engines_base.fetch_upstream_sha256", lambda *args: good_hash)
    assert verify_file_against_upstream(test_file, "repo", "tag", "app.zip") is True

    # 3. Upstream hash differs -> raises SystemExit
    monkeypatch.setattr("proxy_probe.engines_base.fetch_upstream_sha256", lambda *args: "0" * 64)
    with pytest.raises(SystemExit):
        verify_file_against_upstream(test_file, "repo", "tag", "app.zip")


def test_extract_sha256_from_text_multiple_hashes() -> None:
    from proxy_probe.engines import extract_sha256_from_text

    h1 = "a" * 64
    h2 = "b" * 64
    text = f"{h1}  sing-box-linux-amd64.tar.gz\n{h2}  sing-box-windows-amd64.zip\n"

    # Should return h2 for windows-amd64.zip and not h1
    assert extract_sha256_from_text(text, "sing-box-windows-amd64.zip") == h2
    # Without asset name, since there are multiple hashes, it must return None
    assert extract_sha256_from_text(text) is None


def test_download_and_verify_archive_cleanup_on_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from proxy_probe.engines import _download_and_verify_archive

    dest = tmp_path / "app.zip"
    monkeypatch.setattr(
        "proxy_probe.engines_base.download_file",
        lambda url, tmp, timeout=120.0: tmp.write_bytes(b"corrupted content"),
    )

    def mock_verify(path, repo, tag, name):
        raise SystemExit("Checksum mismatch")

    monkeypatch.setattr("proxy_probe.engines_base.verify_file_against_upstream", mock_verify)

    with pytest.raises(SystemExit):
        _download_and_verify_archive("http://fake.url", dest, "repo", "tag", "app.zip")

    assert not dest.exists()
    assert not dest.with_suffix(".zip.part").exists()


def test_wait_port_with_stop_event() -> None:
    import threading

    from proxy_probe.engines import wait_port

    stop_event = threading.Event()
    stop_event.set()
    assert wait_port(21001, None, timeout=10.0, stop_event=stop_event) is False


def test_build_batch_configs() -> None:
    from proxy_probe.engines import build_singbox_batch_config, build_xray_batch_config
    from proxy_probe.models import BatchSandboxItem

    items_sb = [
        BatchSandboxItem(port=20100, outbound={"type": "vless", "server": "1.1.1.1", "server_port": 443}),
        BatchSandboxItem(port=20101, outbound={"type": "vless", "server": "2.2.2.2", "server_port": 443}),
    ]
    cfg_sb = build_singbox_batch_config(items_sb)
    assert len(cfg_sb["inbounds"]) == 2
    assert len(cfg_sb["route"]["rules"]) == 2
    assert cfg_sb["route"]["rules"][0] == {"inbound": ["in-0"], "outbound": "probe-0"}

    items_xr = [
        BatchSandboxItem(port=20200, outbound={"protocol": "vless", "settings": {"address": "1.1.1.1", "port": 443}}),
    ]
    cfg_xr = build_xray_batch_config(items_xr)
    assert len(cfg_xr["inbounds"]) == 1
    assert cfg_xr["routing"]["rules"][0]["outboundTag"] == "probe-0"


def test_validate_outbound_config() -> None:
    from proxy_probe.engines import validate_outbound_config

    assert validate_outbound_config({"type": "vless", "server_port": 443}) is None
    assert validate_outbound_config({"type": "shadowsocks", "method": "bf-cfb"}) is not None
    assert validate_outbound_config({"type": "shadowsocks", "method": "aes-256-gcm"}) is None
    assert (
        validate_outbound_config(
            {"type": "vless", "tls": {"reality": {"enabled": True, "public_key": "short"}}},
        )
        is not None
    )
    assert (
        validate_outbound_config(
            {"type": "vless", "tls": {"enabled": True, "utls": {"enabled": True, "fingerprint": "unsafe"}}},
        )
        is not None
    )
    assert (
        validate_outbound_config(
            {"type": "vless", "tls": {"enabled": True, "utls": {"enabled": True, "fingerprint": "randomized"}}},
        )
        is None
    )
    assert (
        validate_outbound_config(
            {"type": "vless", "transport": {"type": "ws", "path": "/ws?ed=2048"}},
        )
        is None
    )
    assert (
        validate_outbound_config(
            {"type": "vless", "transport": {"type": "ws", "path": "/bad path"}},
        )
        is not None
    )
    assert (
        validate_outbound_config(
            {"type": "vless", "transport": {"type": "ws", "path": "/bad%ZZ"}},
        )
        is not None
    )
    assert (
        validate_outbound_config(
            {"type": "vless", "transport": {"type": "ws", "path": ":invalid"}},
        )
        is not None
    )


def _sample_awg_outbound() -> dict:
    return {
        "type": "wireguard",
        "address": ["172.16.0.2/32"],
        "mtu": 1280,
        "private_key": "PRIVATE_KEY_PLACEHOLDER_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",  # pragma: allowlist secret
        "amnezia_wg": {
            "jc": 3,
            "jmin": 64,
            "jmax": 128,
            "h1": "1",
            "h2": "2",
            "h3": "3",
            "h4": "4",
            "i1": "<b 0x0102>",
            "content_padding_addition": "10-100",
        },
        "peers": [
            {
                "address": "162.159.192.26",
                "port": 4500,
                "public_key": "PEER_PUBLIC_KEY_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "persistent_keepalive_interval": "25-35",
            }
        ],
    }


def test_build_singbox_wireguard_uses_endpoints_and_allowed_ips() -> None:
    from proxy_probe.engines import build_singbox_batch_config, build_singbox_config
    from proxy_probe.models import BatchSandboxItem

    wg = _sample_awg_outbound()
    cfg_single = build_singbox_config(wg, port=20110)
    assert "allowed_ips" not in wg["peers"][0]  # original dict not mutated
    assert len(cfg_single["endpoints"]) == 1
    assert cfg_single["endpoints"][0]["tag"] == "probe"
    assert cfg_single["endpoints"][0]["peers"][0]["allowed_ips"] == ["0.0.0.0/0", "::/0"]
    assert cfg_single["endpoints"][0]["amnezia_wg"]["jc"] == 3
    assert [ob["type"] for ob in cfg_single["outbounds"]] == ["direct"]
    assert cfg_single["route"] == {"final": "probe"}

    # Mixed batch: VLESS -> outbounds, WireGuard/AWG -> endpoints, detour preserved
    wg_detour = _sample_awg_outbound()
    wg_detour["detour"] = "chain-proxy"
    cfg_batch = build_singbox_batch_config(
        [
            BatchSandboxItem(port=20111, outbound={"type": "vless", "server": "1.1.1.1", "server_port": 443}),
            BatchSandboxItem(port=20112, outbound=wg_detour),
        ],
        extra_outbounds=[{"type": "socks", "tag": "chain-proxy", "server": "127.0.0.1", "server_port": 30001}],
    )
    assert [ob["tag"] for ob in cfg_batch["outbounds"]] == ["probe-0", "chain-proxy", "direct"]
    assert len(cfg_batch["endpoints"]) == 1
    assert cfg_batch["endpoints"][0]["tag"] == "probe-1"
    assert cfg_batch["endpoints"][0]["detour"] == "chain-proxy"
    assert cfg_batch["route"]["rules"] == [
        {"inbound": ["in-0"], "outbound": "probe-0"},
        {"inbound": ["in-1"], "outbound": "probe-1"},
    ]


def test_validate_wireguard_outbound_config() -> None:
    from proxy_probe.engines import validate_outbound_config

    assert validate_outbound_config(_sample_awg_outbound()) is None

    no_key = _sample_awg_outbound()
    no_key["private_key"] = ""
    assert validate_outbound_config(no_key) is not None

    no_addr = _sample_awg_outbound()
    no_addr["address"] = []
    assert validate_outbound_config(no_addr) is not None

    no_peers = _sample_awg_outbound()
    no_peers["peers"] = []
    assert validate_outbound_config(no_peers) is not None

    bad_port = _sample_awg_outbound()
    bad_port["peers"][0]["port"] = 70000
    assert validate_outbound_config(bad_port) is not None


def test_ensure_binaries_preserves_custom_singbox_fork(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    from proxy_probe.engines import DownloadedEngine, ensure_binaries

    sb_exe = tmp_path / "sing-box.exe"
    xr_exe = tmp_path / "xray.exe"
    sb_exe.write_bytes(b"custom-throneproj-binary")
    xr_exe.write_bytes(b"old-xray")
    (tmp_path / "current.json").write_text(
        json.dumps({"singbox": "1.15.0-alpha.13", "singbox_fork": "throneproj", "xray": "26.10.0"}),
        encoding="utf-8",
    )

    downloads: list[str] = []

    def fake_download(repo, ver, _pattern, target_dir, fallback_version=""):
        _ = fallback_version
        downloads.append(repo)
        zpath = target_dir / "xray.zip"
        zpath.write_bytes(b"zip")
        return DownloadedEngine(zip_path=zpath, version=ver)

    monkeypatch.setattr("proxy_probe.engines_base._download_engine", fake_download)
    monkeypatch.setattr("proxy_probe.engines_base._extract_binary", lambda dest, zpath: dest.write_bytes(b"new-xray"))

    # Even when Xray bumps and upstream sing-box version arg differs, custom fork stays untouched
    bins = ensure_binaries("1.15.0-alpha.14", "26.11.9", bin_dir=tmp_path)
    assert bins.singbox == sb_exe
    assert sb_exe.read_bytes() == b"custom-throneproj-binary"
    assert xr_exe.read_bytes() == b"new-xray"
    assert downloads == ["XTLS/Xray-core"]
    saved = json.loads((tmp_path / "current.json").read_text("utf-8"))
    assert saved == {"singbox": "1.15.0-alpha.13", "singbox_fork": "throneproj", "xray": "26.11.9"}


def test_wireguard_awg_identity_uniqueness_and_secret_redaction() -> None:
    from proxy_probe.models import Server

    ob1 = _sample_awg_outbound()
    ob2 = _sample_awg_outbound()
    ob2["amnezia_wg"]["jc"] = 5
    ob3 = _sample_awg_outbound()
    ob3["private_key"] = "DIFFERENT_PRIVATE_KEY_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="  # pragma: allowlist secret

    def make_srv(name: str, outbound: dict) -> Server:
        return Server(
            group_id=1,
            group_name="g",
            name=name,
            engine="singbox",
            server="162.159.192.26",
            server_port=4500,
            import_obj=outbound,
            source="db",
        )

    s1 = make_srv("wg1", ob1)
    s2 = make_srv("wg2", ob2)
    s3 = make_srv("wg3", ob3)

    assert len({s1.config_identity, s2.config_identity, s3.config_identity}) == 3
    assert len({s1.endpoint_identity, s2.endpoint_identity, s3.endpoint_identity}) == 3
    assert len({s1.cache_key, s2.cache_key, s3.cache_key}) == 3
    assert "PRIVATE_KEY_PLACEHOLDER" not in s1.config_identity


def test_detect_platform_engine_spec() -> None:
    from proxy_probe.engines import HostArch, HostOS, detect_platform_engine_spec

    win64 = detect_platform_engine_spec("win32", "AMD64")
    assert win64.os_kind == HostOS.WINDOWS
    assert win64.arch == HostArch.AMD64
    assert win64.singbox_bin_name == "sing-box.exe"
    assert win64.xray_bin_name == "xray.exe"
    assert win64.is_posix is False

    linux_arm = detect_platform_engine_spec("linux", "aarch64")
    assert linux_arm.os_kind == HostOS.LINUX
    assert linux_arm.arch == HostArch.ARM64
    assert linux_arm.singbox_bin_name == "sing-box"
    assert linux_arm.xray_bin_name == "xray"
    assert linux_arm.singbox_asset_template == "sing-box-{ver}-linux-arm64.tar.gz"
    assert linux_arm.xray_asset_name == "Xray-linux-arm64-v8a.zip"
    assert linux_arm.is_posix is True

    with pytest.raises(RuntimeError, match="Неподдерживаемая ОС"):
        detect_platform_engine_spec("freebsd14", "amd64")
    with pytest.raises(RuntimeError, match="Неподдерживаемая архитектура"):
        detect_platform_engine_spec("linux", "riscv64")


def test_extract_binary_tar_gz(tmp_path: Path) -> None:
    import io
    import tarfile

    from proxy_probe.engines import _extract_binary

    tgz = tmp_path / "sing-box-1.14.7-linux-arm64.tar.gz"
    payload = b"fake-arm64-elf"
    with tarfile.open(tgz, mode="w:gz") as tf:
        for member_name, body in (
            ("sing-box-1.14.7-linux-arm64/LICENSE", b"mit"),
            ("sing-box-1.14.7-linux-arm64/sing-box", payload),
        ):
            info = tarfile.TarInfo(name=member_name)
            info.size = len(body)
            _ = info.size
            tf.addfile(info, io.BytesIO(body))

    dst = tmp_path / "sing-box"
    _extract_binary(dst, tgz)
    assert dst.read_bytes() == payload


def test_ensure_binaries_linux_arm64_preserves_fork(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    from proxy_probe.engines import DownloadedEngine, detect_platform_engine_spec, ensure_binaries

    sb_bin = tmp_path / "sing-box"
    xr_bin = tmp_path / "xray"
    sb_bin.write_bytes(b"custom-arm64-fork")
    xr_bin.write_bytes(b"old-xray")
    (tmp_path / "current.json").write_text(
        json.dumps({"singbox": "1.15.0-alpha.13-throne", "singbox_fork": "throneproj", "xray": "26.10.0"}),
        encoding="utf-8",
    )

    seen_assets: list[str] = []

    def fake_download(repo, ver, asset_pattern, target_dir, fallback_version=""):
        _ = (repo, fallback_version)
        seen_assets.append(asset_pattern)
        zpath = target_dir / asset_pattern
        zpath.write_bytes(b"zip")
        return DownloadedEngine(zip_path=zpath, version=ver)

    monkeypatch.setattr("proxy_probe.engines_base._download_engine", fake_download)
    monkeypatch.setattr(
        "proxy_probe.engines_base._extract_binary",
        lambda dest, _zpath: dest.write_bytes(b"new-arm64-xray"),
    )

    spec = detect_platform_engine_spec("linux", "aarch64")
    bins = ensure_binaries("1.14.7", "26.11.9", bin_dir=tmp_path, platform_spec=spec)
    assert bins.singbox == sb_bin
    assert bins.xray == xr_bin
    assert sb_bin.read_bytes() == b"custom-arm64-fork"
    assert xr_bin.read_bytes() == b"new-arm64-xray"
    assert seen_assets == ["Xray-linux-arm64-v8a.zip"]
    saved = json.loads((tmp_path / "current.json").read_text("utf-8"))
    assert saved == {"singbox": "1.15.0-alpha.13-throne", "singbox_fork": "throneproj", "xray": "26.11.9"}
