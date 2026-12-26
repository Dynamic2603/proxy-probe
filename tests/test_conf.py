from __future__ import annotations

from typing import TYPE_CHECKING

from proxy_probe.conf import LOCAL_CONF_GROUP_ID, load_conf_servers, parse_wireguard_conf

if TYPE_CHECKING:
    from pathlib import Path
from proxy_probe.engines import build_singbox_config, validate_outbound_config
from proxy_probe.models import ThroneGroup
from proxy_probe.orchestrator import gather_sources

WG_CONF = """# Standard WireGuard config
[Interface]
PrivateKey = cHJpdmF0ZV9rZXlfYmFzZTY0X3BhZGRpbmdfdGVzdF9hYQ==
Address = 10.8.0.2/32, fd00::2/128
MTU = 1420
DNS = 1.1.1.1

[Peer]
PublicKey = cHVibGljX2tleV9iYXNlNjRfcGFkZGluZ190ZXN0X2JiYg==
PresharedKey = cHNrX2tleV9iYXNlNjRfcGFkZGluZ190ZXN0X2NjY2NjYw==
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""

AWG_CONF = """[Interface]
PrivateKey=cHJpdmF0ZV9rZXlfYmFzZTY0X3BhZGRpbmdfdGVzdF9hYQ==
Address = 172.16.0.2/32
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 25
H1 = 100-200
H2 = 300-400
H3 = 500
H4 = 600
I1 = <b 0x494e56495445>
HeaderProtectionKey = aGVhZGVyX3Byb3RlY3Rpb25fa2V5X2Jhc2U2NF90ZXN0=
ContentPaddingAddition = 10-100
RekeyAfterTime = 100-120
RandomTrailers = true
DisableCookies = true

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
Endpoint = [2001:db8::1]:4500
PersistentKeepalive = 25-35
Reserved = 17, 180, 188
"""


def test_parse_standard_wireguard_conf() -> None:
    ob = parse_wireguard_conf(WG_CONF, name="nl-wg")
    assert ob is not None
    assert ob["type"] == "wireguard"
    assert ob["tag"] == "nl-wg"
    assert ob["address"] == ["10.8.0.2/32", "fd00::2/128"]
    assert ob["mtu"] == 1420
    assert ob["private_key"] == "cHJpdmF0ZV9rZXlfYmFzZTY0X3BhZGRpbmdfdGVzdF9hYQ=="  # pragma: allowlist secret
    assert "amnezia_wg" not in ob
    peer = ob["peers"][0]
    assert peer["address"] == "198.51.100.10"
    assert peer["port"] == 51820
    assert peer["pre_shared_key"] == "cHNrX2tleV9iYXNlNjRfcGFkZGluZ190ZXN0X2NjY2NjYw=="
    assert peer["persistent_keepalive_interval"] == 25
    assert validate_outbound_config(ob) is None
    sb_cfg = build_singbox_config(ob, port=20210)
    assert sb_cfg["endpoints"][0]["peers"][0]["pre_shared_key"] == peer["pre_shared_key"]


def test_parse_amneziawg_conf_and_ipv6_endpoint() -> None:
    ob = parse_wireguard_conf(AWG_CONF, name="de-awg")
    assert ob is not None
    assert ob["type"] == "wireguard"
    awg = ob["amnezia_wg"]
    assert awg["jc"] == 4
    assert awg["jmin"] == 40
    assert awg["jmax"] == 70
    assert awg["s1"] == 15
    assert awg["s2"] == 25
    assert awg["h1"] == "100-200"
    assert awg["h4"] == "600"
    assert awg["i1"] == "<b 0x494e56495445>"
    assert awg["header_protection_key"] == "aGVhZGVyX3Byb3RlY3Rpb25fa2V5X2Jhc2U2NF90ZXN0="
    assert awg["content_padding_addition"] == "10-100"
    assert awg["rekey_after_time"] == "100-120"
    assert awg["random_trailers"] is True
    assert awg["disable_cookies"] is True

    peer = ob["peers"][0]
    assert peer["address"] == "2001:db8::1"
    assert peer["port"] == 4500
    assert peer["persistent_keepalive_interval"] == "25-35"
    assert peer["reserved"] == [17, 180, 188]
    assert peer["allowed_ips"] == ["0.0.0.0/0", "::/0"]
    assert validate_outbound_config(ob) is None


def test_load_conf_servers_and_gather_sources(tmp_path: Path) -> None:
    (tmp_path / "b_awg.conf").write_text(AWG_CONF, encoding="utf-8")
    (tmp_path / "a_wg.conf").write_text(WG_CONF, encoding="utf-8")
    (tmp_path / "broken.conf").write_text("[Interface]\nPrivateKey = onlykey\n", encoding="utf-8")

    loaded = load_conf_servers(tmp_path)
    servers = loaded.servers
    warnings = loaded.warnings
    assert [s.name for s in servers] == ["a_wg", "b_awg"]
    assert all(s.group_id == LOCAL_CONF_GROUP_ID for s in servers)
    assert len(warnings) == 1
    assert "broken.conf" in warnings[0]

    # When selected in gather_sources -> included cleanly
    groups = [ThroneGroup(id=LOCAL_CONF_GROUP_ID, name="Локальные .conf (conf/)", url="")]
    res_on = gather_sources(
        groups,
        selected={LOCAL_CONF_GROUP_ID},
        no_fetch=True,
        extra_group_servers={LOCAL_CONF_GROUP_ID: servers},
    )
    assert [s.name for s in res_on.servers] == ["a_wg", "b_awg"]

    # When toggled OFF in TUI -> excluded
    res_off = gather_sources(
        groups,
        selected=set(),
        no_fetch=True,
        extra_group_servers={LOCAL_CONF_GROUP_ID: servers},
    )
    assert res_off.servers == []


def test_tui_toggle_defaults_for_conf_group(monkeypatch) -> None:
    from InquirerPy import inquirer

    from proxy_probe.ui_prompts import select_groups_interactive

    class _FakePrompt:
        def __init__(self, choices) -> None:
            self._choices = choices

        def execute(self):
            return [c.value for c in self._choices if c.enabled]

    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr(inquirer, "checkbox", lambda **kwargs: _FakePrompt(kwargs["choices"]))

    groups = [
        ThroneGroup(id=1, name="Throne Sub", url="https://example.com/sub"),
        ThroneGroup(id=LOCAL_CONF_GROUP_ID, name="Локальные .conf (conf/)", url=""),
    ]
    # Empty conf/ -> disabled by default
    res_empty = select_groups_interactive(groups, {1: 5, LOCAL_CONF_GROUP_ID: 0})
    assert res_empty == {1}

    # Non-empty conf/ -> enabled by default
    res_populated = select_groups_interactive(groups, {1: 5, LOCAL_CONF_GROUP_ID: 2})
    assert res_populated == {1, LOCAL_CONF_GROUP_ID}
