from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pytest

from proxy_probe.models import Server, ThroneGroup
from proxy_probe.orchestrator import dedupe_servers, gather_sources


def test_dedupe_servers_preserves_fresh() -> None:
    s1 = Server(
        group_id=1,
        group_name="Group1",
        name="server1",
        engine="sing-box",
        server="1.2.3.4",
        server_port=443,
        import_obj={"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "abc", "tag": "old_tag"},
        source="db",
    )
    s2 = Server(
        group_id=1,
        group_name="Group1",
        name="server1-fresh",
        engine="sing-box",
        server="1.2.3.4",
        server_port=443,
        import_obj={"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "abc", "tag": "new_tag"},
        source="fresh",
    )
    deduped = dedupe_servers([s1, s2])
    assert len(deduped) == 1
    assert deduped[0].source == "fresh"
    assert deduped[0].name == "server1-fresh"


def test_dedupe_servers_alpn_order() -> None:
    # Проверка, что разный порядок в списках примитивов (alpn) нормализуется и дедуплицируется
    s1 = Server(
        group_id=1,
        group_name="Group1",
        name="s1",
        engine="sing-box",
        server="1.2.3.4",
        server_port=443,
        import_obj={"type": "vless", "server": "1.2.3.4", "server_port": 443, "tls": {"alpn": ["h2", "http/1.1"]}},
        source="fresh",
    )
    s2 = Server(
        group_id=1,
        group_name="Group1",
        name="s2",
        engine="sing-box",
        server="1.2.3.4",
        server_port=443,
        import_obj={"type": "vless", "server": "1.2.3.4", "server_port": 443, "tls": {"alpn": ["http/1.1", "h2"]}},
        source="fresh",
    )
    deduped = dedupe_servers([s1, s2])
    assert len(deduped) == 1


def test_gather_sources_with_prefetched(monkeypatch) -> None:
    monkeypatch.setattr("proxy_probe.orchestrator.read_profiles_for_group", lambda gid, gname="": [])
    groups = [ThroneGroup(id=10, name="Test Group", url="http://example.com/sub")]
    link = "vless://00000000-0000-0000-0000-000000000000@1.1.1.1:443?security=tls&sni=example.com#Server1"
    prefetched = {"http://example.com/sub": link.encode("utf-8")}

    gathered = gather_sources(groups, selected={10}, no_fetch=False, prefetched=prefetched)
    (srv,) = gathered.servers
    assert srv.server == "1.1.1.1"
    assert srv.server_port == 443
    assert srv.source == "fresh"
    assert len(gathered.warnings) == 0


def test_gather_sources_merges_db_and_online(monkeypatch) -> None:
    db_s1 = Server(
        group_id=1,
        group_name="G1",
        name="DB-Only",
        engine="sing-box",
        server="1.1.1.1",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "1.1.1.1",
            "server_port": 443,
            "uuid": "u1",
            "tls": {"enabled": True, "server_name": "s1.com"},
            "tag": "DB-Only",
        },
        source="db",
    )
    db_s2 = Server(
        group_id=1,
        group_name="G1",
        name="Common-Old",
        engine="sing-box",
        server="2.2.2.2",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "2.2.2.2",
            "server_port": 443,
            "uuid": "u2",
            "tls": {"enabled": True, "server_name": "s2.com"},
            "tag": "Common-Old",
        },
        source="db",
    )

    monkeypatch.setattr("proxy_probe.orchestrator.read_profiles_for_group", lambda gid, gname: [db_s1, db_s2])

    groups = [ThroneGroup(id=1, name="G1", url="http://sub.test")]
    sub_links = (
        "vless://u2@2.2.2.2:443?security=tls&sni=s2.com#Common-Fresh\n"
        "vless://u3@3.3.3.3:443?security=tls&sni=s3.com#Online-Only\n"
    )
    prefetched = {"http://sub.test": sub_links.encode("utf-8")}

    gathered = gather_sources(groups, selected={1}, no_fetch=False, prefetched=prefetched)

    assert len(gathered.servers) == 3
    by_ip = {s.server: s for s in gathered.servers}

    assert "1.1.1.1" in by_ip
    assert by_ip["1.1.1.1"].source == "db"
    assert by_ip["1.1.1.1"].name == "DB-Only"

    assert "2.2.2.2" in by_ip
    assert by_ip["2.2.2.2"].source == "fresh"
    assert by_ip["2.2.2.2"].name == "Common-Fresh"

    assert "3.3.3.3" in by_ip
    assert by_ip["3.3.3.3"].source == "fresh"
    assert by_ip["3.3.3.3"].name == "Online-Only"
    assert len(gathered.warnings) == 0


def test_gather_sources_filters_insecure(monkeypatch) -> None:
    monkeypatch.setattr("proxy_probe.orchestrator.read_profiles_for_group", lambda gid, gname: [])

    groups = [ThroneGroup(id=1, name="G1", url="http://sub.test")]
    sub_links = (
        "vless://u1@1.1.1.1:443?security=none#Insecure-Plain\n"
        "vless://u2@2.2.2.2:443?security=tls&sni=example.com#Secure-TLS\n"
    )
    prefetched = {"http://sub.test": sub_links.encode("utf-8")}

    gathered = gather_sources(groups, selected={1}, no_fetch=False, prefetched=prefetched)
    (srv,) = gathered.servers
    assert srv.server == "2.2.2.2"
    assert any("Отфильтровано 1 небезопасных" in w for w in gathered.warnings)


def test_dedupe_servers_cross_dialect_xray_and_singbox() -> None:
    s_db = Server(
        group_id=1,
        group_name="Group1",
        name="s-db",
        engine="xray",
        server="1.2.3.4",
        server_port=443,
        import_obj={
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "1.2.3.4",
                        "port": 443,
                        "users": [{"id": "uuid-1234", "flow": "xtls-rprx-vision"}],
                    }
                ]
            },
            "streamSettings": {
                "security": "reality",
                "realitySettings": {
                    "serverName": "example.com",
                    "publicKey": "pk-1234",
                    "fingerprint": "chrome",
                    "spiderX": "",
                },
            },
            "tag": "db-tag",
            "packet_encoding": "xudp",
        },
        source="db",
    )
    s_fresh = Server(
        group_id=1,
        group_name="Group1",
        name="s-fresh",
        engine="sing-box",
        server="1.2.3.4",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "1.2.3.4",
            "server_port": 443,
            "uuid": "uuid-1234",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": "example.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True, "public_key": "pk-1234", "short_id": ""},
            },
            "tag": "fresh-tag",
        },
        source="fresh",
    )

    deduped = dedupe_servers([s_db, s_fresh])
    assert len(deduped) == 1
    assert deduped[0].source == "fresh"
    assert deduped[0].name == "s-fresh"


def test_dedupe_servers_distinct_utls_fingerprints() -> None:
    s_chrome = Server(
        group_id=1,
        group_name="Group1",
        name="s-chrome",
        engine="sing-box",
        server="1.2.3.4",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "1.2.3.4",
            "server_port": 443,
            "uuid": "uuid-1234",
            "tls": {
                "server_name": "example.com",
                "utls": {"fingerprint": "chrome"},
            },
        },
        source="fresh",
    )
    s_firefox = Server(
        group_id=1,
        group_name="Group1",
        name="s-firefox",
        engine="sing-box",
        server="1.2.3.4",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "1.2.3.4",
            "server_port": 443,
            "uuid": "uuid-1234",
            "tls": {
                "server_name": "example.com",
                "utls": {"fingerprint": "firefox"},
            },
        },
        source="fresh",
    )
    deduped = dedupe_servers([s_chrome, s_firefox])
    assert len(deduped) == 2


def test_dedupe_servers_identical_utls_fingerprints() -> None:
    s1 = Server(
        group_id=1,
        group_name="Group1",
        name="s1",
        engine="sing-box",
        server="1.2.3.4",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "1.2.3.4",
            "server_port": 443,
            "uuid": "uuid-1234",
            "tls": {
                "server_name": "example.com",
                "utls": {"fingerprint": "firefox"},
            },
        },
        source="db",
    )
    s2 = Server(
        group_id=1,
        group_name="Group1",
        name="s2",
        engine="sing-box",
        server="1.2.3.4",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "1.2.3.4",
            "server_port": 443,
            "uuid": "uuid-1234",
            "tls": {
                "server_name": "example.com",
                "utls": {"fingerprint": "firefox"},
            },
        },
        source="fresh",
    )
    deduped = dedupe_servers([s1, s2])
    assert len(deduped) == 1
    assert deduped[0].source == "fresh"


def test_dedupe_servers_priority_fresh_db_cache() -> None:
    obj = {
        "type": "vless",
        "server": "1.2.3.4",
        "server_port": 443,
        "uuid": "uuid-1234",
        "tls": {"server_name": "example.com"},
    }
    s_cache = Server(1, "Pool", "from-cache", "sing-box", "1.2.3.4", 443, obj, "cache")
    s_db = Server(2, "DB", "from-db", "sing-box", "1.2.3.4", 443, obj, "db")
    s_fresh = Server(3, "Fresh", "from-fresh", "sing-box", "1.2.3.4", 443, obj, "fresh")

    res_db = dedupe_servers([s_cache, s_db])
    (only_db,) = res_db
    assert only_db.source == "db"
    assert only_db.name == "from-db"

    res_fresh = dedupe_servers([s_cache, s_db, s_fresh])
    (only_fresh,) = res_fresh
    assert only_fresh.source == "fresh"
    assert only_fresh.name == "from-fresh"


def test_dedupe_and_gather_sources_preserve_and_merge_visibilities(monkeypatch) -> None:
    from proxy_probe.models import Visibility

    monkeypatch.setattr("proxy_probe.orchestrator.read_profiles_for_group", lambda gid, gname="": [])
    groups = [
        ThroneGroup(id=1, name="Priv", url="http://priv.test/sub", visibility=Visibility.PRIVATE),
        ThroneGroup(id=2, name="Pub", url="http://pub.test/sub", visibility=Visibility.PUBLIC),
    ]
    shared_link = "vless://00000000-0000-0000-0000-000000000000@1.1.1.1:443?security=tls&sni=example.com#Shared"
    pub_only = "vless://00000000-0000-0000-0000-000000000001@2.2.2.2:443?security=tls&sni=example.com#PubOnly"
    prefetched = {
        "http://priv.test/sub": shared_link.encode("utf-8"),
        "http://pub.test/sub": f"{shared_link}\n{pub_only}".encode(),
    }

    gathered = gather_sources(groups, selected={1, 2}, no_fetch=False, prefetched=prefetched)
    by_ip = {s.server: s for s in dedupe_servers(gathered.servers)}
    assert by_ip["1.1.1.1"].visibilities == (Visibility.PRIVATE, Visibility.PUBLIC)
    assert by_ip["2.2.2.2"].visibilities == (Visibility.PUBLIC,)


def test_fetch_subscription_uses_throne_ua_and_supports_file_scheme(tmp_path, monkeypatch) -> None:
    from unittest.mock import MagicMock

    from proxy_probe.orchestrator import fetch_subscription
    from proxy_probe.parsers import SUBSCRIPTION_USER_AGENT

    local_sub = tmp_path / "sub.txt"
    local_sub.write_text("vless://u@1.1.1.1:443#Local", encoding="utf-8")
    assert fetch_subscription(local_sub.as_uri()) == b"vless://u@1.1.1.1:443#Local"

    seen_calls: list[dict[str, object]] = []

    def fake_get(url: str, **kwargs: object) -> MagicMock:
        seen_calls.append({"url": url, **kwargs})
        resp = MagicMock()
        resp.status_code = 200
        resp.content = b"vless://u@2.2.2.2:443#Remote"
        return resp

    monkeypatch.setattr("proxy_probe.orchestrator.cffi_requests.get", fake_get)
    data = fetch_subscription("https://sub.example.com/list", timeout=15.0)
    assert data == b"vless://u@2.2.2.2:443#Remote"
    (call,) = seen_calls
    assert call["impersonate"] == "chrome"
    assert call["headers"] == {"User-Agent": SUBSCRIPTION_USER_AGENT, "Accept": "*/*"}

    def fake_502(_url: str, **_kwargs: object) -> MagicMock:
        resp = MagicMock()
        resp.status_code = 502
        resp.content = b""
        return resp

    monkeypatch.setattr("proxy_probe.orchestrator.cffi_requests.get", fake_502)
    assert fetch_subscription("https://sub.example.com/list") is None


def test_fetch_subscription_and_gather_sources_merge_custom_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from unittest.mock import MagicMock

    from proxy_probe.orchestrator import fetch_subscription
    from proxy_probe.parsers import SUBSCRIPTION_USER_AGENT

    seen_calls: list[dict[str, object]] = []

    def fake_get(url: str, **kwargs: object) -> MagicMock:
        seen_calls.append({"url": url, **kwargs})
        resp = MagicMock()
        resp.status_code = 200
        resp.content = b"vless://u@3.3.3.3:443?security=tls&sni=example.com#HwidNode"
        return resp

    monkeypatch.setattr("proxy_probe.orchestrator.cffi_requests.get", fake_get)
    fetch_subscription(
        "https://sub.example.com/custom",
        headers=(("X-HWID", "dev-123"), ("user-agent", "Custom/2.0")),
    )
    (first_call,) = seen_calls
    assert first_call["headers"] == {
        "Accept": "*/*",
        "X-HWID": "dev-123",
        "user-agent": "Custom/2.0",
    }

    seen_calls.clear()
    monkeypatch.setattr("proxy_probe.orchestrator.read_profiles_for_group", lambda _gid, _gname="": [])
    groups = [
        ThroneGroup(
            id=7,
            name="HWIDSub",
            url="https://sub.example.com/hwid",
            headers=(("X-HWID", "abc-999"),),
        )
    ]
    gathered = gather_sources(groups, selected={7}, no_fetch=False)
    (second_call,) = seen_calls
    assert second_call["headers"] == {
        "User-Agent": SUBSCRIPTION_USER_AGENT,
        "Accept": "*/*",
        "X-HWID": "abc-999",
    }
    (srv,) = gathered.servers
    assert srv.server == "3.3.3.3"
    assert srv.name == "HwidNode"
