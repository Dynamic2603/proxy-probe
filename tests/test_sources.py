from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from pathlib import Path

from proxy_probe.cache import ResultCache
from proxy_probe.models import (
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    STATE_ACTIVE,
    STATE_DEAD,
    STATE_DEGRADED,
    Visibility,
)
from proxy_probe.sources import (
    POOL_GROUP_ID,
    WARP_GROUP_ID,
    build_cli_url_groups,
    default_subs_path,
    extract_pool_servers,
    load_subscriptions_file,
    load_warp_source_servers,
    parse_subscriptions_config,
)


def test_parse_subscriptions_config_valid_and_disabled() -> None:
    payload = {
        "subscriptions": [
            {
                "id": 101,
                "name": "Alpha",
                "url": "https://example.com/sub1",
                "visibility": "private",
                "enabled": True,
            },
            {"name": "Beta", "url": "http://example.org/sub2", "visibility": "public"},
            {
                "id": 102,
                "name": "Disabled",
                "url": "https://example.com/off",
                "visibility": "public",
                "enabled": False,
            },
            {"name": "LocalFile", "url": "file:///opt/proxy-probe/local.txt", "visibility": "private"},
        ]
    }
    cfg = parse_subscriptions_config(json.dumps(payload))
    assert len(cfg.subscriptions) == 4
    active = cfg.active_groups()
    assert [g.name for g in active] == ["Alpha", "Beta", "LocalFile"]
    first_g, second_g, third_g = active
    assert first_g.id == 101 and first_g.visibility == Visibility.PRIVATE
    assert second_g.id == 10001 and second_g.visibility == Visibility.PUBLIC
    assert third_g.id == 10002 and third_g.visibility == Visibility.PRIVATE


@pytest.mark.parametrize(
    ("raw_text", "err_pattern"),
    [
        ("{bad json", "Некорректный JSON"),
        ("[]", "JSON-объектом"),
        ('{"subscriptions": "not-list"}', "списком"),
        ('{"subscriptions": ["bad-item"]}', "ожидается JSON-объект"),
        ('{"subscriptions": [{"name": "NoUrl"}]}', "отсутствует 'url'"),
        ('{"subscriptions": [{"url": "ftp://example.com/secret-token"}]}', "недопустимая схема"),
        ('{"subscriptions": [{"url": "https://"}]}', "отсутствует хост"),
        ('{"subscriptions": [{"id": -1, "url": "https://example.com/a"}]}', "положительным целым"),
        ('{"subscriptions": [{"id": true, "url": "https://example.com/a"}]}', "положительным целым"),
        (
            (
                '{"subscriptions": [{"id": 5, "url": "https://a.test/1", "visibility": "private"}, '
                '{"id": 5, "url": "https://a.test/2", "visibility": "public"}]}'
            ),
            "дублирующийся id=5",
        ),
        ('{"subscriptions": [{"url": "https://a.test/1", "enabled": "yes"}]}', "булевым"),
        ('{"subscriptions": [{"name": "NoVis", "url": "https://a.test/1"}]}', "обязательное поле 'visibility'"),
        (
            '{"subscriptions": [{"name": "BadVis", "url": "https://a.test/1", "visibility": "internal"}]}',
            "недопустимое значение 'visibility'",
        ),
    ],
)
def test_parse_subscriptions_config_rejects_invalid(raw_text: str, err_pattern: str) -> None:
    with pytest.raises(ValueError, match=err_pattern) as exc_info:
        parse_subscriptions_config(raw_text)
    assert "secret-token" not in str(exc_info.value)


def test_load_subscriptions_file_bom_and_missing(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(FileNotFoundError, match="не найден"):
        load_subscriptions_file(missing)

    sub_file = tmp_path / "subs.json"
    sub_file.write_bytes(
        b"\xef\xbb\xbf"
        + json.dumps(
            {"subscriptions": [{"name": "TestSub", "url": "https://example.com/s", "visibility": "public"}]}
        ).encode()
    )
    cfg = load_subscriptions_file(sub_file)
    (only_group,) = cfg.active_groups()
    assert only_group.name == "TestSub"
    assert only_group.visibility == Visibility.PUBLIC


def test_default_subs_path_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom = tmp_path / "custom_subs.json"
    monkeypatch.setenv("PROXY_PROBE_SUBS_FILE", str(custom))
    assert default_subs_path() == custom.resolve()
    explicit = tmp_path / "explicit.json"
    assert default_subs_path(explicit) == explicit.resolve()


def test_build_cli_url_groups_sanitizes_tokens() -> None:
    groups = build_cli_url_groups(
        [
            "https://sub.example.net/api/v1/client/subscribe?token=top_secret_abc",
            "   ",
            "file:///opt/proxy-probe/extra.txt",
        ]
    )
    assert len(groups) == 2
    first_g, second_g = groups
    assert first_g.name == "CLI #1 (sub.example.net)"
    assert first_g.visibility == Visibility.PRIVATE
    assert "top_secret_abc" not in first_g.name
    assert "top_secret_abc" in first_g.url
    assert second_g.name == "CLI #2 (extra.txt)"

    public_groups = build_cli_url_groups(["https://public.example.com/list.txt"], visibility=Visibility.PUBLIC)
    (only_pub,) = public_groups
    assert only_pub.visibility == Visibility.PUBLIC


def test_extract_pool_servers_filters_lifecycle_and_security(tmp_path: Path) -> None:
    cache = ResultCache(path=tmp_path / "results.json")
    valid_tls = {
        "type": "vless",
        "server": "198.51.100.1",
        "server_port": 443,
        "uuid": "00000000-0000-0000-0000-000000000001",
        "tls": {"enabled": True, "server_name": "example.com"},
    }
    degraded_tls = {
        "type": "vless",
        "server": "198.51.100.2",
        "server_port": 443,
        "uuid": "00000000-0000-0000-0000-000000000002",
        "tls": {"enabled": True, "server_name": "example.com"},
    }
    alive_tls = {
        "type": "vless",
        "server": "198.51.100.3",
        "server_port": 8443,
        "uuid": "00000000-0000-0000-0000-000000000003",
        "tls": {"enabled": True, "server_name": "example.com"},
    }
    blocked_tls = {
        "type": "vless",
        "server": "198.51.100.4",
        "server_port": 443,
        "uuid": "00000000-0000-0000-0000-000000000004",
        "tls": {"enabled": True, "server_name": "example.com"},
    }
    dead_tls = {
        "type": "vless",
        "server": "198.51.100.5",
        "server_port": 443,
        "uuid": "00000000-0000-0000-0000-000000000005",
        "tls": {"enabled": True, "server_name": "example.com"},
    }
    insecure_ss = {
        "type": "shadowsocks",
        "server": "198.51.100.6",
        "server_port": 8388,
        "method": "rc4-md5",
        "password": "dummy-password",  # pragma: allowlist secret
    }

    cache.entries = {
        "ok_active": {
            "checked": "2026-12-01T10:00:00",
            "result": RESULT_OK,
            "state": STATE_ACTIVE,
            "engine": "sing-box",
            "import_obj": valid_tls,
            "score": 85,
        },
        "alive_active": {
            "checked": "2026-12-01T10:00:00",
            "result": RESULT_ALIVE,
            "state": STATE_ACTIVE,
            "engine": "sing-box",
            "import_obj": alive_tls,
            "score": 70,
            "visibilities": ["public"],
        },
        "dead_degraded": {
            "checked": "2026-12-01T10:00:00",
            "result": RESULT_DEAD,
            "state": STATE_DEGRADED,
            "consecutive_fails": 1,
            "ok_count": 2,
            "engine": "sing-box",
            "import_obj": degraded_tls,
            "score": 40,
        },
        "agy_block": {
            "checked": "2026-12-01T10:00:00",
            "result": RESULT_BLOCK,
            "state": STATE_DEAD,
            "engine": "sing-box",
            "import_obj": blocked_tls,
        },
        "final_dead": {
            "checked": "2026-12-01T10:00:00",
            "result": RESULT_DEAD,
            "state": STATE_DEAD,
            "engine": "sing-box",
            "import_obj": dead_tls,
        },
        "insecure_ok": {
            "checked": "2026-12-01T10:00:00",
            "result": RESULT_OK,
            "state": STATE_ACTIVE,
            "engine": "sing-box",
            "import_obj": insecure_ss,
        },
    }

    pool = extract_pool_servers(cache)
    assert {s.server for s in pool} == {"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"}
    assert all(s.group_id == POOL_GROUP_ID for s in pool)
    assert all(s.source == "cache" for s in pool)
    assert all(s.result == "" for s in pool)
    assert all(s.from_cache is False for s in pool)
    by_ip = {s.server: s for s in pool}
    assert by_ip["198.51.100.1"].visibilities == (Visibility.PRIVATE,)
    assert by_ip["198.51.100.3"].visibilities == (Visibility.PUBLIC,)


def test_load_warp_source_servers_validation_and_warnings(tmp_path: Path) -> None:
    missing = load_warp_source_servers(tmp_path / "warp-awg.txt")
    assert missing.servers == []
    assert missing.warnings == []

    warp_file = tmp_path / "warp-awg.txt"
    valid_wg = {
        "type": "wireguard",
        "tag": "WARP-AWG-1",
        "address": ["172.16.0.2/32"],
        "private_key": "SYNTHETIC_WG_PRIV_KEY_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",  # pragma: allowlist secret
        "peers": [
            {
                "address": "162.159.192.10",
                "port": 2408,
                "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",  # pragma: allowlist secret
            }
        ],
    }
    broken_wg = {
        "type": "wireguard",
        "tag": "BROKEN",
        "address": [],
        "private_key": "",
        "peers": [],
    }
    non_wg = {
        "type": "vless",
        "tag": "IGNORED",
        "server": "1.2.3.4",
        "server_port": 443,
    }
    warp_file.write_text(
        json.dumps([valid_wg, broken_wg, non_wg]) + "\n{broken json line\n",
        encoding="utf-8",
    )

    loaded = load_warp_source_servers(warp_file)
    (only_warp,) = loaded.servers
    assert only_warp.group_id == WARP_GROUP_ID
    assert only_warp.server == "162.159.192.10"
    assert only_warp.server_port == 2408
    assert only_warp.name == "WARP-AWG-1"
    assert len(loaded.warnings) == 1
    assert "некорректный JSON" in loaded.warnings[0]


def test_parse_subscriptions_config_headers_and_validation_errors() -> None:
    payload = {
        "subscriptions": [
            {
                "id": 201,
                "name": "WithHeaders",
                "url": "https://example.com/sub",
                "visibility": "private",
                "headers": {
                    "X-HWID": "device-id-123",
                    "User-Agent": "CustomClient/1.0",
                },
            }
        ]
    }
    cfg = parse_subscriptions_config(json.dumps(payload))
    (sub,) = cfg.subscriptions
    assert sub.headers == (("X-HWID", "device-id-123"), ("User-Agent", "CustomClient/1.0"))
    (group,) = cfg.active_groups()
    assert group.headers == sub.headers

    invalid_cases = [
        ({"url": "https://example.com/a", "visibility": "private", "headers": ["bad"]}, "JSON-объектом"),
        ({"url": "https://example.com/a", "visibility": "private", "headers": {"  ": "x"}}, "непустой строкой"),
        ({"url": "https://example.com/a", "visibility": "private", "headers": {"X-Test": 123}}, "быть строкой"),
        (
            {"url": "https://example.com/a", "visibility": "private", "headers": {"X-HWID": "secret-hwid\nEvil"}},
            "перевод строки",
        ),
    ]
    for bad_item, err_pat in invalid_cases:
        with pytest.raises(ValueError, match=err_pat) as exc_info:
            parse_subscriptions_config(json.dumps({"subscriptions": [bad_item]}))
        assert "secret-hwid" not in str(exc_info.value)
