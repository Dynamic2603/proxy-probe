from __future__ import annotations

import datetime as _dt
import json
from typing import TYPE_CHECKING

from proxy_probe.cache import ResultCache

if TYPE_CHECKING:
    from pathlib import Path
from proxy_probe.models import (
    ALIVE_CHAIN_FILENAME,
    ALIVE_DIRECT_FILENAME,
    OK_CHAIN_FILENAME,
    OK_DIRECT_FILENAME,
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    Server,
)
from proxy_probe.reporter import (
    deduplicate_by_endpoint,
    write_import_file,
    write_split_import_files,
)


def test_write_import_file_from_cache(tmp_path: Path) -> None:
    import_file = tmp_path / "proxy-ok.txt"
    cache_file = tmp_path / "results.json"
    cache = ResultCache(path=cache_file, ttl_map={RESULT_OK: 0, RESULT_DEAD: 0})
    now = _dt.datetime.now(_dt.UTC).replace(tzinfo=None)

    # 1. sing-box OK
    cache.put(
        "1.1.1.1:443",
        {
            "checked": now.isoformat(),
            "result": RESULT_OK,
            "engine": "sing-box",
            "import_obj": {"type": "vless", "server": "1.1.1.1", "server_port": 443},
        },
        now=now,
    )
    # 2. xray OK
    cache.put(
        "2.2.2.2:443",
        {
            "checked": now.isoformat(),
            "result": RESULT_OK,
            "engine": "xray",
            "import_obj": {"protocol": "vless", "settings": {}},
        },
        now=now,
    )
    # 3. DEAD (не должен попасть в import file)
    cache.put(
        "3.3.3.3:443",
        {
            "checked": now.isoformat(),
            "result": RESULT_DEAD,
            "engine": "sing-box",
            "import_obj": {"type": "vless"},
        },
        now=now,
    )

    counts = write_import_file(cache, import_file)
    assert counts.singbox == 1
    assert counts.xray == 1
    assert import_file.is_file()

    lines = import_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    sb_list = json.loads(lines[0])
    xr_list = json.loads(lines[1])
    assert isinstance(sb_list, list) and sb_list[0]["server"] == "1.1.1.1"
    assert isinstance(xr_list, list) and xr_list[0]["protocol"] == "vless"

    # Проверка создания бэкапа при перезаписи
    write_import_file(cache, import_file)
    bak_file = import_file.with_suffix(".txt.bak")
    assert bak_file.is_file()
    assert not import_file.with_suffix(".tmp").exists()


def test_write_import_file_fallback(tmp_path: Path) -> None:
    import_file = tmp_path / "fallback-ok.txt"
    s_ok = Server(
        group_id=1,
        group_name="Group1",
        name="s_ok",
        engine="sing-box",
        server="1.1.1.1",
        server_port=443,
        import_obj={"type": "shadowsocks", "server": "1.1.1.1", "server_port": 443},
        source="fresh",
        result=RESULT_OK,
    )
    s_block = Server(
        group_id=1,
        group_name="Group1",
        name="s_block",
        engine="sing-box",
        server="2.2.2.2",
        server_port=443,
        import_obj={"type": "shadowsocks", "server": "2.2.2.2", "server_port": 443},
        source="fresh",
        result=RESULT_BLOCK,
    )

    counts = write_import_file(None, import_file, fallback_servers=[s_ok, s_block])
    assert counts.singbox == 1
    assert counts.xray == 0
    content = import_file.read_text(encoding="utf-8").strip()
    data = json.loads(content)
    assert len(data) == 1
    assert data[0]["type"] == "shadowsocks"


def test_write_import_file_scoring_and_degraded_retention(tmp_path: Path) -> None:
    from proxy_probe.models import STATE_ACTIVE, STATE_DEAD, STATE_DEGRADED

    import_file = tmp_path / "test-ranked-ok.txt"
    s_top = Server(
        group_id=1,
        group_name="Group1",
        name="s_top",
        engine="sing-box",
        server="1.1.1.1",
        server_port=443,
        import_obj={"type": "vless", "server": "1.1.1.1", "server_port": 443},
        source="fresh",
        result=RESULT_OK,
        score=95,
        state=STATE_ACTIVE,
        latency_ms=100,
    )
    s_mid = Server(
        group_id=1,
        group_name="Group1",
        name="s_mid",
        engine="sing-box",
        server="2.2.2.2",
        server_port=443,
        import_obj={"type": "vless", "server": "2.2.2.2", "server_port": 443},
        source="fresh",
        result=RESULT_OK,
        score=70,
        state=STATE_ACTIVE,
        latency_ms=80,
    )
    s_degraded = Server(
        group_id=1,
        group_name="Group1",
        name="s_degraded",
        engine="sing-box",
        server="3.3.3.3",
        server_port=443,
        import_obj={"type": "vless", "server": "3.3.3.3", "server_port": 443},
        source="fresh",
        result=RESULT_DEAD,
        score=40,
        state=STATE_DEGRADED,
        consecutive_fails=1,
        latency_ms=200,
    )
    s_dead = Server(
        group_id=1,
        group_name="Group1",
        name="s_dead",
        engine="sing-box",
        server="4.4.4.4",
        server_port=443,
        import_obj={"type": "vless", "server": "4.4.4.4", "server_port": 443},
        source="fresh",
        result=RESULT_DEAD,
        score=0,
        state=STATE_DEAD,
        consecutive_fails=3,
        latency_ms=0,
    )

    counts = write_import_file(None, import_file, fallback_servers=[s_degraded, s_mid, s_top, s_dead])
    assert counts.singbox == 2
    assert counts.xray == 0

    content = import_file.read_text(encoding="utf-8").strip()
    data = json.loads(content)
    assert len(data) == 2
    first_srv, second_srv = data
    assert first_srv["server"] == "1.1.1.1"
    assert second_srv["server"] == "2.2.2.2"


def test_write_import_file_never_exports_agy_block(tmp_path: Path) -> None:
    from proxy_probe.models import RESULT_BLOCK, STATE_DEGRADED

    import_file = tmp_path / "test-block.txt"
    s_block = Server(
        group_id=1,
        group_name="Group1",
        name="s_block",
        engine="sing-box",
        server="5.5.5.5",
        server_port=443,
        import_obj={"type": "vless", "server": "5.5.5.5", "server_port": 443},
        source="fresh",
        result=RESULT_BLOCK,
        score=25,
        state=STATE_DEGRADED,  # Даже если бы старая запись имела DEGRADED
        consecutive_fails=1,
        latency_ms=200,
    )
    counts = write_import_file(None, import_file, fallback_servers=[s_block])
    assert counts.singbox == 0
    assert counts.xray == 0

    alive_counts = write_import_file(None, import_file, fallback_servers=[s_block], alive_only=True)
    assert alive_counts.singbox == 1


def test_deduplicate_by_endpoint_fingerprints() -> None:
    from proxy_probe.models import STATE_ACTIVE

    def make_server(fp: str, idx: int) -> Server:
        return Server(
            group_id=1,
            group_name="G1",
            name=f"s_{fp}",
            engine="sing-box",
            server="novonl.subv.ru",
            server_port=443,
            import_obj={
                "type": "vless",
                "server": "novonl.subv.ru",
                "server_port": 443,
                "uuid": "test-uuid",
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": "golos.mail.ru",
                    "utls": {"enabled": True, "fingerprint": fp},
                    "reality": {"enabled": True, "public_key": "test-pk"},
                },
            },
            source="fresh",
            index=idx,
            result=RESULT_OK,
            score=70,
            state=STATE_ACTIVE,
            latency_ms=80,
        )

    s_qq = make_server("qq", 1)
    s_firefox = make_server("firefox", 2)
    s_chrome = make_server("chrome", 3)

    # Подаем в разном порядке, Chrome должен победить по весу отпечатка
    res1 = deduplicate_by_endpoint([s_qq, s_firefox, s_chrome])
    assert len(res1) == 1
    assert res1[0].fingerprint == "chrome"

    res2 = deduplicate_by_endpoint([s_chrome, s_qq, s_firefox])
    assert len(res2) == 1
    assert res2[0].fingerprint == "chrome"


def test_deduplicate_quality_overrides_fingerprint() -> None:
    from proxy_probe.models import STATE_ACTIVE

    # Firefox со скором 95 и меньшей задержкой должен победить Chrome со скором 70
    s_firefox = Server(
        group_id=1,
        group_name="G1",
        name="s_firefox",
        engine="sing-box",
        server="novonl.subv.ru",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "novonl.subv.ru",
            "server_port": 443,
            "uuid": "test-uuid",
            "tls": {"enabled": True, "utls": {"fingerprint": "firefox"}},
        },
        source="fresh",
        index=1,
        result=RESULT_OK,
        score=95,
        state=STATE_ACTIVE,
        latency_ms=60,
    )
    s_chrome = Server(
        group_id=1,
        group_name="G1",
        name="s_chrome",
        engine="sing-box",
        server="novonl.subv.ru",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "novonl.subv.ru",
            "server_port": 443,
            "uuid": "test-uuid",
            "tls": {"enabled": True, "utls": {"fingerprint": "chrome"}},
        },
        source="fresh",
        index=2,
        result=RESULT_OK,
        score=70,
        state=STATE_ACTIVE,
        latency_ms=150,
    )

    res = deduplicate_by_endpoint([s_chrome, s_firefox])
    assert len(res) == 1
    assert res[0].fingerprint == "firefox"
    assert res[0].score == 95


def test_deduplicate_active_overrides_degraded() -> None:
    from proxy_probe.models import STATE_ACTIVE, STATE_DEGRADED

    # Узел ACTIVE с отпечатком qq должен победить узел DEGRADED с chrome
    s_chrome_deg = Server(
        group_id=1,
        group_name="G1",
        name="s_chrome",
        engine="sing-box",
        server="novonl.subv.ru",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "novonl.subv.ru",
            "server_port": 443,
            "uuid": "test-uuid",
            "tls": {"enabled": True, "utls": {"fingerprint": "chrome"}},
        },
        source="fresh",
        index=1,
        result=RESULT_DEAD,
        score=40,
        state=STATE_DEGRADED,
        consecutive_fails=1,
        latency_ms=100,
    )
    s_qq_active = Server(
        group_id=1,
        group_name="G1",
        name="s_qq",
        engine="sing-box",
        server="novonl.subv.ru",
        server_port=443,
        import_obj={
            "type": "vless",
            "server": "novonl.subv.ru",
            "server_port": 443,
            "uuid": "test-uuid",
            "tls": {"enabled": True, "utls": {"fingerprint": "qq"}},
        },
        source="fresh",
        index=2,
        result=RESULT_OK,
        score=70,
        state=STATE_ACTIVE,
        latency_ms=80,
    )

    res = deduplicate_by_endpoint([s_chrome_deg, s_qq_active])
    assert len(res) == 1
    assert res[0].fingerprint == "qq"
    assert res[0].state == STATE_ACTIVE


def test_distinct_ports_not_deduplicated() -> None:
    from proxy_probe.models import STATE_ACTIVE

    # Узлы на одном хосте, но разных портах — это разные службы, они не должны удаляться
    s_p1 = Server(
        group_id=1,
        group_name="G1",
        name="s_5443",
        engine="sing-box",
        server="84.252.100.138",
        server_port=5443,
        import_obj={"type": "hysteria2", "server": "84.252.100.138", "server_port": 5443},
        source="fresh",
        index=1,
        result=RESULT_OK,
        score=70,
        state=STATE_ACTIVE,
        latency_ms=75,
    )
    s_p2 = Server(
        group_id=1,
        group_name="G1",
        name="s_2443",
        engine="sing-box",
        server="84.252.100.138",
        server_port=2443,
        import_obj={"type": "hysteria2", "server": "84.252.100.138", "server_port": 2443},
        source="fresh",
        index=2,
        result=RESULT_OK,
        score=70,
        state=STATE_ACTIVE,
        latency_ms=80,
    )

    res = deduplicate_by_endpoint([s_p1, s_p2])
    assert len(res) == 2
    ports = {s.server_port for s in res}
    assert ports == {5443, 2443}


def test_write_import_file_fingerprint_deduplication(tmp_path: Path) -> None:
    from proxy_probe.models import STATE_ACTIVE

    import_file = tmp_path / "dedup-ok.txt"

    def make_s(fp: str, idx: int) -> Server:
        return Server(
            group_id=1,
            group_name="G1",
            name=f"s_{fp}",
            engine="sing-box",
            server="novonl.subv.ru",
            server_port=443,
            import_obj={
                "type": "vless",
                "server": "novonl.subv.ru",
                "server_port": 443,
                "uuid": "test-uuid",
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": "golos.mail.ru",
                    "utls": {"enabled": True, "fingerprint": fp},
                    "reality": {"enabled": True, "public_key": "test-pk"},
                },
            },
            source="fresh",
            index=idx,
            result=RESULT_OK,
            score=70,
            state=STATE_ACTIVE,
            latency_ms=85,
        )

    s1 = make_s("qq", 1)
    s2 = make_s("firefox", 2)
    s3 = make_s("chrome", 3)

    counts = write_import_file(None, import_file, fallback_servers=[s1, s2, s3])
    assert counts.singbox == 1
    assert counts.xray == 0

    content = import_file.read_text(encoding="utf-8").strip()
    data = json.loads(content)
    assert len(data) == 1
    assert data[0]["tls"]["utls"]["fingerprint"] == "chrome"
    assert "fp: chrome" in data[0]["tag"]


def test_write_split_import_files_separates_direct_and_chain(tmp_path: Path) -> None:
    s_ok_direct = Server(
        1,
        "G",
        "ok-d",
        "sing-box",
        "1.1.1.1",
        443,
        {"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh",
        index=1,
        result=RESULT_OK,
        via_chain=False,
    )
    # Тот же эндпоинт через цепочку не должен дублироваться в -chain, если direct жив
    s_ok_dup_chain = Server(
        1,
        "G",
        "ok-dup",
        "sing-box",
        "1.1.1.1",
        443,
        {"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh",
        index=2,
        result=RESULT_OK,
        via_chain=True,
    )
    s_ok_chain = Server(
        1,
        "G",
        "ok-c",
        "sing-box",
        "2.2.2.2",
        443,
        {"type": "vless", "server": "2.2.2.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh",
        index=3,
        result=RESULT_OK,
        via_chain=True,
    )
    s_alive_chain = Server(
        1,
        "G",
        "al-c",
        "sing-box",
        "3.3.3.3",
        443,
        {"type": "vless", "server": "3.3.3.3", "server_port": 443, "uuid": "u3", "tls": {"enabled": True}},
        "fresh",
        index=4,
        result=RESULT_ALIVE,
        via_chain=True,
    )

    res = write_split_import_files(
        None,
        tmp_path,
        fallback_servers=[s_ok_direct, s_ok_dup_chain, s_ok_chain, s_alive_chain],
    )
    assert res.ok_direct.total == 1
    assert res.ok_chain.total == 1
    assert res.alive_direct.total == 1
    assert res.alive_chain.total == 2

    s_ok_direct.score = 75
    s_ok_chain.score = 80
    s_warp = Server(
        -3,
        "WARP",
        "w1",
        "sing-box",
        "162.159.192.1",
        2408,
        {
            "type": "wireguard",
            "address": ["172.16.0.2/32"],
            "private_key": "SYNTHETIC_WG_PRIV_KEY_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",  # pragma: allowlist secret
            "peers": [{"address": "162.159.192.1", "port": 2408, "public_key": "pub="}],
        },
        "fresh",
        index=5,
        result=RESULT_OK,
        via_chain=False,
    )
    res = write_split_import_files(
        None,
        tmp_path,
        fallback_servers=[s_ok_direct, s_ok_dup_chain, s_ok_chain, s_alive_chain, s_warp],
    )
    assert res.ok_direct.total == 2
    assert res.ok_chain.total == 1
    assert res.alive_direct.total == 2
    assert res.alive_chain.total == 2

    ok_d_data = json.loads((tmp_path / OK_DIRECT_FILENAME).read_text("utf-8"))
    ok_c_data = json.loads((tmp_path / OK_CHAIN_FILENAME).read_text("utf-8"))
    al_d_data = json.loads((tmp_path / ALIVE_DIRECT_FILENAME).read_text("utf-8"))
    al_c_data = json.loads((tmp_path / ALIVE_CHAIN_FILENAME).read_text("utf-8"))
    assert ok_d_data[0]["server"] == "1.1.1.1"
    assert ok_d_data[0]["tag"].startswith("[75] ")
    assert [x["server"] for x in ok_c_data] == ["2.2.2.2"]
    assert ok_c_data[0]["tag"].startswith("[80] ")
    assert "[chain]" not in ok_c_data[0]["tag"]
    assert all(not str(x.get("tag", "")).startswith("[") for x in al_d_data)
    assert {x["server"] for x in al_c_data} == {"2.2.2.2", "3.3.3.3"}
    assert all(not str(x.get("tag", "")).startswith("[") for x in al_c_data)

    # Проверка создания валидного [] при 0 узлах
    empty_dir = tmp_path / "empty"
    res_empty = write_split_import_files(None, empty_dir, fallback_servers=[])
    assert res_empty.ok_total.total == 0
    assert (empty_dir / OK_CHAIN_FILENAME).read_text("utf-8").strip() == "[]"


def test_write_scoped_split_import_files_isolates_private_and_public(tmp_path: Path) -> None:
    from proxy_probe.models import Visibility
    from proxy_probe.reporter import write_scoped_split_import_files

    s_priv = Server(
        1,
        "Priv",
        "priv",
        "sing-box",
        "10.0.0.1",
        443,
        {"type": "vless", "server": "10.0.0.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh",
        index=1,
        result=RESULT_OK,
        score=75,
        visibilities=(Visibility.PRIVATE,),
    )
    s_pub = Server(
        2,
        "Pub",
        "pub",
        "sing-box",
        "10.0.0.2",
        443,
        {"type": "vless", "server": "10.0.0.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh",
        index=2,
        result=RESULT_OK,
        score=95,
        web_status="captcha",
        via_chain=True,
        visibilities=(Visibility.PUBLIC,),
    )
    s_shared = Server(
        3,
        "Shared",
        "shared",
        "sing-box",
        "10.0.0.3",
        443,
        {"type": "vless", "server": "10.0.0.3", "server_port": 443, "uuid": "u3", "tls": {"enabled": True}},
        "fresh",
        index=3,
        result=RESULT_ALIVE,
        visibilities=(Visibility.PRIVATE, Visibility.PUBLIC),
    )

    scoped = write_scoped_split_import_files(
        None,
        tmp_path,
        fallback_servers=[s_priv, s_pub, s_shared],
    )
    assert scoped.private.ok_direct.total == 1
    assert scoped.private.ok_chain.total == 0
    assert scoped.private.alive_direct.total == 2
    assert scoped.public.ok_direct.total == 0
    assert scoped.public.ok_chain.total == 1
    assert scoped.public.alive_direct.total == 1
    assert scoped.public.alive_chain.total == 1

    priv_ok = json.loads((tmp_path / "private" / OK_DIRECT_FILENAME).read_text("utf-8"))
    priv_alive = json.loads((tmp_path / "private" / ALIVE_DIRECT_FILENAME).read_text("utf-8"))
    pub_ok = json.loads((tmp_path / "public" / OK_CHAIN_FILENAME).read_text("utf-8"))
    pub_alive = json.loads((tmp_path / "public" / ALIVE_DIRECT_FILENAME).read_text("utf-8"))
    assert [x["server"] for x in priv_ok] == ["10.0.0.1"]
    assert priv_ok[0]["tag"].startswith("[🔒] [75] ")
    assert all(x["tag"].startswith("[🔒] ") for x in priv_alive)
    assert [x["server"] for x in pub_ok] == ["10.0.0.2"]
    assert "[95⭐]" not in pub_ok[0]["tag"]
    assert "[captcha]" not in pub_ok[0]["tag"]
    assert "[🔒]" not in pub_ok[0]["tag"]
    assert "[🔒]" not in pub_alive[0]["tag"]
    assert (tmp_path / "private" / OK_CHAIN_FILENAME).read_text("utf-8").strip() == "[]"
    assert (tmp_path / "public" / OK_DIRECT_FILENAME).read_text("utf-8").strip() == "[]"


def test_write_scoped_split_import_files_private_include_public_prioritizes_private(
    tmp_path: Path,
) -> None:
    from proxy_probe.models import Visibility
    from proxy_probe.reporter import write_scoped_split_import_files

    s_priv_slow = Server(
        1,
        "Priv",
        "priv-slow",
        "sing-box",
        "10.0.0.1",
        443,
        {"type": "vless", "server": "10.0.0.1", "server_port": 443, "uuid": "u1", "tls": {"enabled": True}},
        "fresh",
        index=1,
        result=RESULT_OK,
        score=70,
        latency_ms=300,
        visibilities=(Visibility.PRIVATE,),
    )
    s_pub_fast = Server(
        2,
        "Pub",
        "pub-fast",
        "sing-box",
        "10.0.0.2",
        443,
        {"type": "vless", "server": "10.0.0.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh",
        index=2,
        result=RESULT_OK,
        score=95,
        latency_ms=40,
        visibilities=(Visibility.PUBLIC,),
    )
    s_priv_alive = Server(
        3,
        "Priv",
        "priv-alive",
        "sing-box",
        "10.0.0.3",
        443,
        {"type": "vless", "server": "10.0.0.3", "server_port": 443, "uuid": "u3", "tls": {"enabled": True}},
        "fresh",
        index=3,
        result=RESULT_ALIVE,
        latency_ms=400,
        visibilities=(Visibility.PRIVATE,),
    )
    s_pub_alive = Server(
        4,
        "Pub",
        "pub-alive",
        "sing-box",
        "10.0.0.4",
        443,
        {"type": "vless", "server": "10.0.0.4", "server_port": 443, "uuid": "u4", "tls": {"enabled": True}},
        "fresh",
        index=4,
        result=RESULT_ALIVE,
        latency_ms=30,
        visibilities=(Visibility.PUBLIC,),
    )

    scoped = write_scoped_split_import_files(
        None,
        tmp_path,
        fallback_servers=[s_pub_fast, s_priv_slow, s_pub_alive, s_priv_alive],
        private_include_public=True,
    )
    assert scoped.private.ok_direct.total == 2
    assert scoped.private.alive_direct.total == 4
    assert scoped.public.ok_direct.total == 1
    assert scoped.public.alive_direct.total == 2

    priv_ok = json.loads((tmp_path / "private" / OK_DIRECT_FILENAME).read_text("utf-8"))
    priv_alive = json.loads((tmp_path / "private" / ALIVE_DIRECT_FILENAME).read_text("utf-8"))
    pub_ok = json.loads((tmp_path / "public" / OK_DIRECT_FILENAME).read_text("utf-8"))

    assert [x["server"] for x in priv_ok] == ["10.0.0.1", "10.0.0.2"]
    assert priv_ok[0]["tag"].startswith("[🔒] [70] ")
    assert priv_ok[1]["tag"].startswith("[95⭐] ")
    assert [x["server"] for x in priv_alive] == ["10.0.0.1", "10.0.0.3", "10.0.0.2", "10.0.0.4"]
    assert priv_alive[0]["tag"].startswith("[🔒] ")
    assert priv_alive[1]["tag"].startswith("[🔒] ")
    assert not priv_alive[2]["tag"].startswith("[🔒]")
    assert [x["server"] for x in pub_ok] == ["10.0.0.2"]
    assert not pub_ok[0]["tag"].startswith("[")


def test_write_split_import_files_preserve_non_empty(tmp_path: Path) -> None:
    s_ok_chain = Server(
        1,
        "G",
        "ok-c",
        "sing-box",
        "2.2.2.2",
        443,
        {"type": "vless", "server": "2.2.2.2", "server_port": 443, "uuid": "u2", "tls": {"enabled": True}},
        "fresh",
        index=1,
        result=RESULT_OK,
        via_chain=True,
    )
    write_split_import_files(None, tmp_path, fallback_servers=[s_ok_chain])
    ok_chain_path = tmp_path / OK_CHAIN_FILENAME
    ok_direct_path = tmp_path / OK_DIRECT_FILENAME
    assert json.loads(ok_chain_path.read_text("utf-8"))[0]["server"] == "2.2.2.2"
    assert ok_direct_path.read_text("utf-8").strip() == "[]"

    write_split_import_files(None, tmp_path, fallback_servers=[], preserve_non_empty=True)
    assert json.loads(ok_chain_path.read_text("utf-8"))[0]["server"] == "2.2.2.2"
    assert ok_direct_path.read_text("utf-8").strip() == "[]"

    write_split_import_files(None, tmp_path, fallback_servers=[], preserve_non_empty=False)
    assert ok_chain_path.read_text("utf-8").strip() == "[]"
