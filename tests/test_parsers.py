from __future__ import annotations

from proxy_probe.parsers import (
    _parse_uri,
    decode_body,
    extract_host_port,
    extract_tag,
    link_to_outbound,
    parse_subscription,
    split_blocks,
)


def test_extract_host_port() -> None:
    obj1 = {"server": "example.com", "server_port": 443}
    hp1 = extract_host_port(obj1)
    assert (hp1.host, hp1.port) == ("example.com", 443)

    obj2 = {"settings": {"address": "1.2.3.4", "port": 8080}}
    hp2 = extract_host_port(obj2)
    assert (hp2.host, hp2.port) == ("1.2.3.4", 8080)


def test_extract_tag() -> None:
    obj = {"tag": "test-server"}
    assert extract_tag(obj) == "test-server"


def test_link_to_outbound_vless() -> None:
    link = "vless://uuid-123@example.com:443?security=reality&pbk=key123&fp=firefox#MyServer"
    res = link_to_outbound(link)
    eng, obj = res.engine, res.outbound
    assert eng == "xray"
    assert obj["protocol"] == "vless"
    assert obj["settings"]["address"] == "example.com"
    assert obj["settings"]["port"] == 443
    assert obj["settings"]["id"] == "uuid-123"
    assert obj["tag"] == "MyServer"
    assert obj["streamSettings"]["security"] == "reality"
    assert obj["streamSettings"]["realitySettings"]["password"] == "key123"  # pragma: allowlist secret
    assert obj["streamSettings"]["realitySettings"]["fingerprint"] == "firefox"

    tls_link = "vless://uuid-456@example.org:443?security=tls&sni=cdn.example.org&fp=chrome#TlsServer"
    tls_res = link_to_outbound(tls_link)
    assert tls_res.engine == "sing-box"
    assert tls_res.outbound["server"] == "example.org"
    assert tls_res.outbound["tls"]["server_name"] == "cdn.example.org"

    ws_reality = (
        "vless://uuid-789@example.net:8443?type=ws&path=/vws&host=edge.net"
        "&security=reality&pbk=key789#WsReality"
    )
    ws_res = link_to_outbound(ws_reality)
    assert ws_res.engine == "xray"
    assert ws_res.outbound["streamSettings"]["network"] == "ws"
    assert ws_res.outbound["streamSettings"]["wsSettings"]["path"] == "/vws"
    assert ws_res.outbound["streamSettings"]["wsSettings"]["headers"]["Host"] == "edge.net"


def test_link_to_outbound_hysteria2() -> None:
    link = "hy2://pass123@example.com:8443?sni=sni.com#HyServer"
    res = link_to_outbound(link)
    eng, obj = res.engine, res.outbound
    assert eng == "sing-box"
    assert obj["type"] == "hysteria2"
    assert obj["server"] == "example.com"
    assert obj["server_port"] == 8443
    assert obj["password"] == "pass123"  # pragma: allowlist secret
    assert obj["tls"]["server_name"] == "sni.com"


def test_split_blocks() -> None:
    text = "vless://a@b:443#s1\n# comment\nvless://c@d:443#s2\n"
    blocks = split_blocks(text)
    assert len(blocks) == 2
    assert "vless://a@b:443#s1" in blocks[0]
    assert "vless://c@d:443#s2" in blocks[1]


def test_decode_body() -> None:
    raw = b"vless://test@host:443#tag\n"
    assert "vless://test@host:443#tag" in decode_body(raw)


def test_link_to_outbound_vmess() -> None:
    import base64
    import json

    payload = {
        "v": "2",
        "ps": "VMessServer",
        "add": "1.2.3.4",
        "port": "443",
        "id": "uuid-vmess",
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.com",
        "path": "/ws",
        "tls": "tls",
        "sni": "sni.example.com",
    }
    b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8")
    link = f"vmess://{b64}"
    res = link_to_outbound(link)
    eng, obj = res.engine, res.outbound
    assert eng == "sing-box"
    assert obj["type"] == "vmess"
    assert obj["server"] == "1.2.3.4"
    assert obj["server_port"] == 443
    assert obj["uuid"] == "uuid-vmess"
    assert obj["tls"]["enabled"] is True
    assert obj["tls"]["server_name"] == "sni.example.com"
    assert obj["transport"]["type"] == "ws"
    assert obj["transport"]["path"] == "/ws"
    assert obj["transport"]["headers"]["Host"] == "cdn.example.com"


def test_parse_shadowsocks_formats() -> None:
    # 1. Base64 с паддингом
    link_b64 = "ss://YWVzLTEyOC1nY206cGFzczEyMw==@1.2.3.4:8388#SS-Padded"
    res1 = link_to_outbound(link_b64)
    eng, obj = res1.engine, res1.outbound
    assert eng == "sing-box"
    assert obj["type"] == "shadowsocks"
    assert obj["method"] == "aes-128-gcm"
    assert obj["password"] == "pass123"  # pragma: allowlist secret
    assert obj["server"] == "1.2.3.4"
    assert obj["server_port"] == 8388

    # 2. Base64 без паддинга
    link_unpadded = "ss://YWVzLTEyOC1nY206cGFzczEyMw@1.2.3.4:8388#SS-Unpadded"
    res2 = link_to_outbound(link_unpadded)
    eng, obj = res2.engine, res2.outbound
    assert eng == "sing-box"
    assert obj["method"] == "aes-128-gcm"
    assert obj["password"] == "pass123"  # pragma: allowlist secret

    # 4. Legacy format: ss://BASE64(method:password@host:port)#tag
    link_legacy = "ss://YmYtY2ZiOnRlc3RAMTkyLjE2OC4xMDAuMTo4ODg4#SS-Legacy"
    res3 = link_to_outbound(link_legacy)
    eng, obj = res3.engine, res3.outbound
    assert eng == "sing-box"
    assert obj["type"] == "shadowsocks"
    assert obj["method"] == "bf-cfb"
    assert obj["password"] == "test"  # pragma: allowlist secret
    assert obj["server"] == "192.168.100.1"
    assert obj["server_port"] == 8888


def test_link_to_outbound_vless_flow_normalization() -> None:
    link = "vless://uuid-1@1.2.3.4:443?security=reality&flow=xtls-rprx-vision-udp443#NormFlow"
    res = link_to_outbound(link)
    assert res.engine == "xray"
    assert res.outbound["settings"]["flow"] == "xtls-rprx-vision"

    tls_link = "vless://uuid-1@1.2.3.4:443?security=tls&flow=xtls-rprx-vision-udp443#NormTlsFlow"
    tls_res = link_to_outbound(tls_link)
    assert tls_res.engine == "sing-box"
    assert tls_res.outbound["flow"] == "xtls-rprx-vision"


def test_decode_body_urlsafe_base64() -> None:
    import base64

    text = "vless://test@1.2.3.4:443?security=reality#Tag1\nvless://test2@5.6.7.8:443#Tag2\n" * 3
    b64_urlsafe = base64.urlsafe_b64encode(text.encode("utf-8"))
    decoded = decode_body(b64_urlsafe)
    assert "vless://test@1.2.3.4:443" in decoded


def test_extract_host_port_wireguard() -> None:
    wg_obj = {
        "type": "wireguard",
        "peers": [{"address": "10.0.0.1", "port": 51820, "public_key": "xyz"}],
    }
    hp = extract_host_port(wg_obj)
    assert hp.host == "10.0.0.1"
    assert hp.port == 51820


def test_parse_uri_bracketed_passwords() -> None:
    link = "trojan://p[ass]word@example.com:443?sni=example.com#Tag"
    u1 = _parse_uri(link)
    assert u1.scheme == "trojan"
    assert u1.user == "p[ass]word"
    assert u1.host == "example.com"
    assert u1.port == 443
    assert u1.query == {"sni": "example.com"}
    assert u1.tag == "Tag"

    # Пароль полностью в скобках
    u2 = _parse_uri("trojan://[pass]@1.2.3.4:8443")
    assert u2.scheme == "trojan"
    assert u2.user == "[pass]"
    assert u2.host == "1.2.3.4"
    assert u2.port == 8443


def test_parse_uri_bracketed_ipv4_and_domains() -> None:
    # Нестандартный IPv4 в скобках
    u1 = _parse_uri("trojan://pass@[1.2.3.4]:443#TagIPv4")
    assert u1.scheme == "trojan"
    assert u1.user == "pass"
    assert u1.host == "1.2.3.4"
    assert u1.port == 443
    assert u1.tag == "TagIPv4"

    # Нестандартный домен в скобках
    u2 = _parse_uri("trojan://pass@[domain.com]:8080")
    assert u2.scheme == "trojan"
    assert u2.user == "pass"
    assert u2.host == "domain.com"
    assert u2.port == 8080


def test_parse_uri_ipv6_variants() -> None:
    # 1. Стандартный bracketed IPv6
    u1 = _parse_uri("trojan://pass@[2001:db8::1]:443?sni=test")
    assert u1.scheme == "trojan"
    assert u1.user == "pass"
    assert u1.host == "2001:db8::1"
    assert u1.port == 443
    assert u1.query == {"sni": "test"}

    # 2. Необрамлённый IPv6 с портом
    u2 = _parse_uri("trojan://pass@2001:db8::1:443")
    assert u2.scheme == "trojan"
    assert u2.user == "pass"
    assert u2.host == "2001:db8::1"
    assert u2.port == 443

    # 3. Непарные скобки — не должны вызывать исключений
    u3 = _parse_uri("trojan://pass@[::1:443")
    assert u3.host != ""

    u4 = _parse_uri("trojan://pass@::1]:443")
    assert u4.host == "::1"
    assert u4.port == 443


def test_parse_subscription_mixed_corrupt_and_valid() -> None:
    text = (
        "trojan://[invalid#Broken1\n"
        "vless://???#Broken2\n"
        "trojan://p[ass]word@example.com:443?sni=example.com#ValidTrojan\n"
        "not-a-valid-url-at-all\n"
        "vless://uuid-1@1.2.3.4:443?security=reality&pbk=key#ValidVless"
    )
    res = parse_subscription(text.encode("utf-8"))
    assert len(res) == 2
    first_entry, second_entry = res
    assert first_entry.outbound["tag"] == "ValidTrojan"
    assert first_entry.outbound["password"] == "p[ass]word"  # pragma: allowlist secret
    assert second_entry.engine == "xray"
    assert second_entry.outbound["tag"] == "ValidVless"
    assert second_entry.outbound["settings"]["address"] == "1.2.3.4"


def test_link_to_outbound_vmess_uri_and_html_entities() -> None:
    ws_tls = (
        "vmess://11111111-2222-3333-4444-555555555555@example.com:443"
        "?encryption=auto&amp;host=cdn.example.com&amp;path=/ws"
        "&amp;security=tls&amp;sni=sni.example.com&amp;type=ws#UriVmess"
    )
    res_ws = link_to_outbound(ws_tls)
    assert res_ws.engine == "sing-box"
    obj_ws = res_ws.outbound
    assert obj_ws["type"] == "vmess"
    assert obj_ws["tag"] == "UriVmess"
    assert obj_ws["server"] == "example.com"
    assert obj_ws["server_port"] == 443
    assert obj_ws["uuid"] == "11111111-2222-3333-4444-555555555555"
    assert obj_ws["security"] == "auto"
    assert obj_ws["tls"]["enabled"] is True
    assert obj_ws["tls"]["server_name"] == "sni.example.com"
    assert obj_ws["transport"]["type"] == "ws"
    assert obj_ws["transport"]["path"] == "/ws"
    assert obj_ws["transport"]["headers"]["Host"] == "cdn.example.com"

    grpc_tls = (
        "vmess://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@example.org:285"
        "?alpn=h2,http/1.1&amp;encryption=none&amp;path=/grpc"
        "&amp;security=tls&amp;sni=grpc.example.org&amp;type=grpc#GrpcVmess"
    )
    res_grpc = link_to_outbound(grpc_tls)
    assert res_grpc.engine == "sing-box"
    assert res_grpc.outbound["tls"]["alpn"] == ["h2", "http/1.1"]
    assert res_grpc.outbound["transport"] == {"type": "grpc", "service_name": "/grpc"}

    plain_ws = (
        "vmess://99999999-8888-7777-6666-555555555555@example.net:80"
        "?encryption=auto&amp;path=/p&amp;security=none&amp;type=ws#PlainVmess"
    )
    res_plain = link_to_outbound(plain_ws)
    assert res_plain.engine == "sing-box"
    assert "tls" not in res_plain.outbound
    assert res_plain.outbound["transport"]["type"] == "ws"
