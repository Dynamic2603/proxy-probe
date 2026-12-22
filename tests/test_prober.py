from __future__ import annotations

from proxy_probe import prober
from proxy_probe.models import (
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    RESULT_UNKNOWN,
    AgyCliResult,
    GeminiGeoStatus,
    GeoCheckResult,
    GeoLocation,
    HttpTunnelResponse,
    PayloadCheckResult,
    ProbeTimeouts,
    Stage2Mode,
    WebProbeResult,
)


def test_classify_agy_ok() -> None:
    assert prober.classify_agy("OK", 0) == RESULT_OK
    assert prober.classify_agy("Here is the answer: OK", 0) == RESULT_OK


def test_classify_agy_block() -> None:
    assert prober.classify_agy("User location is not supported", 0) == RESULT_BLOCK
    assert prober.classify_agy("Error: user location is not supported.", 1) == RESULT_BLOCK


def test_classify_agy_block_precedence() -> None:
    # BLOCK побеждает DEAD (например dial tcp i/o timeout)
    assert prober.classify_agy("User location is not supported (dial tcp i/o timeout)", 0) == RESULT_BLOCK
    # BLOCK побеждает UNKNOWN (например 429 rate limit или rc != 0)
    assert prober.classify_agy("429 Too Many Requests: User location is not supported", 1) == RESULT_BLOCK


def test_classify_agy_unknown_patterns() -> None:
    assert prober.classify_agy("429 Too Many Requests: RESOURCE_EXHAUSTED", 0) == RESULT_UNKNOWN
    assert prober.classify_agy("401 Unauthorized: token expired", 0) == RESULT_UNKNOWN
    assert prober.classify_agy("permission denied", 0) == RESULT_UNKNOWN


def test_classify_agy_dead_patterns() -> None:
    assert prober.classify_agy("dial tcp 1.2.3.4:443: i/o timeout", 0) == RESULT_DEAD
    assert prober.classify_agy("connection refused", 0) == RESULT_DEAD
    assert prober.classify_agy("tls: handshake failure", 0) == RESULT_DEAD
    assert prober.classify_agy("stream read: unexpected EOF", 0) == RESULT_DEAD


def test_classify_agy_order_and_word_boundaries() -> None:
    # 429 (API rate limit) with connection refused -> UNKNOWN (proxy works, target API reached)
    assert prober.classify_agy("429 Too Many Requests (connection refused upstream)", 0) == RESULT_UNKNOWN
    # "thereof" does NOT match "EOF" as a dead marker
    assert prober.classify_agy("The summary thereof is OK", 0) == RESULT_OK


def test_classify_agy_return_codes() -> None:
    # -1 means probe timeout — classify_agy returns DEAD,
    # but run_probe overrides to UNKNOWN when preflight passed
    assert prober.classify_agy("", -1) == RESULT_DEAD
    # -2 means launch error
    assert prober.classify_agy("failed to exec", -2) == RESULT_DEAD
    # Generic non-zero with unclassified message -> UNKNOWN
    assert prober.classify_agy("unexpected output", 1) == RESULT_UNKNOWN
    # Empty string with rc 0 -> UNKNOWN
    assert prober.classify_agy("   ", 0) == RESULT_UNKNOWN


def test_get_default_agy_bin() -> None:
    prober.get_default_agy_bin.cache_clear()
    b1 = prober.get_default_agy_bin()
    assert isinstance(b1, str) and len(b1) > 0
    b2 = prober.get_default_agy_bin()
    assert b1 == b2
    prober.get_default_agy_bin.cache_clear()


def test_preflight_check_import() -> None:
    """Ensure preflight_check is importable and callable."""
    assert callable(prober.preflight_check)


def test_process_registry_basic() -> None:
    import subprocess
    import sys

    reg = prober.ProcessRegistry()
    assert reg.count == 0

    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    try:
        reg.register(proc)
        assert reg.count == 1
        reg.unregister(proc)
        assert reg.count == 0
    finally:
        proc.kill()
        proc.wait(timeout=2)


def test_process_registry_kill_all() -> None:
    import subprocess
    import sys

    reg = prober.ProcessRegistry()
    p1 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    p2 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])

    reg.register(p1)
    reg.register(p2)
    assert reg.count == 2

    reg.kill_all()
    assert reg.count == 0

    p1.wait(timeout=2)
    p2.wait(timeout=2)
    assert p1.poll() is not None
    assert p2.poll() is not None


def test_agy_probe_with_stop_event() -> None:
    import threading

    stop_event = threading.Event()
    stop_event.set()

    res = prober.agy_probe(12345, "agy", "5s", 10.0, stop_event=stop_event)
    assert res.returncode == -1
    assert res.output == ""


def test_run_probe_with_stop_event() -> None:
    import threading

    stop_event = threading.Event()
    stop_event.set()

    res = prober.run_probe(
        "dummy_engine",
        False,
        {"type": "direct"},
        21999,
        {"start": 5.0, "probe": 5.0},
        stop_event=stop_event,
    )
    assert res.result == RESULT_DEAD
    assert res.latency_ms == 0
    assert "проверка отменена" in res.note


def test_run_probe_in_memory_failed_start() -> None:
    res = prober.run_probe(
        "non_existent_engine_executable_12345",
        False,
        {"type": "direct"},
        21998,
    )
    assert res.result == RESULT_DEAD
    assert "движок не запустился" in res.note


def test_run_probe_in_memory_wait_port_failure() -> None:
    import sys
    from unittest.mock import patch

    with (
        patch("proxy_probe.prober_sandbox.wait_port", return_value=False),
        patch("proxy_probe.prober_liveness.preflight_check", return_value=False),
    ):
        res = prober.run_probe(
            sys.executable,
            False,
            {"type": "direct"},
            21997,
            timeouts={"start": 0.1, "preflight": 0.1},
        )
        assert res.result == RESULT_DEAD
        assert "движок не поднял порт" in res.note


def test_probe_tcp_port_success() -> None:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        sock_addr = s.getsockname()
        _, port = sock_addr

        res = prober.probe_tcp_port("127.0.0.1", port, timeout=1.0)
        assert res.alive is True
        assert res.latency_ms >= 0
        assert res.note == ""


def test_probe_tcp_port_refused() -> None:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        sock_addr = s.getsockname()
        _, port = sock_addr

    res = prober.probe_tcp_port("127.0.0.1", port, timeout=0.5)
    assert res.alive is False
    assert res.latency_ms == 0
    assert "tcp:" in res.note


def test_probe_tcp_port_dns_error() -> None:
    res = prober.probe_tcp_port("invalid-domain-never-exists-1234567.invalid", 443, timeout=0.5)
    assert res.alive is False
    assert "tcp:" in res.note


def test_batch_probe_tcp() -> None:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        sock_addr = s.getsockname()
        _, alive_port = sock_addr

        endpoints = {("127.0.0.1", alive_port)}
        res = prober.batch_probe_tcp(endpoints, timeout=1.0)
        assert ("127.0.0.1", alive_port) in res
        assert res[("127.0.0.1", alive_port)].alive is True


def test_server_is_tcp_protocol() -> None:
    from proxy_probe.models import Server

    s_vless = Server(1, "g", "s", "sing-box", "1.1.1.1", 443, {"type": "vless"}, "fresh")
    s_hy2 = Server(1, "g", "s", "sing-box", "1.1.1.1", 443, {"type": "hysteria2"}, "fresh")
    s_wg = Server(1, "g", "s", "sing-box", "1.1.1.1", 443, {"protocol": "wireguard"}, "fresh")
    s_none = Server(1, "g", "s", "sing-box", "1.1.1.1", 443, {}, "fresh")

    assert s_vless.is_tcp_protocol is True
    assert s_hy2.is_tcp_protocol is False
    assert s_wg.is_tcp_protocol is False
    assert s_none.is_tcp_protocol is True


def test_tunnel_http_request_success() -> None:
    from unittest.mock import MagicMock, patch

    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.status = 200
    mock_resp.getcode.return_value = 200
    mock_resp.read.return_value = b"OK content"
    mock_resp.headers = {"Content-Type": "text/html"}

    with patch("urllib.request.build_opener") as mock_opener:
        mock_opener.return_value.open.return_value = mock_resp
        res = prober.tunnel_http_request(1234, "https://example.com")
        assert res.status_code == 200
        assert res.body == "OK content"
        assert res.headers.get("content-type") == "text/html"


def test_tunnel_http_request_http_error() -> None:
    import urllib.error
    from unittest.mock import MagicMock, patch

    err = urllib.error.HTTPError(
        url="https://example.com",
        code=403,
        msg="Forbidden",
        hdrs=MagicMock(items=lambda: [("Content-Type", "text/plain")]),
        fp=MagicMock(read=lambda _=65536: b"User location is not supported"),
    )

    with patch("urllib.request.build_opener") as mock_opener:
        mock_opener.return_value.open.side_effect = err
        res = prober.tunnel_http_request(1234, "https://example.com")
        assert res.status_code == 403
        assert "User location is not supported" in res.body
        assert res.headers.get("content-type") == "text/plain"


def test_tunnel_http_request_network_error() -> None:
    import urllib.error
    from unittest.mock import patch

    with patch("urllib.request.build_opener") as mock_opener:
        mock_opener.return_value.open.side_effect = urllib.error.URLError("Connection refused")
        res = prober.tunnel_http_request(1234, "https://example.com")
        assert res.status_code == 0
        assert res.body == ""
        assert res.headers == {}


def test_geo_precheck_blocked_403() -> None:
    from unittest.mock import patch

    with patch(
        "proxy_probe.prober_http.fetch_gemini_chrome_utls",
        return_value=HttpTunnelResponse(
            status_code=403,
            body="Forbidden",
            final_url="https://gemini.google.com/app?hl=en",
        ),
    ):
        res = prober.geo_precheck(1234)
        assert res.blocked is True
        assert res.status == GeminiGeoStatus.BLOCKED
        assert res.reason == "403 Forbidden"


def test_geo_precheck_blocked_body() -> None:
    from unittest.mock import patch

    with patch(
        "proxy_probe.prober_http.fetch_gemini_chrome_utls",
        return_value=HttpTunnelResponse(
            status_code=200,
            body='window.WIZ = [null,null,2,1,200,"RUS",1];',
            final_url="https://gemini.google.com/app?hl=en",
        ),
    ):
        res = prober.geo_precheck(1234)
        assert res.blocked is True
        assert res.status == GeminiGeoStatus.BLOCKED
        assert res.region == "RUS"


def test_geo_precheck_ok() -> None:
    from unittest.mock import patch

    with patch(
        "proxy_probe.prober_http.fetch_gemini_chrome_utls",
        return_value=HttpTunnelResponse(
            status_code=200,
            body='window.WIZ = [null,null,2,1,200,"DEU",1];',
            final_url="https://gemini.google.com/app?hl=en",
        ),
    ):
        res = prober.geo_precheck(1234)
        assert res.blocked is False
        assert res.status == GeminiGeoStatus.ALLOWED
        assert res.region == "DEU"


def test_web_probe_ok() -> None:
    from unittest.mock import patch

    from proxy_probe.models import WEB_STATUS_OK

    with patch(
        "proxy_probe.prober_http.tunnel_http_request",
        return_value=HttpTunnelResponse(status_code=200, body="<html>Gemini</html>"),
    ):
        res = prober.web_probe(1234)
        assert res.status == WEB_STATUS_OK
        assert "200 OK" in res.detail


def test_web_probe_captcha() -> None:
    from unittest.mock import patch

    from proxy_probe.models import WEB_STATUS_CAPTCHA

    with patch(
        "proxy_probe.prober_http.tunnel_http_request",
        return_value=HttpTunnelResponse(
            status_code=302,
            body="",
            headers={"location": "https://www.google.com/sorry/index?continue=..."},
        ),
    ):
        res = prober.web_probe(1234)
        assert res.status == WEB_STATUS_CAPTCHA
        assert "google.com/sorry" in res.detail


def test_web_probe_blocked() -> None:
    from unittest.mock import patch

    from proxy_probe.models import WEB_STATUS_BLOCKED

    with patch(
        "proxy_probe.prober_http.tunnel_http_request",
        return_value=HttpTunnelResponse(status_code=403, body="Forbidden"),
    ):
        res = prober.web_probe(1234)
        assert res.status == WEB_STATUS_BLOCKED
        assert "403 Forbidden" in res.detail


def test_run_probe_geo_precheck_early_block() -> None:
    import sys
    from unittest.mock import patch

    with (
        patch("proxy_probe.prober_sandbox.wait_port", return_value=True),
        patch("proxy_probe.prober_liveness.preflight_check", return_value=True),
        patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(ok=True, bytes_read=65536)),
        patch(
            "proxy_probe.prober_liveness.fetch_geo", return_value=GeoLocation("US", "1.2.3.4", "US", "Ashburn", "ISP")
        ),
        patch(
            "proxy_probe.prober_liveness.geo_precheck",
            return_value=GeoCheckResult(blocked=True, reason="403 Forbidden"),
        ),
        patch("proxy_probe.prober_agy.agy_probe") as mock_agy,
    ):
        res = prober.run_probe(
            sys.executable,
            False,
            {"type": "direct"},
            21995,
            use_geo_precheck=True,
        )

        assert res.result == RESULT_BLOCK
        assert "геоблок (быстрый precheck: 403 Forbidden)" in res.note
        mock_agy.assert_not_called()


def test_run_probe_web_probe_integrated() -> None:
    import sys
    from unittest.mock import patch

    from proxy_probe.models import WEB_STATUS_CAPTCHA

    with (
        patch("proxy_probe.prober_sandbox.wait_port", return_value=True),
        patch("proxy_probe.prober_liveness.preflight_check", return_value=True),
        patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(ok=True, bytes_read=65536)),
        patch(
            "proxy_probe.prober_liveness.fetch_geo",
            return_value=GeoLocation("DE", "1.2.3.4", "DE", "Frankfurt", "Hetzner"),
        ),
        patch("proxy_probe.prober_liveness.geo_precheck", return_value=GeoCheckResult(blocked=False)),
        patch("proxy_probe.prober_agy.agy_probe", return_value=AgyCliResult(output="OK", returncode=0)),
        patch(
            "proxy_probe.prober_agy.web_probe",
            return_value=WebProbeResult(status=WEB_STATUS_CAPTCHA, detail="google.com/sorry"),
        ),
    ):
        res = prober.run_probe(
            sys.executable,
            False,
            {"type": "direct"},
            21994,
            use_geo_precheck=True,
            check_web=True,
        )

        assert res.result == RESULT_OK
        assert res.web_status == WEB_STATUS_CAPTCHA
        assert "[captcha]" in res.note


def test_run_liveness_batch_and_bisection() -> None:
    import sys
    from unittest.mock import patch

    from proxy_probe.models import RESULT_ALIVE

    objs = [
        {"type": "vless", "server": "1.1.1.1", "server_port": 443},
        {"type": "vless", "server": "2.2.2.2", "server_port": 443},
    ]

    # 1. Успешный старт пачки из 2 серверов
    with (
        patch("proxy_probe.prober_sandbox.wait_port", return_value=True),
        patch("proxy_probe.prober_liveness.preflight_check", side_effect=[True, False]),
        patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(ok=True, bytes_read=65536)),
        patch(
            "proxy_probe.prober_liveness.fetch_geo", return_value=GeoLocation("🇩🇪 DE", "1.1.1.1", "DE", "Berlin", "ISP")
        ),
    ):
        outcomes = prober.run_liveness_batch(sys.executable, False, objs, timeouts={"start": 0.2})
        assert len(outcomes) == 2
        first_out, second_out = outcomes
        assert first_out.result == RESULT_ALIVE
        assert second_out.result == RESULT_DEAD

    # 2. Сбой старта пачки размера 2 -> автоматическая бисекция до одиночных проверок
    wait_calls = iter([False, True, False])
    with (
        patch("proxy_probe.prober_sandbox.wait_port", side_effect=lambda *_a, **_kw: next(wait_calls)),
        patch("proxy_probe.prober_liveness.preflight_check", return_value=True),
        patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(ok=True, bytes_read=65536)),
        patch(
            "proxy_probe.prober_liveness.fetch_geo", return_value=GeoLocation("🇩🇪 DE", "1.1.1.1", "DE", "Berlin", "ISP")
        ),
    ):
        outcomes_bisect = prober.run_liveness_batch(sys.executable, False, objs, timeouts={"start": 0.1})
        assert len(outcomes_bisect) == 2
        first_b, second_b = outcomes_bisect
        assert first_b.result == RESULT_ALIVE
        assert second_b.result == RESULT_DEAD


def test_payload_check_success_stall_and_fallback() -> None:
    import urllib.error
    from unittest.mock import MagicMock, patch

    # 1. Успешное чтение >= 64 КБ
    chunks = iter([b"a" * 32768, b"b" * 32768, b""])
    ok_resp = MagicMock(status=200)
    ok_resp.__enter__.return_value = ok_resp
    ok_resp.read.side_effect = lambda _n: next(chunks)
    with patch("urllib.request.build_opener") as mock_opener:
        mock_opener.return_value.open.return_value = ok_resp
        res_ok = prober.payload_check(1234, min_bytes=65536, urls=("https://u1.test/a.js",))
        assert res_ok.ok is True
        assert res_ok.bytes_read == 65536

    # 2. Обрыв на 16 КБ (симуляция ТСПУ) -> ok=False с учётом bytes_read
    stall_chunks = iter([b"x" * 16384, b""])
    stall_resp = MagicMock(status=200)
    stall_resp.__enter__.return_value = stall_resp
    stall_resp.read.side_effect = lambda _n: next(stall_chunks)
    with patch("urllib.request.build_opener") as mock_opener:
        mock_opener.return_value.open.return_value = stall_resp
        res_stall = prober.payload_check(1234, min_bytes=65536, urls=("https://u1.test/a.js",))
        assert res_stall.ok is False
        assert res_stall.bytes_read == 16384

    # 3. Фоллбэк на второй URL при HTTP 403 на первом
    err_403 = urllib.error.HTTPError("https://u1.test/a.js", 403, "Forbidden", MagicMock(), None)
    fb_chunks = iter([b"z" * 65536, b""])
    fb_resp = MagicMock(status=200)
    fb_resp.__enter__.return_value = fb_resp
    fb_resp.read.side_effect = lambda _n: next(fb_chunks)
    with patch("urllib.request.build_opener") as mock_opener:
        mock_opener.return_value.open.side_effect = [err_403, fb_resp]
        res_fb = prober.payload_check(1234, min_bytes=65536, urls=("https://u1.test/a.js", "https://u2.test/b.js"))
        assert res_fb.ok is True
        assert res_fb.bytes_read == 65536


def test_liveness_marks_payload_stall_as_preflight_dead() -> None:
    import sys
    from unittest.mock import patch

    with (
        patch("proxy_probe.prober_sandbox.wait_port", return_value=True),
        patch("proxy_probe.prober_liveness.preflight_check", return_value=True),
        patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(False, 16384, "timed out")),
    ):
        out = prober.run_liveness_probe(sys.executable, False, {"type": "direct"}, 21993)
        assert out.result == RESULT_DEAD
        assert out.note.startswith("preflight: обрыв payload")
        assert "16/64 КБ" in out.note


def test_parse_gemini_app_response_matrix() -> None:
    allowed = prober.parse_gemini_app_response(200, "https://gemini.google.com/app?hl=en", '...,2,1,200,"GBR",...')
    assert allowed.status == GeminiGeoStatus.ALLOWED
    assert allowed.blocked is False
    assert allowed.region == "GBR"

    for banned in ("RUS", "BLR", "CHN"):
        blk = prober.parse_gemini_app_response(
            200, "https://gemini.google.com/app?hl=en", f'...,2,1,200,"{banned}",...'
        )
        assert blk.status == GeminiGeoStatus.BLOCKED
        assert blk.blocked is True
        assert blk.region == banned

    unsup = prober.parse_gemini_app_response(
        200, "https://gemini.google.com/app?hl=en", "Error: User location is not supported"
    )
    assert unsup.status == GeminiGeoStatus.BLOCKED
    assert unsup.blocked is True

    cap_429 = prober.parse_gemini_app_response(429, "https://www.google.com/sorry/index?continue=...", "")
    assert cap_429.status == GeminiGeoStatus.CAPTCHA
    assert cap_429.blocked is False

    cap_302 = prober.parse_gemini_app_response(
        200, "https://www.google.com/sorry/index?q=abc", "unusual traffic from your computer network"
    )
    assert cap_302.status == GeminiGeoStatus.CAPTCHA
    assert cap_302.blocked is False

    consent = prober.parse_gemini_app_response(200, "https://consent.google.com/m?continue=...", "")
    assert consent.status == GeminiGeoStatus.INDETERMINATE
    assert consent.blocked is False

    ssl_err = prober.parse_gemini_app_response(0, "", "", error="SSLV3_ALERT_HANDSHAKE_FAILURE")
    assert ssl_err.status == GeminiGeoStatus.INDETERMINATE
    assert "SSLV3_ALERT_HANDSHAKE_FAILURE" in ssl_err.reason

    no_marker = prober.parse_gemini_app_response(200, "https://gemini.google.com/app?hl=en", "<html>no flag</html>")
    assert no_marker.status == GeminiGeoStatus.INDETERMINATE
    assert no_marker.blocked is False


def test_ip_geo_check_cache_caches_determined_skips_indeterminate() -> None:
    cache = prober.IpGeoCheckCache()
    calls: list[str] = []

    def probe_ok() -> GeoCheckResult:
        calls.append("ok")
        return GeoCheckResult(blocked=False, reason="регион DEU", status=GeminiGeoStatus.ALLOWED, region="DEU")

    res1 = cache.get_or_probe("1.1.1.1", probe_ok)
    res2 = cache.get_or_probe("1.1.1.1", probe_ok)
    assert res1 == res2
    assert len(calls) == 1

    indet_calls: list[str] = []

    def probe_indet() -> GeoCheckResult:
        indet_calls.append("indet")
        return GeoCheckResult(blocked=False, reason="timeout", status=GeminiGeoStatus.INDETERMINATE)

    cache.get_or_probe("2.2.2.2", probe_indet)
    cache.get_or_probe("2.2.2.2", probe_indet)
    assert len(indet_calls) == 2


def test_run_liveness_batch_tokenless_mode() -> None:
    import sys
    from unittest.mock import patch

    from proxy_probe.models import WEB_STATUS_CAPTCHA

    objs = [
        {"type": "vless", "server": "1.1.1.1", "server_port": 443},
        {"type": "vless", "server": "1.1.1.1", "server_port": 8443},
        {"type": "vless", "server": "2.2.2.2", "server_port": 443},
        {"type": "vless", "server": "3.3.3.3", "server_port": 443},
        {"type": "vless", "server": "4.4.4.4", "server_port": 443},
    ]
    ports_seq = [30001, 30002, 30003, 30004, 30005]
    geos_by_port = {
        30001: GeoLocation("🇵🇱 Poland", "10.0.0.1", "PL", "Warsaw", "ISP1"),
        30002: GeoLocation("🇵🇱 Poland", "10.0.0.1", "PL", "Warsaw", "ISP1"),
        30003: GeoLocation("🇨🇭 Switzerland", "10.0.0.2", "CH", "Zurich", "ISP2"),
        30004: GeoLocation("🇳🇱 Netherlands", "10.0.0.3", "NL", "Amsterdam", "ISP3"),
        30005: GeoLocation("🇺🇸 USA", "10.0.0.4", "US", "Ashburn", "ISP4"),
    }
    prechecks_by_port = {
        30001: GeoCheckResult(blocked=False, reason="регион POL", status=GeminiGeoStatus.ALLOWED, region="POL"),
        30002: GeoCheckResult(blocked=False, reason="регион POL", status=GeminiGeoStatus.ALLOWED, region="POL"),
        30003: GeoCheckResult(blocked=True, reason="регион RUS", status=GeminiGeoStatus.BLOCKED, region="RUS"),
        30004: GeoCheckResult(blocked=False, reason="captcha (google.com/sorry)", status=GeminiGeoStatus.CAPTCHA),
        30005: GeoCheckResult(blocked=False, reason="SSL error", status=GeminiGeoStatus.INDETERMINATE),
    }
    precheck_calls: list[int] = []

    def fake_geo_precheck(port: int, _timeout: float = 8.0) -> GeoCheckResult:
        precheck_calls.append(port)
        return prechecks_by_port[port]

    geo_cache = prober.IpGeoCheckCache()
    with (
        patch("proxy_probe.prober_liveness.alloc_port", side_effect=ports_seq),
        patch("proxy_probe.prober_sandbox.wait_port", return_value=True),
        patch("proxy_probe.prober_liveness.preflight_check", return_value=True),
        patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(ok=True, bytes_read=65536)),
        patch("proxy_probe.prober_liveness.fetch_geo", side_effect=lambda p, *_a: geos_by_port[p]),
        patch("proxy_probe.prober_liveness.geo_precheck", side_effect=fake_geo_precheck),
        patch("proxy_probe.prober_agy.agy_probe") as mock_agy,
    ):
        outcomes = prober.run_liveness_batch(
            sys.executable,
            False,
            objs,
            timeouts={"start": 0.2, "geo_precheck": 8.0},
            use_geo_precheck=True,
            stage2_mode=Stage2Mode.TOKENLESS,
            geo_cache=geo_cache,
        )

    assert len(outcomes) == 5
    o1, o2, o3, o4, o5 = outcomes
    assert o1.result == RESULT_OK and "POL" in o1.note
    assert o2.result == RESULT_OK and "POL" in o2.note
    assert o3.result == RESULT_BLOCK
    assert o4.result == RESULT_ALIVE and o4.web_status == WEB_STATUS_CAPTCHA
    assert o5.result == RESULT_ALIVE and "SSL error" in o5.note
    assert len(precheck_calls) == 4
    mock_agy.assert_not_called()


def test_run_liveness_batch_tokenless_excludes_cloudflare_workers_but_keeps_warp() -> None:
    import sys
    from typing import Any
    from unittest.mock import patch

    objs: list[dict[str, Any]] = [
        {
            "type": "vless",
            "server": "104.21.1.1",
            "server_port": 443,
            "tls": {"enabled": True, "server_name": "demo.pages.dev"},
        },
        {
            "type": "vless",
            "server": "104.21.1.2",
            "server_port": 443,
            "tls": {"enabled": True, "server_name": "custom.example.org"},
        },
        {
            "type": "wireguard",
            "private_key": "k",  # pragma: allowlist secret
            "address": ["172.16.0.2/32"],
            "peers": [{"address": "162.159.192.1", "port": 2408, "public_key": "p"}],  # pragma: allowlist secret
        },
        {
            "type": "vless",
            "server": "5.5.5.5",
            "server_port": 443,
            "tls": {"enabled": True, "server_name": "vps.example.org"},
        },
    ]
    ports_seq = [30101, 30102, 30103, 30104]
    geos_by_port = {
        30101: GeoLocation("", "104.28.1.1", "", "", ""),
        30102: GeoLocation("🇳🇱 Netherlands", "104.28.1.2", "NL", "Amsterdam", "Cloudflare, Inc."),
        30103: GeoLocation("🇩🇪 Germany", "104.28.1.3", "DE", "Frankfurt", "Cloudflare, Inc."),
        30104: GeoLocation("🇩🇪 Germany", "5.5.5.5", "DE", "Frankfurt", "Hetzner Online GmbH"),
    }
    precheck_calls: list[int] = []

    def fake_geo_precheck(port: int, _timeout: float = 8.0) -> GeoCheckResult:
        precheck_calls.append(port)
        return GeoCheckResult(blocked=False, reason="регион DEU", status=GeminiGeoStatus.ALLOWED, region="DEU")

    with (
        patch("proxy_probe.prober_liveness.alloc_port", side_effect=ports_seq),
        patch("proxy_probe.prober_sandbox.wait_port", return_value=True),
        patch("proxy_probe.prober_liveness.preflight_check", return_value=True),
        patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(ok=True, bytes_read=65536)),
        patch("proxy_probe.prober_liveness.fetch_geo", side_effect=lambda p, *_a: geos_by_port[p]),
        patch("proxy_probe.prober_liveness.geo_precheck", side_effect=fake_geo_precheck),
    ):
        outcomes = prober.run_liveness_batch(
            sys.executable,
            False,
            objs,
            timeouts={"start": 0.2, "geo_precheck": 8.0},
            use_geo_precheck=True,
            stage2_mode=Stage2Mode.TOKENLESS,
        )

    assert len(outcomes) == 4
    cf_pages, cf_custom, warp_wg, vps = outcomes
    assert cf_pages.result == RESULT_ALIVE and "Cloudflare Workers/Pages" in cf_pages.note
    assert cf_custom.result == RESULT_ALIVE and "Cloudflare Workers/Pages" in cf_custom.note
    assert warp_wg.result == RESULT_OK and "DEU" in warp_wg.note
    assert vps.result == RESULT_OK and "DEU" in vps.note
    assert sorted(precheck_calls) == [30103, 30104]


def test_scale_chain_timeouts_direct_vs_chain() -> None:
    base = ProbeTimeouts()
    assert prober.scale_chain_timeouts(base, via_chain=False) == base

    scaled = prober.scale_chain_timeouts(base, via_chain=True)
    assert scaled.preflight == 12.0
    assert scaled.payload == 16.0
    assert scaled.geo_precheck == 20.0
    assert scaled.geo == 12.0
    assert scaled.start == base.start
    assert scaled.probe == base.probe


def test_probe_open_liveness_port_uses_scaled_timeouts_for_chain() -> None:
    from unittest.mock import patch

    seen_timeouts: dict[str, float] = {}

    def fake_preflight(_port: int, timeout: float = 4.0) -> bool:
        seen_timeouts["preflight"] = timeout
        return True

    def fake_payload(_port: int, timeout: float = 8.0) -> PayloadCheckResult:
        seen_timeouts["payload"] = timeout
        return PayloadCheckResult(ok=True, bytes_read=65536)

    def fake_geo(_port: int, timeout: float = 8.0) -> GeoLocation:
        seen_timeouts["geo"] = timeout
        return GeoLocation("🇩🇪 Germany", "5.5.5.5", "DE", "Frankfurt", "Hetzner")

    def fake_geo_precheck(_port: int, timeout: float = 8.0) -> GeoCheckResult:
        seen_timeouts["geo_precheck"] = timeout
        return GeoCheckResult(blocked=False, reason="регион DEU", status=GeminiGeoStatus.ALLOWED, region="DEU")

    with (
        patch("proxy_probe.prober_liveness.preflight_check", side_effect=fake_preflight),
        patch("proxy_probe.prober_liveness.payload_check", side_effect=fake_payload),
        patch("proxy_probe.prober_liveness.fetch_geo", side_effect=fake_geo),
        patch("proxy_probe.prober_liveness.geo_precheck", side_effect=fake_geo_precheck),
    ):
        out = prober._probe_open_liveness_port(
            port=31050,
            import_obj={"type": "vless", "server": "5.5.5.5", "server_port": 443},
            tm=ProbeTimeouts(),
            stop_event=None,
            via_chain=True,
            use_geo_precheck=True,
            stage2_mode=Stage2Mode.TOKENLESS,
        )

    assert out.result == RESULT_OK
    assert seen_timeouts == {
        "preflight": 12.0,
        "payload": 16.0,
        "geo": 12.0,
        "geo_precheck": 20.0,
    }


def test_parse_gemini_models_response_matrix() -> None:
    import json

    ok_res = prober.parse_gemini_models_response(
        200,
        json.dumps({"models": [{"name": "models/gemini-3.8-flash"}]}),
    )
    assert ok_res.status == GeminiGeoStatus.ALLOWED
    assert ok_res.blocked is False

    bad_json = prober.parse_gemini_models_response(200, "<html>portal</html>")
    assert bad_json.status == GeminiGeoStatus.INDETERMINATE
    assert bad_json.blocked is False

    geo_blk = prober.parse_gemini_models_response(
        400,
        json.dumps(
            {
                "error": {
                    "code": 400,
                    "message": "User location is not supported for the API use.",
                    "status": "FAILED_PRECONDITION",
                }
            }
        ),
    )
    assert geo_blk.status == GeminiGeoStatus.BLOCKED
    assert geo_blk.blocked is True

    bad_key = prober.parse_gemini_models_response(
        400,
        json.dumps(
            {
                "error": {
                    "code": 400,
                    "message": "API key not valid.",
                    "status": "INVALID_ARGUMENT",
                }
            }
        ),
    )
    assert bad_key.status == GeminiGeoStatus.INDETERMINATE
    assert bad_key.blocked is False

    denied = prober.parse_gemini_models_response(
        403,
        json.dumps({"error": {"code": 403, "message": "Permission denied", "status": "PERMISSION_DENIED"}}),
    )
    assert denied.status == GeminiGeoStatus.INDETERMINATE
    assert denied.blocked is False

    rate_lim = prober.parse_gemini_models_response(
        429,
        json.dumps({"error": {"code": 429, "message": "Quota", "status": "RESOURCE_EXHAUSTED"}}),
    )
    assert rate_lim.status == GeminiGeoStatus.INDETERMINATE
    assert rate_lim.blocked is False

    conn_err = prober.parse_gemini_models_response(0, "", error="handshake timeout")
    assert conn_err.status == GeminiGeoStatus.INDETERMINATE
    assert conn_err.blocked is False


def test_run_liveness_batch_api_key_mode() -> None:
    import sys
    from typing import Any
    from unittest.mock import patch

    objs: list[dict[str, Any]] = [
        {"type": "vless", "server": "1.1.1.1", "server_port": 443},
        {"type": "vless", "server": "1.1.1.1", "server_port": 8443},
        {"type": "vless", "server": "2.2.2.2", "server_port": 443},
        {"type": "vless", "server": "3.3.3.3", "server_port": 443},
        {
            "type": "vless",
            "server": "104.21.1.1",
            "server_port": 443,
            "tls": {"enabled": True, "server_name": "demo.workers.dev"},
        },
    ]
    ports_seq = [30201, 30202, 30203, 30204, 30205]
    geos_by_port = {
        30201: GeoLocation("🇵🇱 Poland", "10.0.0.1", "PL", "Warsaw", "ISP1"),
        30202: GeoLocation("🇵🇱 Poland", "10.0.0.1", "PL", "Warsaw", "ISP1"),
        30203: GeoLocation("🇮🇹 Italy", "10.0.0.2", "IT", "Milan", "ISP2"),
        30204: GeoLocation("🇩🇪 Germany", "10.0.0.3", "DE", "Berlin", "ISP3"),
        30205: GeoLocation("", "104.28.1.1", "", "", ""),
    }
    api_checks_by_port = {
        30201: GeoCheckResult(blocked=False, reason="api-key (200)", status=GeminiGeoStatus.ALLOWED),
        30202: GeoCheckResult(blocked=False, reason="api-key (200)", status=GeminiGeoStatus.ALLOWED),
        30203: GeoCheckResult(
            blocked=True,
            reason="User location is not supported for the API use.",
            status=GeminiGeoStatus.BLOCKED,
        ),
        30204: GeoCheckResult(
            blocked=False,
            reason="api-key ошибка (INVALID_ARGUMENT)",
            status=GeminiGeoStatus.INDETERMINATE,
        ),
    }
    api_calls: list[tuple[int, str]] = []

    def fake_api_check(port: int, api_key: str, _timeout: float = 8.0) -> GeoCheckResult:
        api_calls.append((port, api_key))
        return api_checks_by_port[port]

    geo_cache = prober.IpGeoCheckCache()
    with (
        patch("proxy_probe.prober_liveness.alloc_port", side_effect=ports_seq),
        patch("proxy_probe.prober_sandbox.wait_port", return_value=True),
        patch("proxy_probe.prober_liveness.preflight_check", return_value=True),
        patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(ok=True, bytes_read=65536)),
        patch("proxy_probe.prober_liveness.fetch_geo", side_effect=lambda p, *_a: geos_by_port[p]),
        patch("proxy_probe.prober_liveness.api_key_geo_check", side_effect=fake_api_check),
        patch("proxy_probe.prober_agy.agy_probe") as mock_agy,
    ):
        outcomes = prober.run_liveness_batch(
            sys.executable,
            False,
            objs,
            timeouts={"start": 0.2, "geo_precheck": 8.0},
            use_geo_precheck=False,
            stage2_mode=Stage2Mode.API_KEY,
            geo_cache=geo_cache,
            gemini_api_key="synthetic-test-key",  # pragma: allowlist secret
        )

    assert len(outcomes) == 5
    o1, o2, o3, o4, o5 = outcomes
    assert o1.result == RESULT_OK and o1.note == "gemini-api (PL)"
    assert o2.result == RESULT_OK and o2.note == "gemini-api (PL)"
    assert o3.result == RESULT_BLOCK and "геоблок (api-key:" in o3.note
    assert o4.result == RESULT_ALIVE and "INVALID_ARGUMENT" in o4.note
    assert o5.result == RESULT_ALIVE and "Cloudflare Workers/Pages" in o5.note
    assert len(api_calls) == 3
    assert all(k == "synthetic-test-key" for _, k in api_calls)
    mock_agy.assert_not_called()


def test_run_liveness_batch_limits_per_host_concurrency() -> None:
    import sys
    import threading
    import time
    from unittest.mock import patch

    objs = [{"type": "vless", "server": "9.9.9.9", "server_port": 443 + i} for i in range(4)]
    lock = threading.Lock()
    active = 0
    max_active = 0

    def fake_preflight(_port: int, timeout: float = 4.0) -> bool:
        nonlocal active, max_active
        _ = timeout
        with lock:
            active += 1
            max_active = max(max_active, active)
        time.sleep(0.05)
        with lock:
            active -= 1
        return True

    with (
        patch("proxy_probe.prober_liveness.alloc_port", side_effect=[30301, 30302, 30303, 30304]),
        patch("proxy_probe.prober_sandbox.wait_port", return_value=True),
        patch("proxy_probe.prober_liveness.preflight_check", side_effect=fake_preflight),
        patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(ok=True, bytes_read=65536)),
        patch(
            "proxy_probe.prober_liveness.fetch_geo", return_value=GeoLocation("🇩🇪 DE", "9.9.9.9", "DE", "Berlin", "ISP")
        ),
    ):
        outcomes = prober.run_liveness_batch(
            sys.executable,
            False,
            objs,
            timeouts={"start": 0.2},
            max_per_host=2,
        )

    assert len(outcomes) == 4
    assert all(o.result == RESULT_ALIVE for o in outcomes)
    assert max_active == 2
