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
        "proxy_probe.prober_geo.fetch_gemini_chrome_utls",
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
        "proxy_probe.prober_geo.fetch_gemini_chrome_utls",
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
        "proxy_probe.prober_geo.fetch_gemini_chrome_utls",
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
        patch("proxy_probe.prober_liveness.policies_geo_check", return_value=GeoCheckResult(blocked=False)),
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
        patch(
            "proxy_probe.prober_liveness.policies_geo_check",
            return_value=GeoCheckResult(
                blocked=False, reason="регион DEU", status=GeminiGeoStatus.ALLOWED, region="DEU"
            ),
        ),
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


