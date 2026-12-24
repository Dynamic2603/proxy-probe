"""Модульные тесты Google geo-проверок и режимов Stage 2 (вынесено из test_prober.py)."""

from __future__ import annotations

from proxy_probe import prober
from proxy_probe.models import (
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_OK,
    GeminiGeoStatus,
    GeoCheckResult,
    GeoLocation,
    PayloadCheckResult,
    ProbeTimeouts,
    Stage2Mode,
)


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
        patch(
            "proxy_probe.prober_liveness.policies_geo_check",
            return_value=GeoCheckResult(
                blocked=False, reason="регион POL", status=GeminiGeoStatus.ALLOWED, region="POL"
            ),
        ),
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
        patch(
            "proxy_probe.prober_liveness.policies_geo_check",
            return_value=GeoCheckResult(
                blocked=False, reason="регион DEU", status=GeminiGeoStatus.ALLOWED, region="DEU"
            ),
        ),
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
        patch(
            "proxy_probe.prober_liveness.geo_precheck",
            return_value=GeoCheckResult(
                blocked=False, reason="регион POL", status=GeminiGeoStatus.ALLOWED, region="POL"
            ),
        ),
        patch(
            "proxy_probe.prober_liveness.policies_geo_check",
            return_value=GeoCheckResult(
                blocked=False, reason="регион POL", status=GeminiGeoStatus.ALLOWED, region="POL"
            ),
        ),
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
    assert o1.result == RESULT_OK and o1.note == "gemini-api (POL)"
    assert o2.result == RESULT_OK and o2.note == "gemini-api (POL)"
    assert o3.result == RESULT_BLOCK and "геоблок (api-key:" in o3.note
    assert o4.result == RESULT_ALIVE and "INVALID_ARGUMENT" in o4.note
    assert o5.result == RESULT_ALIVE and "Cloudflare Workers/Pages" in o5.note
    assert len(api_calls) == 3
    assert all(k == "synthetic-test-key" for _, k in api_calls)
    mock_agy.assert_not_called()


def test_parse_policies_terms_response_matrix() -> None:
    ok_res = prober.parse_policies_terms_response(
        200,
        "https://policies.google.com/terms?hl=en-US",
        '...,0,1,200,"DEU",...',
    )
    assert ok_res.status == GeminiGeoStatus.ALLOWED and not ok_res.blocked and ok_res.region == "DEU"
    blk = prober.parse_policies_terms_response(
        200,
        "https://policies.google.com/terms?hl=en-US",
        '...,0,1,200,"RUS",...',
    )
    assert blk.status == GeminiGeoStatus.BLOCKED and blk.blocked and blk.region == "RUS"
    cap = prober.parse_policies_terms_response(429, "https://www.google.com/sorry/index", "")
    assert cap.status == GeminiGeoStatus.CAPTCHA and not cap.blocked
    ind = prober.parse_policies_terms_response(200, "https://policies.google.com/terms?hl=en-US", "<html></html>")
    assert ind.status == GeminiGeoStatus.INDETERMINATE and not ind.blocked


def test_api_key_mode_intersects_web_and_policies_fail_closed() -> None:
    from unittest.mock import patch

    cases = [
        (
            "CA",
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, region="USA"),
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, region="USA"),
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, reason="api-key (200)"),
            RESULT_OK,
            "gemini-api (USA)",
            True,
            True,
        ),
        (
            "FI",
            GeoCheckResult(blocked=True, status=GeminiGeoStatus.BLOCKED, reason="регион RUS", region="RUS"),
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, region="FIN"),
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, reason="api-key (200)"),
            RESULT_BLOCK,
            "быстрый precheck",
            False,
            False,
        ),
        (
            "US",
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, region="USA"),
            GeoCheckResult(blocked=True, status=GeminiGeoStatus.BLOCKED, reason="регион RUS", region="RUS"),
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, reason="api-key (200)"),
            RESULT_BLOCK,
            "policies:",
            True,
            False,
        ),
        (
            "NL",
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.CAPTCHA, reason="captcha"),
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, region="NLD"),
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, reason="api-key (200)"),
            RESULT_ALIVE,
            "gemini captcha",
            True,
            False,
        ),
        (
            "AT",
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, region="AUT"),
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.INDETERMINATE, reason="timeout"),
            GeoCheckResult(blocked=False, status=GeminiGeoStatus.ALLOWED, reason="api-key (200)"),
            RESULT_ALIVE,
            "policies: timeout",
            True,
            False,
        ),
    ]

    for ext_cc, web_r, pol_r, api_r, exp_res, exp_note, exp_pol, exp_api in cases:
        geo_cache = prober.IpGeoCheckCache()
        with (
            patch("proxy_probe.prober_liveness.preflight_check", return_value=True),
            patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(True, 65536)),
            patch("proxy_probe.prober_liveness.fetch_geo", return_value=GeoLocation(ext_cc, "10.0.0.9", ext_cc)),
            patch("proxy_probe.prober_liveness.geo_precheck", return_value=web_r),
            patch("proxy_probe.prober_liveness.policies_geo_check", return_value=pol_r) as m_pol,
            patch("proxy_probe.prober_liveness.api_key_geo_check", return_value=api_r) as m_api,
        ):
            out = prober._probe_open_liveness_port(
                port=31100,
                import_obj={"type": "vless", "server": "10.0.0.9", "server_port": 443},
                tm=ProbeTimeouts(),
                stop_event=None,
                via_chain=False,
                use_geo_precheck=False,
                stage2_mode=Stage2Mode.API_KEY,
                geo_cache=geo_cache,
                gemini_api_key="synthetic-test-key",  # pragma: allowlist secret
            )
        assert out.result == exp_res
        assert exp_note in out.note
        assert m_pol.called is exp_pol
        assert m_api.called is exp_api

