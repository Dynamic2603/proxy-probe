from __future__ import annotations

import sys
import threading
import time
from typing import Any
from unittest.mock import patch

from proxy_probe import prober
from proxy_probe.models import RESULT_ALIVE, GeoLocation, PayloadCheckResult, extract_outbound_sni


def test_extract_outbound_sni_singbox_and_xray() -> None:
    assert extract_outbound_sni({"tls": {"server_name": "example.com"}}) == "example.com"
    assert (
        extract_outbound_sni({"streamSettings": {"tlsSettings": {"serverName": "reality.example.org"}}})
        == "reality.example.org"
    )
    assert extract_outbound_sni({"type": "vless"}) == ""
    assert extract_outbound_sni(None) == ""


def test_run_liveness_batch_limits_per_sni_concurrency() -> None:
    objs: list[dict[str, Any]] = [
        {
            "type": "vless",
            "server": f"10.0.0.{i}",
            "server_port": 443,
            "tls": {"enabled": True, "server_name": "www.google.com"},
        }
        for i in range(1, 5)
    ]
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
        patch("proxy_probe.prober_liveness.alloc_port", side_effect=[30401, 30402, 30403, 30404]),
        patch("proxy_probe.prober_sandbox.wait_port", return_value=True),
        patch("proxy_probe.prober_liveness.preflight_check", side_effect=fake_preflight),
        patch("proxy_probe.prober_liveness.payload_check", return_value=PayloadCheckResult(ok=True, bytes_read=65536)),
        patch(
            "proxy_probe.prober_liveness.fetch_geo",
            return_value=GeoLocation("🇩🇪 DE", "10.0.0.1", "DE", "Berlin", "ISP"),
        ),
    ):
        outcomes = prober.run_liveness_batch(
            sys.executable,
            False,
            objs,
            timeouts={"start": 0.2},
            max_per_host=8,
            max_per_sni=1,
        )

    assert len(outcomes) == 4
    assert all(o.result == RESULT_ALIVE for o in outcomes)
    assert max_active == 1
