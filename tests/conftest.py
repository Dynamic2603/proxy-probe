from __future__ import annotations

from pathlib import Path
from typing import Any

from proxy_probe.cli import RuntimeContext
from proxy_probe.models import Stage2Mode


def make_runtime_context(**overrides: Any) -> RuntimeContext:
    """Создаёт типизированный экземпляр RuntimeContext с тестовыми значениями по умолчанию."""
    out_dir_default = Path()
    if "out_dir" in overrides:
        out_dir_default = Path(overrides["out_dir"])
    elif "import_path" in overrides:
        out_dir_default = Path(overrides["import_path"]).parent
    elif "alive_path" in overrides:
        out_dir_default = Path(overrides["alive_path"]).parent

    defaults: dict[str, Any] = {
        "agy_bin": "fake_agy",
        "agy_model": None,
        "agy_concurrency": 2,
        "initial_circuit_breaker": None,
        "cache": None,
        "cache_path": Path("fake_results.json"),
        "ttl_map": {},
        "import_path": out_dir_default / "proxy-ok-direct.txt",
        "ver_sb": "1.0",
        "ver_xr": "1.0",
        "sb_exe": Path("fake_sb"),
        "xr_exe": Path("fake_xr"),
        "alive_path": out_dir_default / "proxy-alive-direct.txt",
        "use_tcp_prefilter": False,
        "tcp_timeout": 1.0,
        "tcp_concurrency": 10,
        "preflight_timeout": 5.0,
        "use_payload_check": True,
        "payload_timeout": 8.0,
        "use_rep_filter": True,
        "use_geo_precheck": True,
        "geo_precheck_timeout": 8.0,
        "check_web": False,
        "chain": False,
        "chain_proxy": None,
        "chain_top": 5,
        "chain_tcp_dead": False,
        "table_mode": "ok",
        "table_limit": 20,
        "gist_private_id": None,
        "gist_public_id": None,
        "out_dir": out_dir_default,
        "stage2_mode": Stage2Mode.AGY,
        "batch_size": 64,
        "auto_warp": False,
        "warp_min": 5,
        "warp_batch": 12,
        "warp_workers": 1,
        "warp_awg_file": None,
        "gist_prune_legacy": False,
        "log_path": None,
    }
    defaults.update(overrides)
    return RuntimeContext(**defaults)
