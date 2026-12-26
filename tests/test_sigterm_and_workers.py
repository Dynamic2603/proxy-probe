from __future__ import annotations

import signal
import subprocess
import threading
import time
from typing import TYPE_CHECKING

from proxy_probe import cli, cli_pool, cli_stages, prober_liveness
from proxy_probe.cli_runtime import RuntimeContext
from proxy_probe.models import RESULT_DEAD, EngineType, ProbeOutcome, ProbeTimeouts, Server

if TYPE_CHECKING:
    from pathlib import Path


class _FakePipe:
    def write(self, _data: bytes) -> int:
        return len(_data)

    def readline(self) -> bytes:
        return b""

    def close(self) -> None:
        return None


class _FakePopen:
    def __init__(self, *_args: object, **_kwargs: object) -> None:
        self.stdin = _FakePipe()
        self.stdout = _FakePipe()
        self.returncode: int | None = None

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.returncode = 0

    def kill(self) -> None:
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        _ = timeout
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


def _make_server(idx: int, *, note: str = "") -> Server:
    return Server(
        group_id=1,
        group_name="g",
        name=f"srv-{idx}",
        engine=EngineType.SINGBOX,
        server="198.51.100.1",
        server_port=443 + idx,
        import_obj={
            "type": "vless",
            "server": "198.51.100.1",
            "server_port": 443 + idx,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "tls": {"enabled": True, "server_name": "example.com"},
        },
        source="fresh",
        index=idx,
        result=RESULT_DEAD if note else "",
        note=note,
    )


def test_run_liveness_batch_respects_max_workers(monkeypatch) -> None:
    lock = threading.Lock()
    active = 0
    peak = 0

    def _fake_probe(*_args: object, **_kwargs: object) -> ProbeOutcome:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.05)
        with lock:
            active -= 1
        return ProbeOutcome(result=RESULT_DEAD, note="mock")

    monkeypatch.setattr(subprocess, "Popen", _FakePopen)
    monkeypatch.setattr(prober_liveness.prober_sandbox, "wait_port", lambda *_a, **_kw: True)
    monkeypatch.setattr(prober_liveness, "_probe_open_liveness_port", _fake_probe)

    objs = [_make_server(i).import_obj for i in range(5)]
    outcomes = prober_liveness.run_liveness_batch(
        engine_bin="sing-box",
        is_xray=False,
        import_objs=objs,
        timeouts=ProbeTimeouts(),
        max_workers=2,
        max_per_host=0,
        max_per_sni=0,
    )
    assert len(outcomes) == 5
    assert peak <= 2


def test_termination_handler_sets_stop_event_and_restores_previous() -> None:
    prev = signal.getsignal(signal.SIGTERM)
    stop_event = threading.Event()
    state = cli._TerminationSignalState()

    with cli._install_termination_handler(stop_event, state):
        installed = signal.getsignal(signal.SIGTERM)
        assert callable(installed)
        assert installed is not prev
        installed(signal.SIGTERM, None)
        assert stop_event.is_set()
        assert state.signum == signal.SIGTERM

    assert signal.getsignal(signal.SIGTERM) is prev


def test_run_liveness_stage_stops_promptly_on_stop_event(monkeypatch, tmp_path: Path) -> None:
    stop_event = threading.Event()
    release_event = threading.Event()
    flushed: list[int] = []

    def _slow_worker(*_args: object, **_kwargs: object) -> list[ProbeOutcome]:
        release_event.wait(timeout=5.0)
        return [ProbeOutcome(result=RESULT_DEAD, note="mock")]

    monkeypatch.setattr(cli_stages, "_liveness_batch_worker", _slow_worker)

    ctx = RuntimeContext(
        agy_bin="",
        agy_model=None,
        agy_concurrency=1,
        initial_circuit_breaker=None,
        cache=None,
        cache_path=tmp_path / "results.json",
        ttl_map={},
        import_path=tmp_path / "ok.txt",
        ver_sb="1.0",
        ver_xr="1.0",
        sb_exe=tmp_path / "sing-box",
        xr_exe=tmp_path / "xray",
        out_dir=tmp_path,
        batch_size=1,
    )
    servers = [_make_server(1), _make_server(2)]

    timer = threading.Timer(0.15, stop_event.set)
    timer.start()
    try:
        t0 = time.monotonic()
        res = cli_stages._run_liveness_stage(
            servers,
            jobs=1,
            timeouts=ProbeTimeouts(),
            ctx=ctx,
            stop_event=stop_event,
            registry=cli_stages.ProcessRegistry(),
            on_checkpoint=lambda items: flushed.append(len(items)),
        )
        elapsed = time.monotonic() - t0
    finally:
        timer.cancel()
        release_event.set()

    assert res.interrupted is True
    assert elapsed < 2.0
    assert flushed == []


def test_execute_probe_pool_skips_unsettled_dpi_candidates_on_interrupt(monkeypatch, tmp_path: Path) -> None:
    stop_event = threading.Event()
    dpi_srv = _make_server(1, note="preflight: timeout")

    monkeypatch.setattr(
        cli_pool,
        "_run_liveness_stage",
        lambda *_a, **_kw: cli_stages._StageResult(servers=[], count=0, interrupted=True),
    )

    ctx = RuntimeContext(
        agy_bin="",
        agy_model=None,
        agy_concurrency=1,
        initial_circuit_breaker=None,
        cache=None,
        cache_path=tmp_path / "results.json",
        ttl_map={},
        import_path=tmp_path / "ok.txt",
        ver_sb="1.0",
        ver_xr="1.0",
        sb_exe=tmp_path / "sing-box",
        xr_exe=tmp_path / "xray",
        out_dir=tmp_path,
        use_tcp_prefilter=False,
        chain=True,
    )

    summary = cli_pool._execute_probe_pool(
        to_probe=[dpi_srv],
        jobs=1,
        timeouts=ProbeTimeouts(),
        ctx=ctx,
        print_timeout="60s",
        stop_event=stop_event,
    )
    assert summary.interrupted is True
    assert dpi_srv.cache_key in summary.stage3_skipped_keys
