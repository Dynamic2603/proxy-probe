"""AGY CLI: поиск модели, запуск agy-проб и геоблок-классификация (вынесено из prober.py)."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections import deque
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from loguru import logger

from . import prober_liveness
from .models import (
    BLOCK_MARKERS,
    DEAD_PATTERNS,
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    RESULT_UNKNOWN,
    UNKNOWN_PATTERNS,
    WEB_STATUS_BLOCKED,
    WEB_STATUS_CAPTCHA,
    AgyCliResult,
    AgyHealthStatus,
    GeminiGeoStatus,
    ProbeOutcome,
    ProbeTimeouts,
    QuotaInfo,
    parse_quota_info,
)
from .prober_http import web_probe
from .prober_liveness import _probe_open_liveness_port
from .prober_sandbox import (
    ProcessRegistry,
    _is_cancelled,
    _normalize_timeouts,
    sandbox_engine,
    scale_chain_timeouts,
)

if TYPE_CHECKING:
    from .prober_geo import IpGeoCheckCache

AGY_PROMPT = "Reply with only the word OK"


AGY_PRINT_TIMEOUT_DEFAULT = "60s"


class QuotaCircuitBreaker:
    """Потокобезопасный автомат аварийного отключения при исчерпании глобальной квоты."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason: str = ""

    def trip(self, reason: str = "") -> None:
        with self._lock:
            if not self._event.is_set():
                self._reason = reason or "квота agy исчерпана"
                self._event.set()

    @property
    def is_tripped(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        with self._lock:
            return self._reason




def find_agy_bin() -> str:
    env_bin = os.environ.get("AGY_BIN")
    if env_bin and Path(env_bin).is_file():
        return str(Path(env_bin).resolve())
    for name in ("agy", "agy.exe"):
        w = shutil.which(name)
        if w:
            return str(Path(w).resolve())
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidate = Path(local_app) / "agy" / "bin" / "agy.exe"
        if candidate.is_file():
            return str(candidate.resolve())
    home_candidate = Path.home() / "AppData" / "Local" / "agy" / "bin" / "agy.exe"
    if home_candidate.is_file():
        return str(home_candidate.resolve())
    return "agy"


@cache
def get_default_agy_bin() -> str:
    return find_agy_bin()


FLASH_PREFERENCE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"flash.*low", re.IGNORECASE),
    re.compile(r"flash.*medium", re.IGNORECASE),
    re.compile(r"flash", re.IGNORECASE),
    re.compile(r"hydrogen.*low", re.IGNORECASE),
    re.compile(r"hydrogen.*medium", re.IGNORECASE),
    re.compile(r"hydrogen", re.IGNORECASE),
]


def resolve_lightest_flash_model(model_names: list[str]) -> str | None:
    """Выбирает наиболее экономичную модель (приоритет: flash -> hydrogen, low -> medium -> любая)."""
    for pat in FLASH_PREFERENCE_PATTERNS:
        for name in model_names:
            if pat.search(name):
                return name
    return None


def _query_agy_models_cli(agy_bin: str) -> list[str]:
    try:
        proc = subprocess.run(
            [agy_bin, "models"],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            names: list[str] = []
            for raw_line in proc.stdout.splitlines():
                line = raw_line.strip()
                if not line or line.lower().startswith("fetching"):
                    continue
                parts = line.split()
                if parts:
                    first_part, *_ = parts
                    names.append(first_part)
            return names
    except (OSError, subprocess.SubprocessError):
        pass
    return []


def detect_best_agy_model(agy_bin: str, cache: Any = None) -> str | None:
    """Определяет наилучшую легковесную модель через 'agy models' с поддержкой кэша метаданных (P.7)."""
    env_model = os.environ.get("AGY_MODEL")
    if env_model:
        return env_model.strip()

    if cache is not None:
        with contextlib.suppress(TypeError, ValueError):
            cached_model = cache.get_meta("best_model")
            saved_at = float(cache.get_meta("best_model_saved_at", 0))
            if cached_model and isinstance(cached_model, str) and (time.time() - saved_at < 86400):
                return cached_model

    names = _query_agy_models_cli(agy_bin)
    matched = resolve_lightest_flash_model(names)

    if matched and cache is not None:
        with contextlib.suppress(OSError, TypeError, ValueError):
            cache.set_meta("best_model", matched)
            cache.set_meta("best_model_saved_at", time.time())
            cache.save()
    return matched


def check_agy_health(
    agy_bin: str,
    model: str | None = None,
    timeout: float = 15.0,
) -> AgyHealthStatus:
    """Быстрая проверка доступности квоты agy перед запуском пула."""
    cmd = [
        agy_bin,
        "-p",
        AGY_PROMPT,
        "--print-timeout",
        "10s",
        "--disable-slash-commands",
        "--output-format",
        "text",
    ]
    if model:
        cmd.extend(["--model", model])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
        quota_info = parse_quota_info(combined)
        if quota_info.is_exhausted:
            return AgyHealthStatus(healthy=False, quota_info=quota_info)
        return AgyHealthStatus(healthy=True, quota_info=quota_info)
    except (OSError, subprocess.SubprocessError):
        return AgyHealthStatus(healthy=True, quota_info=QuotaInfo(is_exhausted=False))


def classify_agy(out: str, rc: int) -> str:
    out_lower = out.lower()
    if any(m.lower() in out_lower for m in BLOCK_MARKERS):
        return RESULT_BLOCK
    for p in UNKNOWN_PATTERNS:
        if p.lower() in out_lower:
            return RESULT_UNKNOWN
    for p in DEAD_PATTERNS:
        p_lower = p.lower()
        if p_lower == "eof":
            if re.search(r"\beof\b", out_lower):
                return RESULT_DEAD
        elif p_lower in out_lower:
            return RESULT_DEAD
    if rc < 0:
        return RESULT_DEAD
    if rc != 0 or not out.strip():
        return RESULT_UNKNOWN
    return RESULT_OK


def agy_probe(
    port: int,
    agy_bin: str,
    print_timeout: str,
    total_timeout: float,
    model: str | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
) -> AgyCliResult:
    if stop_event is not None and stop_event.is_set():
        return AgyCliResult(output="", returncode=-1)
    env = dict(os.environ)
    proxy_url = f"http://127.0.0.1:{port}"
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[key] = proxy_url
    for key in ("NO_PROXY", "no_proxy"):
        env[key] = ""
    cmd = [
        agy_bin,
        "-p",
        AGY_PROMPT,
        "--print-timeout",
        print_timeout,
        "--disable-slash-commands",
        "--output-format",
        "text",
    ]
    if model:
        cmd.extend(["--model", model])
    with tempfile.TemporaryDirectory(prefix="pxp_probe_", ignore_cleanup_errors=True) as cwd:
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=cwd,
                env=env,
            )
            if registry is not None:
                registry.register(proc)
            try:
                comm_pair = proc.communicate(timeout=total_timeout)
                stdout_data, stderr_data = comm_pair
                if stop_event is not None and stop_event.is_set():
                    return AgyCliResult(output="", returncode=-1)
                out_txt = stdout_data.decode("utf-8", errors="replace").strip() if stdout_data else ""
                err_txt = stderr_data.decode("utf-8", errors="replace").strip() if stderr_data else ""
                combined = f"{out_txt}\n{err_txt}" if out_txt and err_txt else (out_txt or err_txt)
                return AgyCliResult(output=combined, returncode=proc.returncode)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    proc.communicate()
                return AgyCliResult(output="", returncode=-1)
            finally:
                if registry is not None:
                    registry.unregister(proc)
        except OSError as e:
            return AgyCliResult(output=str(e), returncode=-2)


def _format_agy_note(atext: str, arc: int, probe_timeout: float) -> str:
    raw_text = " ".join((atext or "").strip().split())
    if arc == -1:
        return f"таймаут agy ({probe_timeout:.0f}с)"
    if arc == -2:
        return f"ошибка запуска agy: {raw_text}"
    if raw_text:
        return raw_text[:250]
    if arc != 0:
        return f"rc={arc} (нет вывода)"
    return ""


def _probe_agy_on_open_port(
    port: int,
    base_outcome: ProbeOutcome,
    tm: ProbeTimeouts,
    resolved_agy_bin: str,
    print_timeout: str,
    agy_model: str | None,
    agy_semaphore: threading.Semaphore | None,
    circuit_breaker: QuotaCircuitBreaker | None,
    stop_event: threading.Event | None,
    registry: ProcessRegistry | None,
    use_geo_precheck: bool,
    check_web: bool,
    geo_cache: IpGeoCheckCache | None = None,
) -> ProbeOutcome:
    tm = scale_chain_timeouts(tm, via_chain=base_outcome.via_chain)
    if use_geo_precheck:
        if geo_cache is not None and base_outcome.ip_out:
            pre = geo_cache.get_or_probe(
                base_outcome.ip_out,
                lambda: prober_liveness.geo_precheck(port, tm.geo_precheck),
            )
        else:
            pre = prober_liveness.geo_precheck(port, tm.geo_precheck)
        if pre.status == GeminiGeoStatus.BLOCKED or pre.blocked:
            return ProbeOutcome(
                result=RESULT_BLOCK,
                note=f"геоблок (быстрый precheck: {pre.reason})",
                latency_ms=base_outcome.latency_ms,
                country=base_outcome.country,
                ip_out=base_outcome.ip_out,
                country_code=base_outcome.country_code,
                city=base_outcome.city,
                org=base_outcome.org,
                web_status=WEB_STATUS_BLOCKED,
                ingress_country_code=base_outcome.ingress_country_code,
                ingress_ip=base_outcome.ingress_ip,
                via_chain=base_outcome.via_chain,
            )

    if circuit_breaker is not None and circuit_breaker.is_tripped:
        return ProbeOutcome(
            result=RESULT_ALIVE,
            note="пропущено (квота agy исчерпана)",
            latency_ms=base_outcome.latency_ms,
            country=base_outcome.country,
            ip_out=base_outcome.ip_out,
            country_code=base_outcome.country_code,
            city=base_outcome.city,
            org=base_outcome.org,
            ingress_country_code=base_outcome.ingress_country_code,
            ingress_ip=base_outcome.ingress_ip,
            via_chain=base_outcome.via_chain,
        )

    try:
        if agy_semaphore is not None:
            with agy_semaphore:
                cli_res = agy_probe(
                    port,
                    resolved_agy_bin,
                    print_timeout,
                    tm.probe,
                    model=agy_model,
                    stop_event=stop_event,
                    registry=registry,
                )
        else:
            cli_res = agy_probe(
                port,
                resolved_agy_bin,
                print_timeout,
                tm.probe,
                model=agy_model,
                stop_event=stop_event,
                registry=registry,
            )
    except Exception as e:
        logger.bind(stage="agy", ip_out=base_outcome.ip_out, error=str(e)).warning("Ошибка запуска agy")
        return ProbeOutcome(
            result=RESULT_ALIVE,
            note=f"agy: {e}"[:160],
            latency_ms=base_outcome.latency_ms,
            country=base_outcome.country,
            ip_out=base_outcome.ip_out,
            country_code=base_outcome.country_code,
            city=base_outcome.city,
            org=base_outcome.org,
            ingress_country_code=base_outcome.ingress_country_code,
            ingress_ip=base_outcome.ingress_ip,
            via_chain=base_outcome.via_chain,
        )

    if _is_cancelled(stop_event):
        return ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=base_outcome.via_chain)

    quota_info = parse_quota_info(cli_res.output or "")
    if quota_info.is_exhausted:
        if circuit_breaker is not None:
            circuit_breaker.trip(quota_info.clean_note)
        result: str = RESULT_ALIVE
        note = quota_info.clean_note
        logger.bind(stage="agy", reset_after=quota_info.reset_after).warning("Исчерпана квота agy")
    else:
        classified = classify_agy(cli_res.output or "", cli_res.returncode)
        result = classified if classified in (RESULT_OK, RESULT_BLOCK) else RESULT_ALIVE
        note = _format_agy_note(cli_res.output or "", cli_res.returncode, tm.probe)
        logger.bind(
            stage="agy",
            result=result,
            ip_out=base_outcome.ip_out,
            via_chain=base_outcome.via_chain,
            note=note,
        ).debug("Результат agy-проверки")

    web_status = ""
    if check_web and result == RESULT_OK:
        w_res = web_probe(port, tm.web_check)
        web_status = w_res.status
        if web_status == WEB_STATUS_CAPTCHA:
            note = f"{note} [captcha]".strip() if note else "captcha (google.com/sorry)"

    return ProbeOutcome(
        result=result,
        note=note,
        latency_ms=base_outcome.latency_ms,
        country=base_outcome.country,
        ip_out=base_outcome.ip_out,
        country_code=base_outcome.country_code,
        city=base_outcome.city,
        org=base_outcome.org,
        web_status=web_status,
        ingress_country_code=base_outcome.ingress_country_code,
        ingress_ip=base_outcome.ingress_ip,
        via_chain=base_outcome.via_chain,
    )


def run_agy_probe(
    engine_bin: str,
    is_xray: bool,
    import_obj: dict[str, Any],
    port: int,
    base_outcome: ProbeOutcome | None = None,
    timeouts: ProbeTimeouts | dict[str, float] | None = None,
    agy_bin: str | None = None,
    print_timeout: str = AGY_PRINT_TIMEOUT_DEFAULT,
    agy_model: str | None = None,
    agy_semaphore: threading.Semaphore | None = None,
    circuit_breaker: QuotaCircuitBreaker | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
    use_geo_precheck: bool = True,
    check_web: bool = False,
    extra_outbounds: list[dict[str, Any]] | None = None,
    chain_port: int | None = None,
    geo_cache: IpGeoCheckCache | None = None,
) -> ProbeOutcome:
    """Stage 2 / Stage 3c: проверяет живой прокси-сервер на доступность Gemini API (agy)."""
    via_chain = chain_port is not None or (base_outcome.via_chain if base_outcome else False)
    base = base_outcome or ProbeOutcome(result=RESULT_ALIVE, via_chain=via_chain)
    if _is_cancelled(stop_event):
        return ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=via_chain)

    tm = _normalize_timeouts(timeouts)
    resolved_agy_bin = agy_bin or get_default_agy_bin()
    with sandbox_engine(
        engine_bin=engine_bin,
        is_xray=is_xray,
        import_obj=import_obj,
        port=port,
        start_timeout=tm.start,
        stop_event=stop_event,
        registry=registry,
        extra_outbounds=extra_outbounds,
        chain_port=chain_port,
    ) as sandbox_state:
        started, err_note = sandbox_state
        if not started:
            return ProbeOutcome(
                result=RESULT_ALIVE,
                note=err_note,
                latency_ms=base.latency_ms,
                country=base.country,
                ip_out=base.ip_out,
                country_code=base.country_code,
                city=base.city,
                org=base.org,
                ingress_country_code=base.ingress_country_code,
                ingress_ip=base.ingress_ip,
                via_chain=via_chain,
            )

        return _probe_agy_on_open_port(
            port=port,
            base_outcome=base,
            tm=tm,
            resolved_agy_bin=resolved_agy_bin,
            print_timeout=print_timeout,
            agy_model=agy_model,
            agy_semaphore=agy_semaphore,
            circuit_breaker=circuit_breaker,
            stop_event=stop_event,
            registry=registry,
            use_geo_precheck=use_geo_precheck,
            check_web=check_web,
            geo_cache=geo_cache,
        )


def run_probe(
    engine_bin: str,
    is_xray: bool,
    import_obj: dict[str, Any],
    port: int,
    timeouts: ProbeTimeouts | dict[str, float] | None = None,
    agy_bin: str | None = None,
    print_timeout: str = AGY_PRINT_TIMEOUT_DEFAULT,
    agy_model: str | None = None,
    agy_semaphore: threading.Semaphore | None = None,
    circuit_breaker: QuotaCircuitBreaker | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
    use_geo_precheck: bool = True,
    check_web: bool = False,
    extra_outbounds: list[dict[str, Any]] | None = None,
    chain_port: int | None = None,
    use_payload_check: bool = True,
) -> ProbeOutcome:
    """Выполняет комбинированную проверку (Liveness + AGY) в рамках одного запуска песочницы."""
    via_chain = chain_port is not None
    if _is_cancelled(stop_event):
        return ProbeOutcome(result=RESULT_DEAD, note="проверка отменена", via_chain=via_chain)

    tm = _normalize_timeouts(timeouts)
    resolved_agy_bin = agy_bin or get_default_agy_bin()
    eng_logs: deque[str] = deque(maxlen=30)
    with sandbox_engine(
        engine_bin=engine_bin,
        is_xray=is_xray,
        import_obj=import_obj,
        port=port,
        start_timeout=tm.start,
        stop_event=stop_event,
        registry=registry,
        extra_outbounds=extra_outbounds,
        chain_port=chain_port,
        log_buffer=eng_logs,
    ) as sandbox_state:
        started, err_note = sandbox_state
        if not started:
            return ProbeOutcome(result=RESULT_DEAD, note=err_note, via_chain=via_chain)

        base = _probe_open_liveness_port(
            port,
            import_obj,
            tm,
            stop_event,
            via_chain,
            use_payload_check=use_payload_check,
            engine_logs=eng_logs,
        )
        if base.result != RESULT_ALIVE:
            return base
        return _probe_agy_on_open_port(
            port=port,
            base_outcome=base,
            tm=tm,
            resolved_agy_bin=resolved_agy_bin,
            print_timeout=print_timeout,
            agy_model=agy_model,
            agy_semaphore=agy_semaphore,
            circuit_breaker=circuit_breaker,
            stop_event=stop_event,
            registry=registry,
            use_geo_precheck=use_geo_precheck,
            check_web=check_web,
        )
