"""Структурированное логирование (loguru), прогресс (tqdm) и сквозная санитизация секретов."""

from __future__ import annotations

import json
import re
import sys
import time
import urllib.parse
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

from loguru import logger
from tqdm import tqdm

from .gist import mask_gist_id

_DEFAULT_LOG_ROTATION = "10 MB"
_DEFAULT_LOG_RETENTION = 3
_REDACTED = "***"
_URL_PREFIX = "<redacted-url>"

_RE_GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})\b")
_RE_BEARER = re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._\-+/=]{8,}")
_RE_GIST_ID_URL = re.compile(
    r"(https?://(?:gist\.githubusercontent\.com/[^/\s]+|api\.github\.com/gists)/)([0-9a-fA-F]{16,64})"
)
_RE_URL_WITH_AUTH = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@:]+:[^\s/@]+@)([^\s/]+)")
_RE_KV_SECRET = re.compile(
    r"(?i)\b(token|password|passwd|secret|api_key|private_key|authorization)\b(\s*[=:]\s*)([^\s,;\"'&]+)"
)
_RE_QUERY_SECRET = re.compile(r"(?i)([?&](?:token|key|secret|auth|password)=)([^&\s]+)")

_REDACTED_EXTRA_KEYS: frozenset[str] = frozenset({
    "token",
    "github_token",
    "gh_token",
    "password",
    "passwd",
    "private_key",
    "secret",
    "authorization",
    "api_key",
})
_URL_EXTRA_KEYS: frozenset[str] = frozenset({"url", "sub_url", "subscription_url"})


class LogLevel(StrEnum):
    TRACE = "TRACE"
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True, slots=True)
class LoggingState:
    stderr_level: LogLevel
    stderr_handler_id: int
    file_handler_id: int | None
    log_file: Path | None
    is_tty: bool


def parse_log_level(raw: str | None, default: LogLevel = LogLevel.INFO) -> LogLevel:
    """Валидирует строковый уровень логирования."""
    if raw is None or not raw.strip():
        return default
    norm = raw.strip().upper()
    try:
        return LogLevel(norm)
    except ValueError as exc:
        allowed = ", ".join(item.value for item in LogLevel)
        raise ValueError(f"Некорректный уровень логирования {raw!r}; допустимо: {allowed}") from exc


def mask_url_secrets(url: str) -> str:
    """Маскирует учётные данные, путь и query-параметры URL (оставляя только схему и хост)."""
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme == "file":
        fname = Path(parsed.path).name
        return f"file:///.../{fname}" if fname else f"file:///{_URL_PREFIX}"
    if scheme in {"http", "https"} and parsed.hostname:
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        port_part = f":{parsed.port}" if parsed.port else ""
        has_tail = bool(
            (parsed.path and parsed.path != "/")
            or parsed.query
            or parsed.fragment
            or parsed.username
            or parsed.password
        )
        suffix = "/..." if has_tail else ""
        return f"{scheme}://{host}{port_part}{suffix}"
    return _URL_PREFIX


def sanitize_log_text(text: str) -> str:
    """Маскирует токены GitHub, Gist ID в URL, креды в URL и ключевые поля в тексте."""
    if not text:
        return ""
    out = _RE_GITHUB_TOKEN.sub(_REDACTED, text)
    out = _RE_BEARER.sub(rf"\1 {_REDACTED}", out)
    out = _RE_GIST_ID_URL.sub(lambda m: f"{m.group(1)}{mask_gist_id(m.group(2))}", out)
    out = _RE_URL_WITH_AUTH.sub(rf"\1{_REDACTED}@\3", out)
    out = _RE_QUERY_SECRET.sub(rf"\1{_REDACTED}", out)
    return _RE_KV_SECRET.sub(rf"\1\2{_REDACTED}", out)


def sanitize_extra_value(value: Any, *, key_hint: str = "") -> Any:
    """Рекурсивно санитизирует значения структурированного контекста extra."""
    key_norm = key_hint.strip().lower()
    if key_norm in _REDACTED_EXTRA_KEYS:
        return _REDACTED if value not in (None, "") else value
    if key_norm in _URL_EXTRA_KEYS and isinstance(value, str):
        return mask_url_secrets(value)
    if isinstance(value, str):
        return sanitize_log_text(value)
    if isinstance(value, dict):
        return {k: sanitize_extra_value(v, key_hint=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_extra_value(v) for v in value]
    if isinstance(value, tuple):
        return tuple(sanitize_extra_value(v) for v in value)
    return value


def _sanitize_record(record: Any) -> None:
    record["message"] = sanitize_log_text(str(record["message"]))
    extra = record["extra"]
    for key in list(extra.keys()):
        extra[key] = sanitize_extra_value(extra[key], key_hint=str(key))


def _format_extra_value(val: Any) -> str:
    if isinstance(val, (dict, list, tuple)):
        return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
    return str(val).replace("\r", " ").replace("\n", " ")


def _format_stderr_record(record: Any) -> str:
    extra = record["extra"]
    extra_parts: list[str] = []
    for k, v in extra.items():
        if v is None or v == "":
            continue
        raw_pair = f"{k}={_format_extra_value(v)}"
        safe_pair = raw_pair.replace("{", "{{").replace("}", "}}")
        extra_parts.append(safe_pair)
    extra_suffix = f" | {' '.join(extra_parts)}" if extra_parts else ""
    exc_suffix = "\n{exception}" if record["exception"] is not None else "\n"
    return "{time:YYYY-MM-DD HH:mm:ss} | {level:<7} | {message}" + extra_suffix + exc_suffix


def configure_logging(
    *,
    level: LogLevel | str = LogLevel.INFO,
    log_file: Path | None = None,
    is_tty: bool | None = None,
    stderr_stream: Any = None,
) -> LoggingState:
    """Настраивает loguru: stderr (по уровню CLI) и опциональный ротируемый JSONL (DEBUG)."""
    resolved_level = level if isinstance(level, LogLevel) else parse_log_level(level)
    tty = bool(sys.stderr and sys.stderr.isatty()) if is_tty is None else is_tty

    logger.remove()
    logger.configure(patcher=_sanitize_record)

    def _stderr_sink(msg: Any) -> None:
        stream = stderr_stream if stderr_stream is not None else sys.stderr
        text = str(msg)
        if tty:
            tqdm.write(text, file=stream, end="")
        else:
            stream.write(text)
            if hasattr(stream, "flush"):
                stream.flush()

    stderr_id = logger.add(
        _stderr_sink,
        level=resolved_level.value,
        format=_format_stderr_record,
        colorize=False,
        catch=True,
    )

    file_id: int | None = None
    resolved_file: Path | None = None
    if log_file is not None:
        resolved_file = Path(log_file)
        resolved_file.parent.mkdir(parents=True, exist_ok=True)
        file_id = logger.add(
            resolved_file,
            level=LogLevel.DEBUG.value,
            rotation=_DEFAULT_LOG_ROTATION,
            retention=_DEFAULT_LOG_RETENTION,
            encoding="utf-8",
            serialize=True,
            enqueue=False,
            catch=True,
        )

    return LoggingState(
        stderr_level=resolved_level,
        stderr_handler_id=stderr_id,
        file_handler_id=file_id,
        log_file=resolved_file,
        is_tty=tty,
    )


def make_progress_bar(
    *,
    total: int,
    desc: str,
    unit: str = "it",
    is_tty: bool | None = None,
    file: Any = None,
) -> Any:
    """Создаёт tqdm с dynamic_ncols=True и автоматическим отключением в non-TTY (systemd)."""
    tty = bool(sys.stderr and sys.stderr.isatty()) if is_tty is None else is_tty
    return tqdm(
        total=total,
        desc=desc,
        unit=unit,
        dynamic_ncols=True,
        disable=not tty,
        file=file if file is not None else sys.stderr,
    )


class ProgressCheckpointTracker:
    """Периодически пишет INFO-чекпоинты прогресса в non-TTY (когда tqdm отключён)."""

    def __init__(
        self,
        *,
        stage: str,
        total: int,
        interval_s: float = 30.0,
        is_tty: bool | None = None,
        clock: Callable[[], float] = time.monotonic,
        initial_completed: int = 0,
    ) -> None:
        if total < 0:
            raise ValueError("total должен быть неотрицательным")
        if interval_s <= 0:
            raise ValueError("interval_s должен быть положительным")
        self.stage = stage
        self.total = total
        self.interval_s = interval_s
        self.is_tty = bool(sys.stderr and sys.stderr.isatty()) if is_tty is None else is_tty
        self._clock = clock
        self._initial_completed = max(0, initial_completed)
        self._started_at = clock()
        self._last_logged_at = self._started_at

    def maybe_log(self, completed: int, **extra_fields: Any) -> bool:
        """Логирует прогресс в non-TTY по интервалу времени или при завершении; возвращает True при записи."""
        if self.is_tty or self.total <= 0:
            return False
        now = self._clock()
        done = completed >= self.total
        if not done and (now - self._last_logged_at) < self.interval_s:
            return False
        self._last_logged_at = now
        raw_elapsed = max(0.0, now - self._started_at)
        elapsed_s = round(raw_elapsed, 1)
        session_done = max(0, completed - self._initial_completed)
        eta_s: float | None = None
        if done:
            eta_s = 0.0
        elif session_done > 0 and raw_elapsed > 0.0:
            remaining = max(0, self.total - completed)
            eta_s = round(remaining * (raw_elapsed / session_done), 1)
        logger.bind(
            stage=self.stage,
            completed=completed,
            total=self.total,
            elapsed_s=elapsed_s,
            eta_s=eta_s,
            **extra_fields,
        ).info("Прогресс этапа")
        return True


__all__ = [
    "LogLevel",
    "LoggingState",
    "ProgressCheckpointTracker",
    "configure_logging",
    "make_progress_bar",
    "mask_url_secrets",
    "parse_log_level",
    "sanitize_extra_value",
    "sanitize_log_text",
]
