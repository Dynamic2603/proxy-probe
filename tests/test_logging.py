from __future__ import annotations

import io
import json
from typing import TYPE_CHECKING

import pytest
from loguru import logger

from proxy_probe.logging import (
    LogLevel,
    ProgressCheckpointTracker,
    configure_logging,
    make_progress_bar,
    mask_url_secrets,
    parse_log_level,
    sanitize_extra_value,
    sanitize_log_text,
)

if TYPE_CHECKING:
    from pathlib import Path


def test_parse_log_level() -> None:
    assert parse_log_level(None) == LogLevel.INFO
    assert parse_log_level("  debug ") == LogLevel.DEBUG
    assert parse_log_level("warning") == LogLevel.WARNING
    with pytest.raises(ValueError, match="Некорректный уровень логирования"):
        parse_log_level("verbose")


def test_mask_url_secrets_and_sanitize_log_text() -> None:
    assert mask_url_secrets("https://sub.example.com/aC05gZcbU4zRWamH?token=abc") == "https://sub.example.com/..."
    auth_url = "https://user:pass@example.org:8443/sub"  # pragma: allowlist secret
    assert mask_url_secrets(auth_url) == "https://example.org:8443/..."
    assert mask_url_secrets("https://example.org") == "https://example.org"
    assert mask_url_secrets("file:///opt/proxy-probe/subscriptions.json") == "file:///.../subscriptions.json"
    assert mask_url_secrets("ftp://bad.host/x") == "<redacted-url>"

    raw = (
        "token=ghp_1234567890abcdef123456 "  # pragma: allowlist secret
        "Bearer abcdefghijklmnop "  # pragma: allowlist secret
        "https://gist.githubusercontent.com/u/ae7c898aae560906ba5ec3a0357fe53f/raw/a.txt "
        "password=super_secret_value"  # pragma: allowlist secret
    )
    cleaned = sanitize_log_text(raw)
    assert "ghp_1234567890abcdef123456" not in cleaned
    assert "abcdefghijklmnop" not in cleaned
    assert "ae7c898aae560906ba5ec3a0357fe53f" not in cleaned  # pragma: allowlist secret
    assert "ae7c...e53f" in cleaned
    assert "super_secret_value" not in cleaned

    extra_clean = sanitize_extra_value(
        {
            "token": "secret123",  # pragma: allowlist secret
            "sub_url": "https://sub.example.net/secret/path",
            "host": "1.2.3.4",
            "items": ["gho_secret_token_987654", {"password": "p1"}],  # pragma: allowlist secret
        }
    )
    assert extra_clean["token"] == "***"
    assert extra_clean["sub_url"] == "https://sub.example.net/..."
    assert extra_clean["host"] == "1.2.3.4"
    assert extra_clean["items"] == ["***", {"password": "***"}]


def test_configure_logging_stderr_and_jsonl_file(tmp_path: Path) -> None:
    buf = io.StringIO()
    log_path = tmp_path / "logs" / "proxy-probe.jsonl"
    state = configure_logging(
        level=LogLevel.INFO,
        log_file=log_path,
        is_tty=False,
        stderr_stream=buf,
    )

    def _raise_boom() -> None:
        raise RuntimeError("boom <urlopen>")

    try:
        assert state.stderr_level == LogLevel.INFO
        assert state.log_file == log_path

        logger.bind(stage="stage1", sub_url="https://sub.example.com/my-secret").debug(
            "Деталь сервера token=ghp_abcdef1234567890"  # pragma: allowlist secret
        )
        logger.bind(stage="stage1", ok_count=4).info("Этап завершён {ok}")
        try:
            _raise_boom()
        except RuntimeError:
            logger.bind(token="ghp_should_mask").exception("Ошибка проверки")  # pragma: allowlist secret
        logger.complete()
    finally:
        logger.remove()

    stderr_txt = buf.getvalue()
    assert "Этап завершён {ok}" in stderr_txt
    assert "stage=stage1" in stderr_txt
    assert "ok_count=4" in stderr_txt
    assert "Деталь сервера" not in stderr_txt
    assert "Ошибка проверки" in stderr_txt
    assert "RuntimeError: boom <urlopen>" in stderr_txt
    assert "ghp_should_mask" not in stderr_txt

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 3
    records = [json.loads(ln)["record"] for ln in lines]
    first_rec, second_rec, third_rec = records
    assert first_rec["level"]["name"] == "DEBUG"
    assert "ghp_abcdef1234567890" not in first_rec["message"]
    assert first_rec["extra"]["sub_url"] == "https://sub.example.com/..."
    assert second_rec["extra"]["ok_count"] == 4
    assert third_rec["exception"] is not None
    assert third_rec["extra"]["token"] == "***"


def test_make_progress_bar_non_tty_silent_and_checkpoints() -> None:
    err_buf = io.StringIO()
    pbar = make_progress_bar(total=4, desc="Stage 1", unit="srv", is_tty=False, file=err_buf)
    pbar.update(2)
    pbar.set_postfix_str("AO: 1 | D: 1")
    pbar.update(2)
    pbar.close()
    assert err_buf.getvalue() == ""

    log_buf = io.StringIO()
    configure_logging(level=LogLevel.INFO, is_tty=False, stderr_stream=log_buf)
    try:
        ticks = iter([0.0, 10.0, 31.0, 35.0])
        tracker = ProgressCheckpointTracker(
            stage="stage1",
            total=10,
            interval_s=30.0,
            is_tty=False,
            clock=lambda: next(ticks),
        )
        assert tracker.maybe_log(3, ok=1) is False
        assert tracker.maybe_log(6, ok=2) is True
        assert tracker.maybe_log(10, ok=4) is True
    finally:
        logger.remove()

    logged = log_buf.getvalue()
    assert "completed=6" in logged
    assert "completed=10" in logged
    assert "elapsed_s=31.0" in logged
    assert "eta_s=20.7" in logged
    assert "eta_s=0.0" in logged

    resumed_buf = io.StringIO()
    configure_logging(level=LogLevel.INFO, is_tty=False, stderr_stream=resumed_buf)
    try:
        res_ticks = iter([0.0, 10.0])
        res_tracker = ProgressCheckpointTracker(
            stage="stage3a",
            total=100,
            interval_s=5.0,
            is_tty=False,
            clock=lambda: next(res_ticks),
            initial_completed=90,
        )
        assert res_tracker.maybe_log(95) is True
    finally:
        logger.remove()

    assert "eta_s=10.0" in resumed_buf.getvalue()
