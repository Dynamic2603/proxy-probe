from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from proxy_probe.models import (
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_DEAD,
    RESULT_OK,
    RESULT_UNKNOWN,
    Server,
    Stage2Mode,
)
from proxy_probe.ui import (
    build_results_table,
    build_summary_panel,
    console,
    format_cached_counters,
    format_latency,
    format_live_counters,
    format_result,
    print_results_table,
)


def test_format_result() -> None:
    assert "AGY-OK" in format_result(RESULT_OK)
    assert "ALIVE" in format_result(RESULT_ALIVE)
    assert "AGY-BLOCK" in format_result(RESULT_BLOCK)
    assert "DEAD" in format_result(RESULT_DEAD)
    assert "UNKNOWN" in format_result(RESULT_UNKNOWN)
    assert "—" in format_result("")


def test_format_latency() -> None:
    assert format_latency(0) == "-"
    assert "200 мс" in format_latency(200)
    assert "800 мс" in format_latency(800)
    assert "2000 мс" in format_latency(2000)


def test_format_cached_counters() -> None:
    cached = {RESULT_OK: 32, RESULT_BLOCK: 5, RESULT_DEAD: 0}
    res = format_cached_counters(cached)
    assert res == "Из кэша: AGY-OK: 32, AGY-BLOCK: 5"

    assert format_cached_counters({}) == ""
    assert format_cached_counters({RESULT_OK: 0, RESULT_DEAD: 0}) == ""


def test_format_cached_counters_with_unique_hosts() -> None:
    cached = {RESULT_OK: 10, RESULT_BLOCK: 2}
    unique = {
        RESULT_OK: {"1.1.1.1:443", "2.2.2.2:443"},
        RESULT_BLOCK: {"3.3.3.3:443", "4.4.4.4:443"},
    }
    res = format_cached_counters(cached, unique)
    assert res == "Из кэша: AGY-OK: 10 (2 уникальных), AGY-BLOCK: 2"


def test_format_live_counters() -> None:
    counts = {
        RESULT_OK: 32,
        RESULT_ALIVE: 4,
        RESULT_BLOCK: 5,
        RESULT_DEAD: 532,
        RESULT_UNKNOWN: 1,
    }
    res = format_live_counters(counts)
    assert res == "AO: 32 | A: 4 | AB: 5 | D: 532 | U: 1"

    res_partial = format_live_counters({RESULT_OK: 10})
    assert res_partial == "AO: 10 | A: 0 | AB: 0 | D: 0"


def test_build_results_table_mode_none() -> None:
    s = Server(1, "G", "S", "sing-box", "1.1.1.1", 443, {}, "fresh", result=RESULT_OK)
    assert build_results_table([s], mode="none") is None
    with patch.object(console, "print") as mock_print:
        print_results_table([s], mode="none")
        mock_print.assert_not_called()


def test_build_results_table_mode_ok_filters_dead() -> None:
    s_ok = Server(1, "G", "S1", "sing-box", "1.1.1.1", 443, {}, "fresh", index=1, result=RESULT_OK)
    s_dead = Server(1, "G", "S2", "sing-box", "2.2.2.2", 443, {}, "fresh", index=2, result=RESULT_DEAD)

    table = build_results_table([s_ok, s_dead], mode="ok", limit=20)
    assert table is not None
    assert table.row_count == 1


def test_build_results_table_limit_caption() -> None:
    s1 = Server(1, "G", "S1", "sing-box", "1.1.1.1", 443, {}, "fresh", index=1, result=RESULT_OK)
    s2 = Server(1, "G", "S2", "sing-box", "2.2.2.2", 443, {}, "fresh", index=2, result=RESULT_OK)

    table = build_results_table([s1, s2], mode="ok", limit=1)
    assert table is not None
    assert table.row_count == 1
    assert "Показано первых 1 из 2" in str(table.caption)


def _render_panel(panel: object) -> str:
    buf = io.StringIO()
    Console(file=buf, width=220, force_terminal=False).print(panel)
    return buf.getvalue()


def test_build_summary_panel_renders_stats() -> None:
    s1 = Server(
        1,
        "G1",
        "S1",
        "sing-box",
        "1.1.1.1",
        443,
        {},
        "fresh",
        index=1,
        result=RESULT_OK,
        latency_ms=90,
        country_code="DE",
        country="🇩🇪 Германия",
        org="Hetzner Online GmbH",
    )
    s2 = Server(
        1,
        "G1",
        "S2",
        "sing-box",
        "2.2.2.2",
        443,
        {},
        "fresh",
        index=2,
        result=RESULT_DEAD,
        note="tcp: таймаут",
    )

    panel = build_summary_panel(
        servers=[s1, s2],
        cached_counts={},
        import_path=Path("proxy-ok-direct.txt"),
        nb=1,
        nx=0,
        elapsed_s=2.5,
        log_path=Path("data/proxy-probe.jsonl"),
    )
    rendered = _render_panel(panel)
    assert "AGY-OK" in rendered
    assert "DE (Германия)" in rendered
    assert "🇩🇪" not in rendered
    assert "Hetzner Online GmbH" in rendered
    assert "proxy-probe.jsonl" in rendered
    assert "report.md" not in rendered


def test_build_summary_panel_cached_header() -> None:
    s_fresh = Server(1, "G1", "S1", "sing-box", "1.1.1.1", 443, {}, "fresh", result=RESULT_OK, from_cache=False)
    s_cached = Server(1, "G1", "S2", "sing-box", "2.2.2.2", 443, {}, "db", result=RESULT_DEAD, from_cache=True)

    panel = build_summary_panel(
        servers=[s_fresh, s_cached],
        cached_counts={"DEAD": 1},
        import_path=Path("proxy-ok-direct.txt"),
        nb=1,
        nx=0,
        elapsed_s=10.0,
    )
    rendered = _render_panel(panel)
    assert "DEAD: 1" in rendered
    assert "1/2" in rendered or "2" in rendered


def test_build_summary_panel_split_export(tmp_path: Path) -> None:
    from proxy_probe.reporter import ExportCounts, SplitExportResult

    s = Server(1, "G1", "S1", "sing-box", "1.1.1.1", 443, {}, "fresh", result=RESULT_OK)
    split = SplitExportResult(
        ok_direct=ExportCounts(2, 1),
        ok_chain=ExportCounts(1, 0),
        alive_direct=ExportCounts(4, 1),
        alive_chain=ExportCounts(3, 0),
    )
    panel = build_summary_panel(
        servers=[s],
        cached_counts={},
        import_path=tmp_path / "proxy-ok-direct.txt",
        nb=3,
        nx=1,
        elapsed_s=3.0,
        split_export=split,
        out_dir=tmp_path,
    )
    rendered = _render_panel(panel)
    assert "proxy-alive-direct.txt (5)" in rendered
    assert "proxy-alive-chain.txt (3)" in rendered
    assert "proxy-ok-direct.txt (3)" in rendered
    assert "proxy-ok-chain.txt (1)" in rendered


def test_build_summary_panel_scoped_split_export(tmp_path: Path) -> None:
    from proxy_probe.reporter import ExportCounts, ScopedSplitExportResult, SplitExportResult

    s = Server(1, "G1", "S1", "sing-box", "1.1.1.1", 443, {}, "fresh", result=RESULT_OK)
    scoped = ScopedSplitExportResult(
        private=SplitExportResult(
            ok_direct=ExportCounts(1, 0),
            ok_chain=ExportCounts(2, 0),
            alive_direct=ExportCounts(3, 0),
            alive_chain=ExportCounts(4, 0),
        ),
        public=SplitExportResult(
            ok_direct=ExportCounts(5, 0),
            ok_chain=ExportCounts(6, 0),
            alive_direct=ExportCounts(7, 0),
            alive_chain=ExportCounts(8, 0),
        ),
    )
    panel = build_summary_panel(
        servers=[s],
        cached_counts={},
        import_path=tmp_path / "private" / "proxy-ok-direct.txt",
        nb=6,
        nx=0,
        elapsed_s=2.0,
        split_export=scoped,
        out_dir=tmp_path,
    )
    rendered = _render_panel(panel)
    assert "[private]" in rendered
    assert "[public]" in rendered
    assert "proxy-ok-direct.txt (1)" in rendered
    assert "proxy-ok-direct.txt (5)" in rendered


def test_select_groups_interactive_respects_default_selected(monkeypatch) -> None:
    from InquirerPy import inquirer

    from proxy_probe.models import ThroneGroup
    from proxy_probe.ui_prompts import select_groups_interactive

    class _FakePrompt:
        def __init__(self, choices) -> None:
            self._choices = choices

        def execute(self):
            return [c.value for c in self._choices if c.enabled]

    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr(inquirer, "checkbox", lambda **kwargs: _FakePrompt(kwargs["choices"]))

    groups = [
        ThroneGroup(id=1, name="G1", url=""),
        ThroneGroup(id=2, name="G2", url=""),
    ]
    res = select_groups_interactive(groups, {1: 10, 2: 5}, default_selected={2})
    assert res == {2}


def test_prompt_probe_options_interactive_custom_and_off(monkeypatch) -> None:
    from InquirerPy import inquirer

    from proxy_probe.ui_prompts import prompt_probe_options_interactive

    monkeypatch.setattr("sys.stdin.isatty", lambda: True)

    select_answers = iter(
        [
            "dead",
            Stage2Mode.TOKENLESS.value,
            ("suggested", "100.64.0.10:1080"),
            True,
            "ttl",
            Stage2Mode.AGY.value,
            ("off", None),
        ]
    )

    class _FakeSelect:
        def execute(self):
            return next(select_answers)

    monkeypatch.setattr(inquirer, "select", lambda **_kwargs: _FakeSelect())
    opts = prompt_probe_options_interactive(
        suggested_proxies=[("100.64.0.10:1080", "local-socks (100.64.0.10:1080) [user]")]
    )
    assert opts is not None
    assert opts.refresh_mode == "dead"
    assert opts.stage2_mode == Stage2Mode.TOKENLESS
    assert opts.chain_enabled is True
    assert opts.chain_proxy == "100.64.0.10:1080"
    assert opts.chain_tcp_dead is True

    opts2 = prompt_probe_options_interactive()
    assert opts2 is not None
    assert opts2.stage2_mode == Stage2Mode.AGY
    assert opts2.chain_enabled is False
    assert opts2.chain_proxy is None
    assert opts2.chain_tcp_dead is False
