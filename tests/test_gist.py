from __future__ import annotations

import email.message
import io
import json
import urllib.error
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

if TYPE_CHECKING:
    from pathlib import Path

from proxy_probe.gist import (
    GistSyncResult,
    get_github_token,
    mask_gist_id,
    resolve_gist_id,
    sync_files_to_gist,
)
from proxy_probe.models import RESULT_OK, Server
from proxy_probe.ui import build_summary_panel


def test_resolve_gist_id(monkeypatch) -> None:
    # 1. CLI arg takes highest precedence
    monkeypatch.setenv("PROXY_PROBE_GIST_ID", "env_id_1")
    monkeypatch.setenv("GIST_ID", "env_id_2")
    assert resolve_gist_id("cli_id") == "cli_id"
    assert resolve_gist_id("  cli_id_trimmed  ") == "cli_id_trimmed"

    # 2. PROXY_PROBE_GIST_ID takes precedence over GIST_ID
    assert resolve_gist_id(None) == "env_id_1"
    assert resolve_gist_id("") == "env_id_1"

    # 3. Fallback to GIST_ID
    monkeypatch.delenv("PROXY_PROBE_GIST_ID")
    assert resolve_gist_id(None) == "env_id_2"

    # 4. Neither set
    monkeypatch.delenv("GIST_ID")
    assert resolve_gist_id(None) is None
    assert resolve_gist_id("   ") is None


def test_mask_gist_id() -> None:
    assert mask_gist_id("ae7c898aae560906ba5ec3a0357fe53f") == "ae7c...e53f"
    assert mask_gist_id("  ae7c898aae560906ba5ec3a0357fe53f  ") == "ae7c...e53f"
    assert mask_gist_id("123456789") == "1234...6789"
    assert mask_gist_id("12345678") == "***"
    assert mask_gist_id("12345") == "***"
    assert mask_gist_id("") == ""
    assert mask_gist_id(None) == ""


def test_get_github_token_from_env(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "token_gh")
    monkeypatch.setenv("GH_TOKEN", "token_gh_alt")
    assert get_github_token() == "token_gh"

    monkeypatch.delenv("GITHUB_TOKEN")
    assert get_github_token() == "token_gh_alt"


def test_get_github_token_from_gh_cli(monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)

    with patch("shutil.which", return_value="C:\\path\\gh.exe"):
        mock_proc = MagicMock(returncode=0, stdout="gho_cli_token_123\n")
        with patch("subprocess.run", return_value=mock_proc):
            assert get_github_token() == "gho_cli_token_123"

        mock_failed_proc = MagicMock(returncode=1, stdout="")
        with patch("subprocess.run", return_value=mock_failed_proc):
            assert get_github_token() is None


def test_sync_files_to_gist_success_and_prune_legacy(tmp_path: Path) -> None:
    ok_direct = tmp_path / "proxy-ok-direct.txt"
    ok_chain = tmp_path / "proxy-ok-chain.txt"
    ok_direct.write_text('[{"type":"vless"}]\n', encoding="utf-8")
    ok_chain.write_text("", encoding="utf-8")

    def _make_resp(payload: dict[str, object]) -> MagicMock:
        resp = MagicMock()
        resp.read.return_value = json.dumps(payload).encode("utf-8")
        resp.__enter__.return_value = resp
        return resp

    get_resp = _make_resp({"id": "gist_abc_123", "files": {"README.md": {}, "proxy-ok.txt": {}}})
    patch_resp = _make_resp({"id": "gist_abc_123", "owner": {"login": "testuser"}, "files": {}})

    with patch("urllib.request.urlopen", side_effect=[get_resp, patch_resp]) as mock_urlopen:
        res = sync_files_to_gist(
            [ok_direct, ok_chain],
            gist_id="gist_abc_123",
            token="gho_test_token",
            remove_filenames=("proxy-ok.txt", "proxy-alive.txt"),
        )

        assert res.success is True
        assert res.gist_id == "gist_abc_123"
        assert res.raw_urls["proxy-ok-direct.txt"] == (
            "https://gist.githubusercontent.com/testuser/gist_abc_123/raw/proxy-ok-direct.txt"
        )
        assert res.raw_urls["proxy-ok-chain.txt"] == (
            "https://gist.githubusercontent.com/testuser/gist_abc_123/raw/proxy-ok-chain.txt"
        )
        assert res.error_message == ""

        get_req = mock_urlopen.call_args_list[0][0][0]
        assert get_req.get_method() == "GET"
        patch_req = mock_urlopen.call_args_list[1][0][0]
        assert patch_req.get_method() == "PATCH"
        assert patch_req.full_url == "https://api.github.com/gists/gist_abc_123"
        sent_payload = json.loads(patch_req.data.decode("utf-8"))
        assert sent_payload["files"]["proxy-ok-direct.txt"]["content"] == '[{"type":"vless"}]\n'
        assert sent_payload["files"]["proxy-ok-chain.txt"]["content"] == "[]\n"
        assert sent_payload["files"]["proxy-ok.txt"] is None
        assert "proxy-alive.txt" not in sent_payload["files"]

    get_empty_resp = _make_resp({"id": "gist_abc_123", "files": {"README.md": {}}})
    patch_empty_resp = _make_resp({"id": "gist_abc_123", "owner": {"login": "testuser"}, "files": {}})
    with patch("urllib.request.urlopen", side_effect=[get_empty_resp, patch_empty_resp]) as mock_urlopen2:
        res2 = sync_files_to_gist(
            [ok_direct],
            gist_id="gist_abc_123",
            token="gho_test_token",
            remove_filenames=("proxy-ok.txt", "proxy-alive.txt"),
        )
        assert res2.success is True
        patch_req2 = mock_urlopen2.call_args_list[1][0][0]
        sent_payload2 = json.loads(patch_req2.data.decode("utf-8"))
        assert list(sent_payload2["files"].keys()) == ["proxy-ok-direct.txt"]


def test_sync_files_to_gist_missing_file(tmp_path: Path) -> None:
    non_existent = tmp_path / "missing.txt"
    res = sync_files_to_gist([non_existent], "gist123", token="token")
    assert res.success is False
    assert "Файл не найден" in res.error_message


def test_sync_files_to_gist_no_token(tmp_path: Path, monkeypatch) -> None:
    test_file = tmp_path / "proxy-ok-direct.txt"
    test_file.write_text("[]\n", encoding="utf-8")

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    with patch("proxy_probe.gist.get_github_token", return_value=None):
        res = sync_files_to_gist([test_file], "gist123")
        assert res.success is False
        assert "GitHub токен не найден" in res.error_message


def test_sync_files_to_gist_http_error(tmp_path: Path) -> None:
    test_file = tmp_path / "proxy-ok-direct.txt"
    test_file.write_text("[]\n", encoding="utf-8")

    http_err = urllib.error.HTTPError(
        url="https://api.github.com/gists/gist1234567890",
        code=404,
        msg="Not Found",
        hdrs=email.message.Message(),
        fp=io.BytesIO(b'{"message": "Not Found"}'),
    )

    with patch("urllib.request.urlopen", side_effect=http_err):
        res = sync_files_to_gist([test_file], "gist1234567890", token="dummy_token")
        assert res.success is False
        assert "HTTP 404" in res.error_message
        assert "Not Found" in res.error_message


def test_ui_summary_panel_renders_gist(tmp_path: Path) -> None:
    from rich.console import Console

    def _render(panel_obj: object) -> str:
        buf = io.StringIO()
        Console(file=buf, width=220, force_terminal=False).print(panel_obj)
        return buf.getvalue()

    s = Server(1, "Group 1", "S1", "sing-box", "1.1.1.1", 443, {}, "fresh", 1, result=RESULT_OK, latency_ms=50)

    secret_id = "ae7c898aae560906ba5ec3a0357fe53f"
    success_res = GistSyncResult(
        success=True,
        gist_id=secret_id,
        raw_urls={
            "proxy-ok-direct.txt": f"https://gist.githubusercontent.com/user/{secret_id}/raw/proxy-ok-direct.txt",
            "proxy-alive-direct.txt": f"https://gist.githubusercontent.com/user/{secret_id}/raw/proxy-alive-direct.txt",
        },
    )
    panel_ok = build_summary_panel(
        servers=[s],
        cached_counts={},
        import_path=tmp_path / "proxy-ok-direct.txt",
        nb=1,
        nx=0,
        elapsed_s=1.0,
        gist_res=success_res,
    )
    rendered_ok = _render(panel_ok)
    assert "https://gist.githubusercontent.com/user/ae7c...e53f/raw/proxy-ok-direct.txt" in rendered_ok
    assert "https://gist.githubusercontent.com/user/ae7c...e53f/raw/proxy-alive-direct.txt" in rendered_ok
    assert secret_id not in rendered_ok

    fail_res = GistSyncResult(
        success=False,
        gist_id="gist123",
        error_message="HTTP 401: Bad credentials",
    )
    panel_fail = build_summary_panel(
        servers=[s],
        cached_counts={},
        import_path=tmp_path / "proxy-ok-direct.txt",
        nb=1,
        nx=0,
        elapsed_s=1.0,
        gist_res=fail_res,
    )
    rendered_fail = _render(panel_fail)
    assert "HTTP 401" in rendered_fail
