from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GITHUB_API_BASE = "https://api.github.com"
GITHUB_RAW_BASE = "https://gist.githubusercontent.com"


@dataclass(frozen=True, slots=True)
class GistSyncResult:
    success: bool
    gist_id: str
    raw_url: str = ""
    alive_raw_url: str = ""
    error_message: str = ""

    @property
    def masked_raw_url(self) -> str:
        if not self.raw_url or not self.gist_id:
            return self.raw_url
        return self.raw_url.replace(self.gist_id, mask_gist_id(self.gist_id))

    @property
    def masked_alive_raw_url(self) -> str:
        if not self.alive_raw_url or not self.gist_id:
            return self.alive_raw_url
        return self.alive_raw_url.replace(self.gist_id, mask_gist_id(self.gist_id))


def resolve_gist_id(cli_arg: str | None = None) -> str | None:
    """Определяет ID гиста из переданного CLI-аргумента или переменных окружения."""
    if cli_arg and cli_arg.strip():
        return cli_arg.strip()
    for var in ("PROXY_PROBE_GIST_ID", "GIST_ID"):
        val = os.environ.get(var)
        if val and val.strip():
            return val.strip()
    return None


def mask_gist_id(gist_id: str | None) -> str:
    """Маскирует ID гиста для безопасного вывода в логах и консоли (SSOT)."""
    if not gist_id:
        return ""
    clean = gist_id.strip()
    if len(clean) <= 8:
        return "***"
    return f"{clean[:4]}...{clean[-4:]}"


def get_github_token() -> str | None:
    """Извлекает GitHub токен из ENV или через утилиту gh (gh auth token)."""
    for var in ("GITHUB_TOKEN", "GH_TOKEN"):
        tok = os.environ.get(var)
        if tok and tok.strip():
            return tok.strip()

    if shutil.which("gh"):
        try:
            res = subprocess.run(
                ["gh", "auth", "token"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        except Exception:
            pass
    return None


def sync_file_to_gist(
    file_path: Path | str,
    gist_id: str,
    token: str | None = None,
    filename: str | None = None,
    description: str | None = None,
    timeout: float = 15.0,
    alive_file_path: Path | str | None = None,
) -> GistSyncResult:
    """Отправляет proxy-ok.txt (и опционально proxy-alive.txt) в Secret Gist через GitHub API (PATCH)."""
    path = Path(file_path)
    clean_id = gist_id.strip()
    if not path.is_file():
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message=f"Файл не найден: {path}",
        )

    auth_token = (token or get_github_token() or "").strip()
    if not auth_token:
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message="GitHub токен не найден (задайте GITHUB_TOKEN или авторизуйтесь через 'gh auth login')",
        )

    target_filename = filename or path.name
    try:
        content = path.read_text(encoding="utf-8")
    except Exception as e:
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message=f"Ошибка чтения файла: {e}",
        )

    files_dict: dict[str, dict[str, str]] = {
        target_filename: {"content": content},
    }
    alive_filename = ""
    if alive_file_path is not None:
        alive_p = Path(alive_file_path)
        if alive_p.is_file():
            try:
                alive_content = alive_p.read_text(encoding="utf-8")
                if alive_content.strip():
                    alive_filename = alive_p.name
                    files_dict[alive_filename] = {"content": alive_content}
            except OSError:
                pass

    payload: dict[str, Any] = {"files": files_dict}
    if description:
        payload["description"] = description

    url = f"{GITHUB_API_BASE}/gists/{clean_id}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {auth_token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "proxy-probe",
            "Content-Type": "application/json",
        },
        method="PATCH",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            owner = data.get("owner", {}).get("login", "")
            if not owner:
                owner = "gist"
            raw_url = f"{GITHUB_RAW_BASE}/{owner}/{clean_id}/raw/{target_filename}"
            alive_raw_url = (
                f"{GITHUB_RAW_BASE}/{owner}/{clean_id}/raw/{alive_filename}" if alive_filename else ""
            )
            return GistSyncResult(
                success=True,
                gist_id=clean_id,
                raw_url=raw_url,
                alive_raw_url=alive_raw_url,
            )
    except urllib.error.HTTPError as e:
        body = (e.read() or b"").decode("utf-8", "replace")
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message=f"HTTP {e.code}: {body[:150].strip()}",
        )
    except Exception as e:
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message=str(e),
        )
