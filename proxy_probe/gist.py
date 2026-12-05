from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence

GITHUB_API_BASE = "https://api.github.com"
GITHUB_RAW_BASE = "https://gist.githubusercontent.com"


@dataclass(frozen=True, slots=True)
class GistSyncResult:
    success: bool
    gist_id: str
    raw_urls: dict[str, str] = field(default_factory=dict)
    error_message: str = ""

    def masked_urls(self) -> dict[str, str]:
        """Возвращает словарь URL загруженных файлов с замаскированным ID гиста."""
        if not self.gist_id:
            return dict(self.raw_urls)
        masked = mask_gist_id(self.gist_id)
        return {name: url.replace(self.gist_id, masked) for name, url in self.raw_urls.items()}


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

    if gh_bin := shutil.which("gh"):
        try:
            res = subprocess.run(
                [gh_bin, "auth", "token"],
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


def _fetch_existing_gist_filenames(
    gist_id: str,
    token: str,
    *,
    timeout: float = 15.0,
) -> set[str]:
    """Возвращает множество имён файлов, реально присутствующих сейчас в Gist."""
    req = urllib.request.Request(
        f"{GITHUB_API_BASE}/gists/{gist_id}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "proxy-probe",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        files = data.get("files") if isinstance(data, dict) else None
        if isinstance(files, dict):
            return {str(k) for k in files}
    return set()


def sync_files_to_gist(
    file_paths: Sequence[Path | str],
    gist_id: str,
    *,
    token: str | None = None,
    description: str | None = None,
    timeout: float = 15.0,
    remove_filenames: Sequence[str] = (),
) -> GistSyncResult:
    """Отправляет набор файлов подписок в Secret Gist единым PATCH-запросом."""
    clean_id = gist_id.strip()
    masked = mask_gist_id(clean_id)
    if not file_paths:
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message="Список файлов для публикации пуст",
        )

    auth_token = (token or get_github_token() or "").strip()
    if not auth_token:
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message="GitHub токен не найден (задайте GITHUB_TOKEN или авторизуйтесь через 'gh auth login')",
        )

    files_dict: dict[str, dict[str, str] | None] = {}
    uploaded_names: list[str] = []
    for fp in file_paths:
        path = Path(fp)
        if not path.is_file():
            return GistSyncResult(
                success=False,
                gist_id=clean_id,
                error_message=f"Файл не найден: {path}",
            )
        try:
            content = path.read_text(encoding="utf-8")
        except OSError as exc:
            return GistSyncResult(
                success=False,
                gist_id=clean_id,
                error_message=f"Ошибка чтения файла {path.name}: {exc}",
            )
        normalized = content if content.strip() else "[]\n"
        files_dict[path.name] = {"content": normalized}
        uploaded_names.append(path.name)

    clean_legacy_names = [
        clean_name
        for legacy_name in remove_filenames
        if (clean_name := legacy_name.strip()) and clean_name not in files_dict
    ]
    if clean_legacy_names:
        try:
            existing_names = _fetch_existing_gist_filenames(
                clean_id,
                auth_token,
                timeout=timeout,
            )
        except urllib.error.HTTPError as exc:
            body = (exc.read() or b"").decode("utf-8", "replace")
            safe_body = body[:150].strip().replace(clean_id, masked) if clean_id else body[:150].strip()
            return GistSyncResult(
                success=False,
                gist_id=clean_id,
                error_message=f"HTTP {exc.code}: {safe_body}",
            )
        except Exception as exc:
            err_text = str(exc).replace(clean_id, masked) if clean_id else str(exc)
            return GistSyncResult(
                success=False,
                gist_id=clean_id,
                error_message=err_text,
            )
        for legacy_name in clean_legacy_names:
            if legacy_name in existing_names:
                files_dict[legacy_name] = None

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
            owner = str(data.get("owner", {}).get("login") or "gist")
            raw_urls = {
                fname: f"{GITHUB_RAW_BASE}/{owner}/{clean_id}/raw/{fname}"
                for fname in uploaded_names
            }
            return GistSyncResult(
                success=True,
                gist_id=clean_id,
                raw_urls=raw_urls,
            )
    except urllib.error.HTTPError as exc:
        body = (exc.read() or b"").decode("utf-8", "replace")
        safe_body = body[:150].strip().replace(clean_id, masked) if clean_id else body[:150].strip()
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message=f"HTTP {exc.code}: {safe_body}",
        )
    except Exception as exc:
        err_text = str(exc).replace(clean_id, masked) if clean_id else str(exc)
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message=err_text,
        )
