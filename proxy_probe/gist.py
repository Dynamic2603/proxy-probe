from __future__ import annotations

import json
import os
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
    scope: str = ""

    def masked_urls(self) -> dict[str, str]:
        """Возвращает словарь URL загруженных файлов с замаскированным ID гиста."""
        if not self.gist_id:
            return dict(self.raw_urls)
        masked = mask_gist_id(self.gist_id)
        return {name: url.replace(self.gist_id, masked) for name, url in self.raw_urls.items()}


@dataclass(frozen=True, slots=True)
class GistTargets:
    private_id: str | None = None
    public_id: str | None = None


def _resolve_single_target(cli_arg: str | None, env_var: str) -> str | None:
    if cli_arg and cli_arg.strip():
        return cli_arg.strip()
    val = os.environ.get(env_var)
    if val and val.strip():
        return val.strip()
    return None


def resolve_gist_targets(
    private_cli: str | None = None,
    public_cli: str | None = None,
) -> GistTargets:
    """Определяет независимые ID приватного и публичного GitHub Gist."""
    return GistTargets(
        private_id=_resolve_single_target(private_cli, "PROXY_PROBE_GIST_PRIVATE_ID"),
        public_id=_resolve_single_target(public_cli, "PROXY_PROBE_GIST_PUBLIC_ID"),
    )


def mask_gist_id(gist_id: str | None) -> str:
    """Маскирует ID гиста для безопасного вывода в логах и консоли (SSOT)."""
    if not gist_id:
        return ""
    clean = gist_id.strip()
    if len(clean) <= 8:
        return "***"
    return f"{clean[:4]}...{clean[-4:]}"


def get_github_token() -> str | None:
    """Извлекает GitHub токен из переменных окружения GITHUB_TOKEN / GH_TOKEN."""
    for var in ("GITHUB_TOKEN", "GH_TOKEN"):
        tok = os.environ.get(var)
        if tok and tok.strip():
            return tok.strip()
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
    scope: str = "",
) -> GistSyncResult:
    """Отправляет набор файлов подписок в Secret Gist единым PATCH-запросом."""
    clean_id = gist_id.strip()
    masked = mask_gist_id(clean_id)
    if not file_paths:
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message="Список файлов для публикации пуст",
            scope=scope,
        )

    auth_token = (token or get_github_token() or "").strip()
    if not auth_token:
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message="GitHub токен не найден (задайте GITHUB_TOKEN в .env или окружении)",
            scope=scope,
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
                scope=scope,
            )
        try:
            content = path.read_text(encoding="utf-8")
        except OSError as exc:
            return GistSyncResult(
                success=False,
                gist_id=clean_id,
                error_message=f"Ошибка чтения файла {path.name}: {exc}",
                scope=scope,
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
                scope=scope,
            )
        except Exception as exc:
            err_text = str(exc).replace(clean_id, masked) if clean_id else str(exc)
            return GistSyncResult(
                success=False,
                gist_id=clean_id,
                error_message=err_text,
                scope=scope,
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
                scope=scope,
            )
    except urllib.error.HTTPError as exc:
        body = (exc.read() or b"").decode("utf-8", "replace")
        safe_body = body[:150].strip().replace(clean_id, masked) if clean_id else body[:150].strip()
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message=f"HTTP {exc.code}: {safe_body}",
            scope=scope,
        )
    except Exception as exc:
        err_text = str(exc).replace(clean_id, masked) if clean_id else str(exc)
        return GistSyncResult(
            success=False,
            gist_id=clean_id,
            error_message=err_text,
            scope=scope,
        )
