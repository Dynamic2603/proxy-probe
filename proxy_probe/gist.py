from __future__ import annotations

import datetime as _dt
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

GITHUB_API_BASE = "https://api.github.com"
GITHUB_RAW_BASE = "https://gist.githubusercontent.com"
GIST_README_FILENAME = "README.md"
QR_API_BASE = "https://api.qrserver.com/v1/create-qr-code/"

_LIST_META: dict[str, tuple[str, str]] = {
    "proxy-ok-direct.txt": ("Gemini OK (Direct)", "Working Gemini / Antigravity nodes (direct)"),
    "proxy-ok-chain.txt": ("Gemini OK (Chain)", "Working Gemini / Antigravity nodes (via chain)"),
    "proxy-alive-direct.txt": ("All Alive (Direct)", "All live tunnels (direct)"),
    "proxy-alive-chain.txt": ("All Alive (Chain)", "All live tunnels (via chain)"),
}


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


@dataclass(frozen=True, slots=True)
class _GistMetadata:
    owner: str
    filenames: frozenset[str]


def _fetch_gist_metadata(
    gist_id: str,
    token: str,
    *,
    timeout: float = 15.0,
) -> _GistMetadata:
    """Возвращает владельца и множество имён файлов, присутствующих сейчас в Gist."""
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
        if not isinstance(data, dict):
            return _GistMetadata(owner="gist", filenames=frozenset())
        owner_obj = data.get("owner")
        owner = str(owner_obj.get("login") or "gist") if isinstance(owner_obj, dict) else "gist"
        files = data.get("files")
        filenames = frozenset(str(k) for k in files) if isinstance(files, dict) else frozenset()
        return _GistMetadata(owner=owner, filenames=filenames)


def _count_profiles_in_content(content: str) -> int:
    total = 0
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, list):
            total += len(parsed)
        elif isinstance(parsed, dict):
            total += 1
    return total


def render_unicode_qr(data: str) -> str:
    """Генерирует компактный локальный Unicode QR-код (полублоки) без внешних сервисов."""
    import segno

    qr = segno.make(data, error="l")
    rows = [list(row) for row in qr.matrix_iter(border=2)]
    if not rows:
        return ""
    if len(rows) % 2 == 1:
        first_row, *_ = rows
        rows.append([0] * len(first_row))

    lines: list[str] = []
    for idx in range(0, len(rows), 2):
        top_row = rows[idx]
        bot_row = rows[idx + 1]
        chars: list[str] = []
        for top_bit, bot_bit in zip(top_row, bot_row, strict=True):
            if top_bit and bot_bit:
                chars.append("█")
            elif top_bit:
                chars.append("▀")
            elif bot_bit:
                chars.append("▄")
            else:
                chars.append(" ")
        lines.append("".join(chars))
    return "\n".join(lines)


def build_gist_readme(
    owner: str,
    gist_id: str,
    file_counts: Mapping[str, int],
    *,
    scope: str = "",
    private_include_public: bool = False,
    updated_at: _dt.datetime | None = None,
) -> str:
    """Формирует README.md гиста со сводкой, вечными raw-ссылками и гибридными QR-кодами."""
    clean_scope = scope.strip().lower()
    if clean_scope == "public":
        heading = "# Proxy Pool (Public)"
    elif clean_scope == "private":
        heading = "# Proxy Pool (Private)"
    else:
        heading = "# Proxy Pool"

    ts = updated_at if updated_at is not None else _dt.datetime.now(_dt.UTC)
    ts_str = ts.strftime("%Y-%m-%d %H:%M UTC")

    lines: list[str] = [heading, ""]
    if clean_scope == "private" and private_include_public:
        lines.append("> Includes public nodes (private servers are ordered first).")
        lines.append("")
    lines.append(f"Updated: `{ts_str}`")
    lines.append("")
    lines.append("| List | Profiles | Description |")
    lines.append("| --- | ---: | --- |")
    for fname, count in file_counts.items():
        _title, desc = _LIST_META.get(fname, (fname, "Proxy subscription list"))
        lines.append(f"| `{fname}` | {count} | {desc} |")

    lines.append("")
    lines.append("## Subscription URLs & QR Codes")
    lines.append("")
    lines.append(
        "> Always use the permanent `raw/` URLs below (without a commit SHA) so clients auto-update."
    )
    lines.append("")

    for fname, count in file_counts.items():
        title, _desc = _LIST_META.get(fname, (fname, ""))
        raw_url = f"{GITHUB_RAW_BASE}/{owner}/{gist_id}/raw/{fname}"
        lines.append(f"### {title} (`{fname}` — {count} profiles)")
        lines.append("")
        lines.append("```text")
        lines.append(raw_url)
        lines.append("```")
        lines.append("")
        if clean_scope == "public":
            encoded = urllib.parse.quote(raw_url, safe="")
            qr_url = f"{QR_API_BASE}?size=220x220&margin=2&data={encoded}"
            lines.append(f"![QR: {fname}]({qr_url})")
        else:
            lines.append("<details open>")
            lines.append("<summary>QR code (local Unicode)</summary>")
            lines.append("")
            lines.append("```text")
            lines.append(render_unicode_qr(raw_url))
            lines.append("```")
            lines.append("")
            lines.append("</details>")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def sync_files_to_gist(
    file_paths: Sequence[Path | str],
    gist_id: str,
    *,
    token: str | None = None,
    description: str | None = None,
    timeout: float = 15.0,
    remove_filenames: Sequence[str] = (),
    scope: str = "",
    include_readme: bool = True,
    private_include_public: bool = False,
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
    file_counts: dict[str, int] = {}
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
        file_counts[path.name] = _count_profiles_in_content(normalized)

    clean_legacy_names = [
        clean_name
        for legacy_name in remove_filenames
        if (clean_name := legacy_name.strip()) and clean_name not in files_dict
    ]
    if include_readme or clean_legacy_names:
        try:
            meta = _fetch_gist_metadata(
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
            if legacy_name in meta.filenames:
                files_dict[legacy_name] = None
        if include_readme and GIST_README_FILENAME not in files_dict:
            readme_content = build_gist_readme(
                meta.owner,
                clean_id,
                file_counts,
                scope=scope,
                private_include_public=private_include_public,
            )
            files_dict[GIST_README_FILENAME] = {"content": readme_content}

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
