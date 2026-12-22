"""Платформенная спецификация, загрузка и верификация бинарных движков (вынесено из engines.py)."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import socket
import sys
import tarfile
import threading
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from loguru import logger

from .models import EngineBinaries
from .parsers import USER_AGENT


class HostOS(StrEnum):
    WINDOWS = "windows"
    LINUX = "linux"
    DARWIN = "darwin"


class HostArch(StrEnum):
    AMD64 = "amd64"
    ARM64 = "arm64"


@dataclass(frozen=True, slots=True)
class PlatformEngineSpec:
    os_kind: HostOS
    arch: HostArch
    singbox_bin_name: str
    xray_bin_name: str
    singbox_asset_template: str
    xray_asset_name: str
    is_posix: bool


_PLATFORM_SPECS: dict[tuple[HostOS, HostArch], PlatformEngineSpec] = {
    (HostOS.WINDOWS, HostArch.AMD64): PlatformEngineSpec(
        os_kind=HostOS.WINDOWS,
        arch=HostArch.AMD64,
        singbox_bin_name="sing-box.exe",
        xray_bin_name="xray.exe",
        singbox_asset_template="sing-box-{ver}-windows-amd64.zip",
        xray_asset_name="Xray-windows-64.zip",
        is_posix=False,
    ),
    (HostOS.WINDOWS, HostArch.ARM64): PlatformEngineSpec(
        os_kind=HostOS.WINDOWS,
        arch=HostArch.ARM64,
        singbox_bin_name="sing-box.exe",
        xray_bin_name="xray.exe",
        singbox_asset_template="sing-box-{ver}-windows-arm64.zip",
        xray_asset_name="Xray-windows-arm64-v8a.zip",
        is_posix=False,
    ),
    (HostOS.LINUX, HostArch.ARM64): PlatformEngineSpec(
        os_kind=HostOS.LINUX,
        arch=HostArch.ARM64,
        singbox_bin_name="sing-box",
        xray_bin_name="xray",
        singbox_asset_template="sing-box-{ver}-linux-arm64.tar.gz",
        xray_asset_name="Xray-linux-arm64-v8a.zip",
        is_posix=True,
    ),
    (HostOS.LINUX, HostArch.AMD64): PlatformEngineSpec(
        os_kind=HostOS.LINUX,
        arch=HostArch.AMD64,
        singbox_bin_name="sing-box",
        xray_bin_name="xray",
        singbox_asset_template="sing-box-{ver}-linux-amd64.tar.gz",
        xray_asset_name="Xray-linux-64.zip",
        is_posix=True,
    ),
    (HostOS.DARWIN, HostArch.ARM64): PlatformEngineSpec(
        os_kind=HostOS.DARWIN,
        arch=HostArch.ARM64,
        singbox_bin_name="sing-box",
        xray_bin_name="xray",
        singbox_asset_template="sing-box-{ver}-darwin-arm64.tar.gz",
        xray_asset_name="Xray-macos-arm64-v8a.zip",
        is_posix=True,
    ),
    (HostOS.DARWIN, HostArch.AMD64): PlatformEngineSpec(
        os_kind=HostOS.DARWIN,
        arch=HostArch.AMD64,
        singbox_bin_name="sing-box",
        xray_bin_name="xray",
        singbox_asset_template="sing-box-{ver}-darwin-amd64.tar.gz",
        xray_asset_name="Xray-macos-64.zip",
        is_posix=True,
    ),
}


def detect_platform_engine_spec(
    system_name: str | None = None,
    machine: str | None = None,
) -> PlatformEngineSpec:
    """Определяет платформенную спецификацию бинарников и релизов sing-box и Xray."""
    raw_sys = (system_name if system_name is not None else sys.platform).strip().lower()
    raw_mach = (machine if machine is not None else platform.machine()).strip().lower()

    if raw_sys.startswith("win"):
        os_kind = HostOS.WINDOWS
    elif raw_sys.startswith("linux"):
        os_kind = HostOS.LINUX
    elif raw_sys == "darwin":
        os_kind = HostOS.DARWIN
    else:
        raise RuntimeError(f"Неподдерживаемая ОС для загрузки движков: {raw_sys}")

    if raw_mach in {"x86_64", "amd64", "x64"}:
        arch = HostArch.AMD64
    elif raw_mach in {"arm64", "aarch64"}:
        arch = HostArch.ARM64
    else:
        raise RuntimeError(f"Неподдерживаемая архитектура CPU для загрузки движков: {raw_mach}")

    return _PLATFORM_SPECS[os_kind, arch]


@dataclass(frozen=True, slots=True)
class DownloadedEngine:
    zip_path: Path
    version: str


SINGBOX_REPO = "SagerNet/sing-box"


XRAY_REPO = "XTLS/Xray-core"


DEFAULT_SINGBOX_VERSION = "1.14.7"


DEFAULT_XRAY_VERSION = "26.11.9"


_PROXY_ENV_KEYS = frozenset({"http_proxy", "https_proxy", "all_proxy", "no_proxy"})


def clean_proxy_env() -> dict[str, str]:
    """Возвращает копию окружения ОС без системных прокси-переменных (SSOT)."""
    return {k: v for k, v in os.environ.items() if k.lower() not in _PROXY_ENV_KEYS}


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 16):
            h.update(chunk)
    return h.hexdigest().lower()


def verify_file_hash(path: Path, expected_sha256: str) -> bool:
    actual = compute_file_sha256(path)
    return actual == expected_sha256.strip().lower()


def extract_sha256_from_text(text: str, asset_name: str = "") -> str | None:
    if asset_name:
        escaped = re.escape(asset_name)
        if m := re.search(rf"\b([a-fA-F0-9]{{64}})\s+\*?{escaped}(?:\s|$)", text, re.IGNORECASE):
            return m.group(1).lower()
        if m := re.search(rf"(?:^|\s){escaped}\s+\*?([a-fA-F0-9]{{64}})\b", text, re.IGNORECASE):
            return m.group(1).lower()
    if m := re.search(r"SHA2?-?256\s*[:=]\s*([a-fA-F0-9]{64})", text, re.IGNORECASE):
        return m.group(1).lower()
    all_hashes = re.findall(r"\b[a-fA-F0-9]{64}\b", text)
    if len(all_hashes) == 1:
        (single_hash,) = all_hashes
        return single_hash.lower()
    return None


def fetch_upstream_sha256(repo: str, tag: str, asset_name: str, timeout: float = 10.0) -> str | None:
    candidates = [
        f"{asset_name}.dgst",
        f"{asset_name}.sha256",
        f"{asset_name}.sha256sum",
        "sha256sums.txt",
        "checksums.txt",
    ]
    for cand in candidates:
        url = f"https://github.com/{repo}/releases/download/{tag}/{cand}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    raw = resp.read().decode("utf-8", "replace")
                    sha = extract_sha256_from_text(raw, asset_name)
                    if sha:
                        return sha
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            return None
        except Exception:
            return None
    return None


def verify_file_against_upstream(file_path: Path, repo: str, tag: str, asset_name: str) -> bool:
    expected_sha = fetch_upstream_sha256(repo, tag, asset_name)
    if not expected_sha:
        logger.bind(asset=asset_name, repo=repo, tag=tag).debug(
            "Контрольная сумма upstream не опубликована, проверка SHA-256 пропущена"
        )
        return True
    actual_sha = compute_file_sha256(file_path)
    if actual_sha != expected_sha:
        raise SystemExit(
            f"Ошибка SHA-256 для {asset_name}: хэш файла ({actual_sha}) не совпадает с upstream ({expected_sha})"
        )
    logger.bind(asset=asset_name, sha256_prefix=expected_sha[:12]).info("SHA-256 архива движка верифицирован")
    return True


_port_lock = threading.Lock()


_MIN_PORT: int = 20000


_MAX_PORT: int = 45000


_next_port: int = _MIN_PORT


def _is_port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
        else:
            return True


def alloc_port(max_attempts: int = 1000) -> int:
    global _next_port
    with _port_lock:
        for _ in range(max_attempts):
            _next_port += 1
            if _next_port > _MAX_PORT:
                _next_port = _MIN_PORT
            if _is_port_free(_next_port):
                return _next_port
        raise RuntimeError("Не удалось найти свободный порт")


def project_root() -> Path:
    candidate = Path(__file__).resolve().parent.parent
    if (candidate / "pyproject.toml").is_file():
        return candidate
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "proxy-probe"
    return Path.home() / ".proxy-probe"


def default_data_dir(custom_dir: Path | str | None = None) -> Path:
    """Возвращает рабочий каталог runtime-данных (data/) и создаёт его при необходимости."""
    if custom_dir:
        p = Path(custom_dir).resolve()
    else:
        env_dir = os.environ.get("PROXY_PROBE_DATA_DIR")
        p = Path(env_dir).resolve() if env_dir else project_root() / "data"
    p.mkdir(parents=True, exist_ok=True)
    return p


def app_bin_dir(custom_dir: Path | str | None = None) -> Path:
    if custom_dir:
        p = Path(custom_dir).resolve()
    else:
        env_dir = os.environ.get("PROXY_PROBE_BIN_DIR")
        p = Path(env_dir).resolve() if env_dir else project_root() / "bin"
    p.mkdir(parents=True, exist_ok=True)
    return p


def download_file(url: str, dest: Path, timeout: float = 120.0) -> None:
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r, tmp.open("wb") as f:
        while True:
            chunk = r.read(1 << 16)
            if not chunk:
                break
            f.write(chunk)
    tmp.replace(dest)


def _resolve_asset_url(repo: str, tag: str, want: str) -> str:
    direct = f"https://github.com/{repo}/releases/download/{tag}/{want}"
    try:
        req = urllib.request.Request(direct, method="HEAD", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=15) as r:
            if r.status == 200:
                return direct
    except Exception:
        pass
    api_url = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
    req = urllib.request.Request(api_url, headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=25) as r:
        rel = json.loads(r.read())
    for a in rel.get("assets", []):
        if a.get("name") == want:
            return str(a.get("browser_download_url"))
    raise SystemExit(f"Не найден ассет {want} в релизе {tag} репозитория {repo}")


def _extract_binary(exe_dst: Path, zip_path: Path) -> None:
    exe_name = exe_dst.name.lower()
    if zip_path.name.lower().endswith((".tar.gz", ".tgz")):
        with tarfile.open(zip_path, mode="r:gz") as tf:
            members = [
                m
                for m in tf.getmembers()
                if m.isfile() and Path(m.name.replace("\\", "/")).name.lower() == exe_name
            ]
            if not members:
                raise SystemExit(f"В {zip_path.name} нет {exe_name}")
            best = min(members, key=lambda m: (m.name.replace("\\", "/").count("/"), len(m.name)))
            src_stream = tf.extractfile(best)
            if src_stream is None:
                raise SystemExit(f"Не удалось прочитать {best.name} из {zip_path.name}")
            with src_stream, exe_dst.open("wb") as o:
                shutil.copyfileobj(src_stream, o)
        return

    with zipfile.ZipFile(zip_path) as z:
        hits = [
            n
            for n in z.namelist()
            if Path(n.replace("\\", "/")).name.lower() == exe_name
        ]
        if not hits:
            raise SystemExit(f"В {zip_path.name} нет {exe_name}")
        src = min(hits, key=lambda n: (n.replace("\\", "/").count("/"), len(n)))
        with z.open(src) as f, exe_dst.open("wb") as o:
            shutil.copyfileobj(f, o)


def _download_and_verify_archive(
    url: str, dest: Path, repo: str, tag: str, asset_name: str, timeout: float = 120.0
) -> None:
    tmp = dest.with_suffix(dest.suffix + ".part")
    download_file(url, tmp, timeout=timeout)
    try:
        verify_file_against_upstream(tmp, repo, tag, asset_name)
    except (SystemExit, Exception):
        tmp.unlink(missing_ok=True)
        raise
    tmp.replace(dest)


def _download_engine(
    repo: str,
    ver: str,
    asset_name_template: str,
    target_bin_dir: Path,
    fallback_version: str | None = None,
) -> DownloadedEngine:
    """Скачивает и валидирует архив движка с автоматическим fallback на стабильную версию при ошибках."""
    tag = ver if ver.startswith("v") else f"v{ver}"
    clean_ver = ver.lstrip("v")
    asset_name = asset_name_template.format(ver=clean_ver)
    zip_path = target_bin_dir / asset_name

    try:
        url = _resolve_asset_url(repo, tag, asset_name)
        if not zip_path.exists():
            _download_and_verify_archive(url, zip_path, repo, tag, asset_name)
        else:
            try:
                verify_file_against_upstream(zip_path, repo, tag, asset_name)
            except (SystemExit, Exception):
                zip_path.unlink(missing_ok=True)
                _download_and_verify_archive(url, zip_path, repo, tag, asset_name)
        return DownloadedEngine(zip_path=zip_path, version=ver)
    except Exception as e:
        if fallback_version and fallback_version != ver:
            logger.bind(
                repo=repo,
                tag=tag,
                fallback_version=fallback_version,
                error=str(e),
            ).warning("Основной релиз движка недоступен, переключение на стабильную версию")
            fb_tag = fallback_version if fallback_version.startswith("v") else f"v{fallback_version}"
            fb_clean = fallback_version.lstrip("v")
            fb_asset = asset_name_template.format(ver=fb_clean)
            fb_zip = target_bin_dir / fb_asset
            url_fb = _resolve_asset_url(repo, fb_tag, fb_asset)
            if not fb_zip.exists():
                _download_and_verify_archive(url_fb, fb_zip, repo, fb_tag, fb_asset)
            else:
                try:
                    verify_file_against_upstream(fb_zip, repo, fb_tag, fb_asset)
                except (SystemExit, Exception):
                    fb_zip.unlink(missing_ok=True)
                    _download_and_verify_archive(url_fb, fb_zip, repo, fb_tag, fb_asset)
            return DownloadedEngine(zip_path=fb_zip, version=fallback_version)
        raise


SINGBOX_FORK_TAG = "throneproj"


def _download_single_engine(
    repo: str,
    version: str,
    asset_pattern: str,
    exe_path: Path,
    target_bin_dir: Path,
    fallback_version: str,
    *,
    executable: bool = False,
) -> str:
    dl = _download_engine(
        repo,
        version,
        asset_pattern,
        target_bin_dir,
        fallback_version=fallback_version,
    )
    _extract_binary(exe_path, dl.zip_path)
    if executable:
        exe_path.chmod(0o755)
    return dl.version


def ensure_binaries(
    ver_sb: str,
    ver_xr: str,
    force: bool = False,
    bin_dir: Path | None = None,
    platform_spec: PlatformEngineSpec | None = None,
) -> EngineBinaries:
    spec = platform_spec or detect_platform_engine_spec()
    target_bin_dir = bin_dir or app_bin_dir()
    sb_exe = target_bin_dir / spec.singbox_bin_name
    xr_exe = target_bin_dir / spec.xray_bin_name
    manifest = target_bin_dir / "current.json"
    prev: dict[str, Any] = {}
    if manifest.exists():
        try:
            loaded = json.loads(manifest.read_text("utf-8"))
            if isinstance(loaded, dict):
                prev = loaded
        except (OSError, json.JSONDecodeError):
            prev = {}

    is_fork = prev.get("singbox_fork") == SINGBOX_FORK_TAG and sb_exe.exists() and not force
    if (
        not force
        and sb_exe.exists()
        and xr_exe.exists()
        and prev.get("xray") == ver_xr
        and (is_fork or prev.get("singbox") == ver_sb)
    ):
        return EngineBinaries(singbox=sb_exe, xray=xr_exe)

    if is_fork:
        actual_sb = str(prev.get("singbox") or ver_sb)
        logger.bind(xray_version=ver_xr, singbox_fork=SINGBOX_FORK_TAG).info(
            "Обновление Xray с сохранением форка sing-box"
        )
        actual_xr = _download_single_engine(
            XRAY_REPO,
            ver_xr,
            spec.xray_asset_name,
            xr_exe,
            target_bin_dir,
            DEFAULT_XRAY_VERSION,
            executable=spec.is_posix,
        )
        actual_want: dict[str, str] = {
            "singbox": actual_sb,
            "singbox_fork": SINGBOX_FORK_TAG,
            "xray": actual_xr,
        }
    else:
        logger.bind(singbox_version=ver_sb, xray_version=ver_xr).info("Загрузка бинарных движков")
        actual_sb = _download_single_engine(
            SINGBOX_REPO,
            ver_sb,
            spec.singbox_asset_template,
            sb_exe,
            target_bin_dir,
            DEFAULT_SINGBOX_VERSION,
            executable=spec.is_posix,
        )
        actual_xr = _download_single_engine(
            XRAY_REPO,
            ver_xr,
            spec.xray_asset_name,
            xr_exe,
            target_bin_dir,
            DEFAULT_XRAY_VERSION,
            executable=spec.is_posix,
        )
        actual_want = {"singbox": actual_sb, "xray": actual_xr}

    manifest.write_text(json.dumps(actual_want), encoding="utf-8")
    return EngineBinaries(singbox=sb_exe, xray=xr_exe)
