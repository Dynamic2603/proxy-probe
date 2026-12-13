from __future__ import annotations

import base64
import binascii
import copy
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
import time
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import subprocess

from loguru import logger

from .models import BatchSandboxItem, EngineBinaries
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

SUPPORTED_SINGBOX_SS_METHODS: frozenset[str] = frozenset({
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
    "plain",
})
SUPPORTED_SINGBOX_UTLS_FINGERPRINTS: frozenset[str] = frozenset({
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
})
_RE_HEX_SHORT_ID = re.compile(r"^[0-9a-fA-F]{0,16}$")
_RE_BAD_PERCENT = re.compile(r"%(?![0-9a-fA-F]{2})")


def _validate_reality_fields(pbk: str, sid: str) -> str | None:
    if not pbk:
        return "пустой Reality public_key"
    pad = "=" * ((-len(pbk)) % 4)
    try:
        raw_key = base64.urlsafe_b64decode(pbk + pad)
        if len(raw_key) != 32:
            return "некорректная длина Reality public_key"
    except (binascii.Error, ValueError):
        return "некорректный base64 в Reality public_key"
    if sid and not _RE_HEX_SHORT_ID.match(sid):
        return "некорректный hex в Reality short_id"
    return None


def validate_outbound_config(outbound: dict[str, Any], is_xray: bool = False) -> str | None:
    """Проверяет аутбаунд на наличие параметров, вызывающих фатальный сбой старта sing-box/Xray."""
    if not isinstance(outbound, dict) or not outbound:
        return None

    raw_port = outbound.get("server_port")
    if raw_port is None and isinstance(sett := outbound.get("settings"), dict):
        raw_port = sett.get("port")
    if raw_port is not None:
        try:
            port_val = int(raw_port)
            if not (0 < port_val <= 65535):
                return f"порт вне диапазона ({port_val})"
        except (TypeError, ValueError):
            return "некорректный порт"

    if is_xray:
        if isinstance(ss := outbound.get("streamSettings"), dict):
            sec = str(ss.get("security") or "").strip().lower()
            if sec == "reality" and isinstance(rs := ss.get("realitySettings"), dict):
                pbk = str(rs.get("publicKey") or rs.get("password") or "").strip()
                sid = str(rs.get("shortId") or rs.get("short_id") or "").strip()
                if err := _validate_reality_fields(pbk, sid):
                    return err
        return None

    ptype = str(outbound.get("type") or "").strip().lower()
    if ptype == "shadowsocks":
        method = str(outbound.get("method") or "").strip().lower()
        if method and method not in SUPPORTED_SINGBOX_SS_METHODS:
            return f"неподдерживаемый шифр Shadowsocks ({method})"
    elif ptype == "wireguard":
        if not str(outbound.get("private_key") or "").strip():
            return "пустой private_key WireGuard"
        addr = outbound.get("address")
        if not isinstance(addr, list) or not any(str(x or "").strip() for x in addr):
            return "отсутствует локальный address WireGuard"
        peers = outbound.get("peers")
        if not isinstance(peers, list) or not peers:
            return "отсутствуют peers WireGuard"
        for idx, peer in enumerate(peers):
            if not isinstance(peer, dict):
                return f"некорректный peer[{idx}] WireGuard"
            if not str(peer.get("address") or "").strip():
                return f"отсутствует address у peer[{idx}] WireGuard"
            if not str(peer.get("public_key") or "").strip():
                return f"отсутствует public_key у peer[{idx}] WireGuard"
            try:
                pport = int(peer.get("port") or 0)
            except (TypeError, ValueError):
                return f"некорректный порт у peer[{idx}] WireGuard"
            if not (0 < pport <= 65535):
                return f"порт peer[{idx}] WireGuard вне диапазона ({pport})"

    if isinstance(tls := outbound.get("tls"), dict):
        utls = tls.get("utls")
        if isinstance(utls, dict) and utls.get("enabled", True) is not False:
            fp = str(utls.get("fingerprint") or "").strip().lower()
            if fp and fp not in SUPPORTED_SINGBOX_UTLS_FINGERPRINTS:
                return f"неподдерживаемый uTLS fingerprint ({fp})"
        reality = tls.get("reality")
        if isinstance(reality, dict) and reality.get("enabled"):
            pbk = str(reality.get("public_key") or "").strip()
            sid = str(reality.get("short_id") or "").strip()
            if err := _validate_reality_fields(pbk, sid):
                return err

    if isinstance(tr := outbound.get("transport"), dict) and str(tr.get("type") or "").strip().lower() == "ws":
        raw_path = tr.get("path")
        if isinstance(raw_path, str) and raw_path:
            if (
                any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_path)
                or "\\" in raw_path
                or raw_path.startswith(":")
                or _RE_BAD_PERCENT.search(raw_path)
            ):
                return "некорректный path WebSocket"
            try:
                parsed_ws = urllib.parse.urlsplit(raw_path)
                if parsed_ws.scheme and not parsed_ws.netloc and not raw_path.startswith("/"):
                    return "некорректный URL path WebSocket"
            except ValueError:
                return "некорректный path WebSocket"
    return None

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


_DEFAULT_WG_ALLOWED_IPS: list[str] = ["0.0.0.0/0", "::/0"]


@dataclass(frozen=True, slots=True)
class PreparedSingboxEntry:
    is_endpoint: bool
    entry: dict[str, Any]


def _prepare_singbox_entry(outbound: dict[str, Any], tag: str) -> PreparedSingboxEntry:
    """Нормализует запись sing-box: WireGuard/AWG -> endpoints с allowed_ips, остальные -> outbounds."""
    entry = copy.deepcopy(outbound)
    entry["tag"] = tag
    if str(entry.get("type") or "").strip().lower() == "wireguard":
        raw_peers = entry.get("peers")
        if isinstance(raw_peers, list):
            for peer in raw_peers:
                if isinstance(peer, dict) and not peer.get("allowed_ips"):
                    peer["allowed_ips"] = list(_DEFAULT_WG_ALLOWED_IPS)
        return PreparedSingboxEntry(is_endpoint=True, entry=entry)
    return PreparedSingboxEntry(is_endpoint=False, entry=entry)


def _assemble_singbox_config(
    inbounds: list[dict[str, Any]],
    outbounds: list[dict[str, Any]],
    endpoints: list[dict[str, Any]],
    route: dict[str, Any],
    log_path: str = "",
    extra_outbounds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Собирает итоговый JSON-конфиг sing-box (SSOT для одиночного и пакетного режимов)."""
    all_outbounds = list(outbounds)
    all_endpoints = list(endpoints)
    if extra_outbounds:
        all_outbounds.extend(copy.deepcopy(extra) for extra in extra_outbounds)
    all_outbounds.append({"type": "direct", "tag": "direct"})
    cfg: dict[str, Any] = {
        "log": {"level": "error", "output": log_path} if log_path else {"level": "error"},
        "inbounds": inbounds,
        "outbounds": all_outbounds,
        "route": route,
    }
    if all_endpoints:
        cfg["endpoints"] = all_endpoints
    return cfg


def build_singbox_config(
    outbound: dict[str, Any],
    port: int,
    log_path: str = "",
    extra_outbounds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    prepared = _prepare_singbox_entry(outbound, "probe")
    endpoints = [prepared.entry] if prepared.is_endpoint else []
    outbounds = [] if prepared.is_endpoint else [prepared.entry]
    return _assemble_singbox_config(
        inbounds=[{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
        outbounds=outbounds,
        endpoints=endpoints,
        route={"final": "probe"},
        log_path=log_path,
        extra_outbounds=extra_outbounds,
    )


def build_xray_config(
    outbound: dict[str, Any],
    port: int,
    log_path: str = "",
    extra_outbounds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    outbounds = [outbound]
    if extra_outbounds:
        outbounds.extend(extra_outbounds)
    return {
        "log": (
            {"loglevel": "error", "access": "", "error": log_path}
            if log_path
            else {"loglevel": "error", "access": ""}
        ),
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "http"}],
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": []},
    }


def build_singbox_batch_config(
    items: list[BatchSandboxItem],
    extra_outbounds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Формирует мультипортовую конфигурацию sing-box для пакетной проверки пачки серверов."""
    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = []
    endpoints: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        in_tag = f"in-{idx}"
        out_tag = f"probe-{idx}"
        inbounds.append(
            {
                "type": "mixed",
                "tag": in_tag,
                "listen": "127.0.0.1",
                "listen_port": item.port,
            }
        )
        prepared = _prepare_singbox_entry(item.outbound, out_tag)
        if prepared.is_endpoint:
            endpoints.append(prepared.entry)
        else:
            outbounds.append(prepared.entry)
        rules.append({"inbound": [in_tag], "outbound": out_tag})

    return _assemble_singbox_config(
        inbounds=inbounds,
        outbounds=outbounds,
        endpoints=endpoints,
        route={"rules": rules, "final": "direct"},
        extra_outbounds=extra_outbounds,
    )


def build_xray_batch_config(
    items: list[BatchSandboxItem],
    extra_outbounds: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Формирует мультипортовую конфигурацию Xray для пакетной проверки пачки серверов."""
    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        in_tag = f"in-{idx}"
        out_tag = f"probe-{idx}"
        inbounds.append(
            {
                "listen": "127.0.0.1",
                "port": item.port,
                "protocol": "http",
                "tag": in_tag,
            }
        )
        ob = xray_shorthand_to_v2ray(item.outbound)
        ob["tag"] = out_tag
        outbounds.append(ob)
        rules.append(
            {
                "type": "field",
                "inboundTag": [in_tag],
                "outboundTag": out_tag,
            }
        )

    if extra_outbounds:
        outbounds.extend(extra_outbounds)
    return {
        "log": {"loglevel": "error", "access": ""},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def xray_shorthand_to_v2ray(o: dict[str, Any]) -> dict[str, Any]:
    s = o.get("settings")
    if isinstance(s, dict) and ("vnext" in s or "servers" in s):
        out = copy.deepcopy(o)
        out["tag"] = "probe"
        return out
    s = s or {}
    ss = dict(o.get("streamSettings", {}))
    net = ss.get("network", "tcp")
    sec = ss.get("security") or "none"
    addr = s.get("address") or ""
    port = int(s.get("port") or 0)
    user = {
        "id": s.get("id", ""),
        "encryption": s.get("encryption", "none"),
        "flow": s.get("flow", ""),
    }
    ss["network"] = "tcp" if net in ("raw", "none") else net
    ss["security"] = sec
    if net == "xhttp":
        xh = dict(ss.get("xhttpSettings") or {})
        xh.setdefault("path", "/")
        ss["xhttpSettings"] = xh
    if sec == "tls":
        ts = dict(ss.get("tlsSettings") or {})
        ts.setdefault("serverName", addr)
        ss["tlsSettings"] = ts
    elif sec == "reality":
        rs = ss.get("realitySettings") or {}
        rs2: dict[str, Any] = {
            "serverName": rs.get("serverName") or addr,
            "fingerprint": rs.get("fingerprint") or "",
            "publicKey": rs.get("password") or rs.get("publicKey") or "",
            "spiderX": rs.get("spiderX") or "/",
        }
        if sid := (rs.get("shortId") or rs.get("short_id")):
            rs2["shortId"] = sid
        ss["realitySettings"] = rs2
    return {
        "protocol": "vless",
        "tag": "probe",
        "settings": {"vnext": [{"address": addr, "port": port, "users": [user]}]},
        "streamSettings": ss,
    }


def wait_port(
    port: int,
    proc: subprocess.Popen | None,
    timeout: float = 12.0,
    stop_event: threading.Event | None = None,
) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if stop_event is not None and stop_event.is_set():
            return False
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return True
        except OSError:
            pass
        if stop_event is not None and stop_event.is_set():
            return False
        time.sleep(0.02)
    return False
