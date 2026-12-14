"""Загрузка автономных источников подписок, накопительного пула и локального WARP."""

from __future__ import annotations

import json
import os
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .cache import ResultCache

from .cache import server_from_cache_entry
from .engines import project_root, validate_outbound_config
from .models import (
    RESULT_ALIVE,
    RESULT_BLOCK,
    RESULT_OK,
    STATE_ACTIVE,
    STATE_DEGRADED,
    EngineType,
    Server,
    ThroneGroup,
    Visibility,
)
from .parsers import extract_host_port
from .security import is_insecure_server

POOL_GROUP_ID = -2
WARP_GROUP_ID = -3
SUBS_FILE_ENV = "PROXY_PROBE_SUBS_FILE"
DEFAULT_SUBS_FILENAME = "subscriptions.json"
_AUTO_SUB_ID_START = 10001
_CLI_SUB_ID_START = 20001
_ALLOWED_SUB_SCHEMES = frozenset({"http", "https", "file"})


@dataclass(frozen=True, slots=True)
class SubscriptionSpec:
    id: int
    name: str
    url: str
    visibility: Visibility
    enabled: bool = True
    headers: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class SubscriptionsConfig:
    subscriptions: tuple[SubscriptionSpec, ...]

    def active_groups(self) -> list[ThroneGroup]:
        """Возвращает включённые подписки в формате ThroneGroup."""
        return [
            ThroneGroup(
                id=sub.id,
                name=sub.name,
                url=sub.url,
                visibility=sub.visibility,
                headers=sub.headers,
            )
            for sub in self.subscriptions
            if sub.enabled
        ]


@dataclass(frozen=True, slots=True)
class WarpLoadResult:
    servers: list[Server]
    warnings: list[str]


def default_subs_path(custom_path: Path | str | None = None) -> Path:
    """Возвращает путь к автономному JSON-конфигу подписок (без создания файла)."""
    if custom_path:
        return Path(custom_path).resolve()
    if env_path := os.environ.get(SUBS_FILE_ENV):
        return Path(env_path).resolve()
    return project_root() / DEFAULT_SUBS_FILENAME


def _validate_subscription_url(raw_url: str, label: str) -> None:
    parsed = urllib.parse.urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SUB_SCHEMES:
        raise ValueError(f"{label}: недопустимая схема URL")
    if scheme in {"http", "https"} and not parsed.netloc:
        raise ValueError(f"{label}: отсутствует хост в URL")
    if scheme == "file" and not parsed.path:
        raise ValueError(f"{label}: отсутствует путь в file-URL")


def _parse_subscription_headers(raw_headers: Any, label: str) -> tuple[tuple[str, str], ...]:
    if raw_headers is None:
        return ()
    if not isinstance(raw_headers, dict):
        # Единый контракт ValueError для ошибок схемы JSON-конфига
        raise ValueError(f"{label}: поле 'headers' должно быть JSON-объектом")  # noqa: TRY004
    parsed: list[tuple[str, str]] = []
    for raw_key, raw_val in raw_headers.items():
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise ValueError(f"{label}: имя заголовка в 'headers' должно быть непустой строкой")
        clean_key = raw_key.strip()
        if "\r" in clean_key or "\n" in clean_key:
            raise ValueError(f"{label}: недопустимый перевод строки в имени заголовка")
        if not isinstance(raw_val, str):
            raise ValueError(  # noqa: TRY004
                f"{label}: значение заголовка '{clean_key}' должно быть строкой"
            )
        if "\r" in raw_val or "\n" in raw_val:
            raise ValueError(
                f"{label}: недопустимый перевод строки в значении заголовка '{clean_key}'"
            )
        parsed.append((clean_key, raw_val))
    return tuple(parsed)


def parse_subscriptions_config(raw_text: str) -> SubscriptionsConfig:
    """Разбирает и валидирует JSON-конфигурацию автономных подписок."""
    try:
        data: Any = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Некорректный JSON в конфиге подписок: {exc}") from exc

    if not isinstance(data, dict):
        # Единый контракт ValueError для ошибок схемы JSON-конфига
        raise ValueError("Конфиг подписок должен быть JSON-объектом с полем 'subscriptions'")  # noqa: TRY004

    raw_items = data.get("subscriptions")
    if not isinstance(raw_items, list):
        # Единый контракт ValueError для ошибок схемы JSON-конфига
        raise ValueError("Поле 'subscriptions' должно быть списком")  # noqa: TRY004

    specs: list[SubscriptionSpec] = []
    used_ids: set[int] = set()
    next_auto_id = _AUTO_SUB_ID_START

    for idx, item in enumerate(raw_items, start=1):
        label = f"Подписка #{idx}"
        if not isinstance(item, dict):
            # Единый контракт ValueError для ошибок схемы JSON-конфига
            raise ValueError(f"{label}: ожидается JSON-объект")  # noqa: TRY004

        raw_url = str(item.get("url") or "").strip()
        if not raw_url:
            raise ValueError(f"{label}: отсутствует 'url'")
        _validate_subscription_url(raw_url, label)

        raw_id = item.get("id")
        if raw_id is None:
            while next_auto_id in used_ids:
                next_auto_id += 1
            gid = next_auto_id
            next_auto_id += 1
        else:
            if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id <= 0:
                raise ValueError(f"{label}: поле 'id' должно быть положительным целым числом")
            if raw_id in used_ids:
                raise ValueError(f"{label}: дублирующийся id={raw_id}")
            gid = raw_id
        used_ids.add(gid)

        raw_enabled = item.get("enabled", True)
        if not isinstance(raw_enabled, bool):
            # Единый контракт ValueError для ошибок схемы JSON-конфига
            raise ValueError(f"{label}: поле 'enabled' должно быть булевым")  # noqa: TRY004

        raw_vis = item.get("visibility")
        if not isinstance(raw_vis, str) or not raw_vis.strip():
            raise ValueError(f"{label}: отсутствует обязательное поле 'visibility' ('private' или 'public')")
        try:
            visibility = Visibility(raw_vis.strip().lower())
        except ValueError as exc:
            raise ValueError(
                f"{label}: недопустимое значение 'visibility'={raw_vis!r} (ожидается 'private' или 'public')"
            ) from exc

        raw_name = str(item.get("name") or "").strip()
        name = raw_name or f"Sub {gid}"
        parsed_headers = _parse_subscription_headers(item.get("headers"), label)
        specs.append(
            SubscriptionSpec(
                id=gid,
                name=name,
                url=raw_url,
                visibility=visibility,
                enabled=raw_enabled,
                headers=parsed_headers,
            )
        )

    return SubscriptionsConfig(subscriptions=tuple(specs))


def load_subscriptions_file(path: Path) -> SubscriptionsConfig:
    """Читает и валидирует файл конфигурации подписок с диска."""
    if not path.is_file():
        raise FileNotFoundError(f"Файл подписок не найден: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValueError(f"Не удалось прочитать конфиг подписок {path}: {exc}") from exc
    return parse_subscriptions_config(raw_text)


def build_cli_url_groups(
    urls: Sequence[str],
    *,
    start_id: int = _CLI_SUB_ID_START,
    visibility: Visibility = Visibility.PRIVATE,
) -> list[ThroneGroup]:
    """Преобразует переданные через CLI URL подписок в ThroneGroup без утечки токенов в имени."""
    groups: list[ThroneGroup] = []
    gid = start_id
    for idx, raw_url in enumerate(urls, start=1):
        url = raw_url.strip()
        if not url:
            continue
        _validate_subscription_url(url, f"CLI-подписка #{idx}")
        parsed = urllib.parse.urlsplit(url)
        label_host = parsed.hostname or Path(parsed.path).name or "local"
        seq_num = len(groups) + 1
        groups.append(
            ThroneGroup(
                id=gid,
                name=f"CLI #{seq_num} ({label_host})",
                url=url,
                visibility=visibility,
            )
        )
        gid += 1
    return groups


def extract_pool_servers(cache: ResultCache) -> list[Server]:
    """Извлекает из кэша ранее успешные узлы (ACTIVE/DEGRADED) для накопительного пула."""
    servers: list[Server] = []
    for rec in cache.entries.values():
        res = str(rec.get("result") or "")
        state = str(rec.get("state") or "")
        if state not in (STATE_ACTIVE, STATE_DEGRADED) and res not in (RESULT_OK, RESULT_ALIVE, RESULT_BLOCK):
            continue
        srv = server_from_cache_entry(rec, require_endpoint=True)
        if srv is None:
            continue
        if validate_outbound_config(srv.import_obj, is_xray=srv.engine == EngineType.XRAY):
            continue
        srv.group_id = POOL_GROUP_ID
        srv.group_name = "Накопительный пул"
        srv.source = "cache"
        srv.result = ""
        srv.from_cache = False
        servers.append(srv)
    return servers


def load_warp_source_servers(path: Path) -> WarpLoadResult:
    """Загружает локально сохранённые профили WARP (warp-awg.txt) в общий пул."""
    if not path.is_file():
        return WarpLoadResult(servers=[], warnings=[])
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        return WarpLoadResult(servers=[], warnings=[f"Не удалось прочитать {path.name}: {exc}"])

    servers: list[Server] = []
    warnings: list[str] = []
    for line_num, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or not line.startswith(("[", "{")):
            continue
        try:
            parsed: Any = json.loads(line)
        except json.JSONDecodeError as exc:
            warnings.append(f"{path.name}:{line_num}: некорректный JSON ({exc})")
            continue

        raw_items = parsed if isinstance(parsed, list) else [parsed]
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            if str(item.get("type") or "").strip().lower() != "wireguard":
                continue
            if validate_outbound_config(item, is_xray=False):
                continue
            if is_insecure_server(item, engine=EngineType.SINGBOX):
                continue
            hp = extract_host_port(item)
            if not hp.host or hp.port <= 0:
                continue
            tag = str(item.get("tag") or "").strip() or f"WARP {hp.host}:{hp.port}"
            servers.append(
                Server(
                    group_id=WARP_GROUP_ID,
                    group_name="WARP (локальный)",
                    name=tag,
                    engine=EngineType.SINGBOX,
                    server=hp.host,
                    server_port=hp.port,
                    import_obj=item,
                    source="fresh",
                    visibilities=(Visibility.PRIVATE,),
                )
            )
    return WarpLoadResult(servers=servers, warnings=warnings)


__all__ = [
    "DEFAULT_SUBS_FILENAME",
    "POOL_GROUP_ID",
    "SUBS_FILE_ENV",
    "WARP_GROUP_ID",
    "SubscriptionSpec",
    "SubscriptionsConfig",
    "WarpLoadResult",
    "build_cli_url_groups",
    "default_subs_path",
    "extract_pool_servers",
    "load_subscriptions_file",
    "load_warp_source_servers",
    "parse_subscriptions_config",
]
