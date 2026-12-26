from __future__ import annotations

import concurrent.futures
import contextlib
import sys
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from curl_cffi import requests as cffi_requests

from .models import Server, ThroneGroup, normalize_visibilities
from .parsers import SUBSCRIPTION_USER_AGENT, extract_host_port, extract_tag, parse_subscription
from .security import is_insecure_server
from .throne import read_profiles_for_group
from .ui_prompts import select_groups_interactive

__all__ = [
    "FilteredServers",
    "GatheredSources",
    "dedupe_servers",
    "fetch_subscription",
    "fetch_subscriptions_batch",
    "filter_insecure_servers",
    "gather_sources",
    "interactive_select",
    "pause_on_exit",
]


@dataclass(frozen=True, slots=True)
class FilteredServers:
    safe: list[Server]
    insecure: list[Server]


@dataclass(frozen=True, slots=True)
class GatheredSources:
    servers: list[Server]
    warnings: list[str]


def pause_on_exit(no_pause: bool = False) -> None:
    if not no_pause and sys.stdin and sys.stdin.isatty():
        with contextlib.suppress(EOFError, KeyboardInterrupt):
            input("\nНажмите Enter для выхода...")


def _merge_subscription_headers(
    extra_headers: Mapping[str, str] | Sequence[tuple[str, str]] | None,
) -> dict[str, str]:
    merged: dict[str, str] = {"User-Agent": SUBSCRIPTION_USER_AGENT, "Accept": "*/*"}
    if not extra_headers:
        return merged
    items = extra_headers.items() if isinstance(extra_headers, Mapping) else extra_headers
    lower_to_key = {k.lower(): k for k in merged}
    for raw_key, raw_val in items:
        clean_key = str(raw_key).strip()
        if not clean_key:
            continue
        low_key = clean_key.lower()
        if low_key in lower_to_key:
            merged.pop(lower_to_key[low_key], None)
        lower_to_key[low_key] = clean_key
        merged[clean_key] = str(raw_val)
    return merged


def fetch_subscription(
    url: str,
    timeout: float = 25.0,
    headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
) -> bytes | None:
    merged_headers = _merge_subscription_headers(headers)
    if url.strip().lower().startswith("file://"):
        try:
            req = urllib.request.Request(url, headers=merged_headers)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except (OSError, urllib.error.URLError, ValueError):
            return None
    try:
        resp = cffi_requests.get(
            url,
            impersonate="chrome",
            headers=merged_headers,
            timeout=timeout,
        )
        if int(resp.status_code) >= 400:
            return None
        return bytes(resp.content or b"")
    except (cffi_requests.RequestsError, OSError, ValueError):
        return None


def fetch_subscriptions_batch(
    urls: list[str],
    max_workers: int = 8,
    timeout: float = 25.0,
    headers_by_url: Mapping[str, Mapping[str, str] | Sequence[tuple[str, str]]] | None = None,
) -> dict[str, bytes | None]:
    """Параллельно скачивает список URL подписок через пул потоков."""
    unique_urls = list(dict.fromkeys(u for u in urls if u))
    if not unique_urls:
        return {}
    results: dict[str, bytes | None] = {}
    workers = min(max_workers, len(unique_urls))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        fut_map = {
            (
                executor.submit(fetch_subscription, u, timeout, sub_headers)
                if (sub_headers := (headers_by_url.get(u) if headers_by_url else None))
                else executor.submit(fetch_subscription, u, timeout)
            ): u
            for u in unique_urls
        }
        for fut in concurrent.futures.as_completed(fut_map):
            url = fut_map[fut]
            try:
                results[url] = fut.result()
            except (OSError, ValueError):
                results[url] = None
    return results


_SOURCE_PRIORITY: dict[str, int] = {"fresh": 3, "db": 2, "cache": 1}


def dedupe_servers(items: list[Server]) -> list[Server]:
    """Дедуплицирует серверы по их канонической конфигурации (SSOT).

    Приоритет источников: fresh (онлайн/конфиг) > db (БД Throne) > cache (накопительный пул).
    При совпадении конфигурации в разных категориях видимости объединяет их в visibilities.
    """
    seen: dict[str, Server] = {}
    for it in items:
        key = it.config_identity
        if key in seen:
            cur = seen[key]
            merged_vis = normalize_visibilities((*cur.visibilities, *it.visibilities))
            cur_prio = _SOURCE_PRIORITY.get(cur.source, 0)
            new_prio = _SOURCE_PRIORITY.get(it.source, 0)
            if new_prio > cur_prio or (
                new_prio == cur_prio and cur.name == cur.host_port and it.name != it.host_port
            ):
                it.visibilities = merged_vis
                seen[key] = it
            else:
                cur.visibilities = merged_vis
            continue
        it.visibilities = normalize_visibilities(it.visibilities)
        seen[key] = it
    return list(seen.values())


def filter_insecure_servers(servers: list[Server]) -> FilteredServers:
    """Разделяет список серверов на безопасные и небезопасные."""
    safe: list[Server] = []
    insecure: list[Server] = []
    for s in servers:
        if is_insecure_server(s):
            insecure.append(s)
        else:
            safe.append(s)
    return FilteredServers(safe=safe, insecure=insecure)


def gather_sources(
    groups: list[ThroneGroup],
    selected: set[int],
    no_fetch: bool,
    prefetched: dict[str, bytes] | None = None,
    fetch_workers: int = 8,
    extra_group_servers: dict[int, list[Server]] | None = None,
) -> GatheredSources:
    warnings: list[str] = []
    all_items: list[Server] = []

    fetched_map: dict[str, bytes | None] = dict(prefetched) if prefetched else {}
    if not no_fetch:
        active_subs = [
            g
            for g in groups
            if g.id in selected and g.url and g.url not in fetched_map
        ]
        urls_to_fetch = [g.url for g in active_subs]
        headers_by_url = {g.url: g.headers for g in active_subs if g.headers}
        if urls_to_fetch:
            batch_res = fetch_subscriptions_batch(
                urls_to_fetch,
                max_workers=fetch_workers,
                headers_by_url=headers_by_url or None,
            )
            fetched_map.update(batch_res)

    for g in groups:
        gid = g.id
        if gid not in selected:
            continue
        gname = g.name or f"Group {gid}"

        if extra_group_servers is not None and gid in extra_group_servers:
            db_items = list(extra_group_servers[gid])
            if gid >= 0:
                for srv in db_items:
                    srv.visibilities = (g.visibility,)
        else:
            try:
                db_items = read_profiles_for_group(gid, gname)
                for srv in db_items:
                    srv.visibilities = (g.visibility,)
            except (OSError, SystemExit):
                db_items = []

        online_items: list[Server] = []
        url = g.url
        if not no_fetch and url:
            data = fetched_map.get(url)
            if data is None:
                if db_items:
                    warnings.append(f"Подписка «{gname}» (id {gid}) недоступна онлайн — взято только из БД Throne")
                else:
                    warnings.append(f"Подписка «{gname}» (id {gid}) недоступна онлайн и отсутствует в БД")
            else:
                entries = parse_subscription(data)
                for entry in entries:
                    hp = extract_host_port(entry.outbound)
                    if not hp.host:
                        continue
                    online_items.append(
                        Server(
                            group_id=gid,
                            group_name=gname,
                            name=extract_tag(entry.outbound) or f"{hp.host}:{hp.port}",
                            engine=entry.engine,
                            server=hp.host,
                            server_port=hp.port,
                            import_obj=entry.outbound,
                            source="fresh",
                            visibilities=(g.visibility,),
                        )
                    )
                if not online_items and not db_items:
                    warnings.append(f"Подписка «{gname}» (id {gid}) не содержит распознанных серверов")

        items = dedupe_servers(db_items + online_items)

        if items:
            filtered = filter_insecure_servers(items)
            if filtered.insecure:
                warnings.append(
                    f"Отфильтровано {len(filtered.insecure)} небезопасных серверов в группе «{gname}» "
                    "(Insecure TLS / открытый трафик / устаревшие шифры)"
                )
            items = filtered.safe

        all_items.extend(dedupe_servers(items))
    return GatheredSources(servers=all_items, warnings=warnings)


def interactive_select(
    groups: list[ThroneGroup],
    counts: dict[int, int],
    *,
    default_selected: set[int] | None = None,
) -> set[int]:
    return select_groups_interactive(groups, counts, default_selected=default_selected)
