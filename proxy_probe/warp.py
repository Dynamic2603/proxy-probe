"""Генератор и пробер конфигураций Cloudflare WARP (WireGuard / AmneziaWG 3.1) -> warp-awg.txt."""

from __future__ import annotations

import concurrent.futures
import contextlib
import copy
import dataclasses
import json
import random
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import threading
    from collections.abc import Sequence

from loguru import logger

from .engines import alloc_port
from .logging import ProgressCheckpointTracker, make_progress_bar
from .models import (
    RESULT_ALIVE,
    RESULT_DEAD,
    RESULT_OK,
    EngineBinaries,
    EngineType,
    ProbeOutcome,
    ProbeTimeouts,
    Server,
    Stage2Mode,
)
from .parsers import extract_host_port
from .prober import (
    AGY_PRINT_TIMEOUT_DEFAULT,
    IpGeoCheckCache,
    ProcessRegistry,
    QuotaCircuitBreaker,
    run_agy_probe,
    run_liveness_batch,
)
from .ui import print_results_table
from .warp_api import (
    WarpAccount,
    WarpKeyPair,
    register_warp_account,
    register_warp_with_fallback,
)

WARP_OUTPUT_FILENAME = "warp-awg.txt"

WARP_SUBNET_PREFIXES: tuple[str, ...] = (
    "162.159.192",
    "162.159.193",
    "162.159.195",
    "188.114.96",
    "188.114.97",
    "188.114.98",
    "188.114.99",
)
WARP_PORTS: tuple[int, ...] = (
    2408,
    500,
    1701,
    4500,
    854,
    859,
    864,
    878,
    880,
    890,
    894,
    903,
    908,
    939,
    946,
    987,
    1002,
    1018,
    1074,
    1387,
    1843,
    2371,
    2506,
    3138,
    3476,
    3581,
    3854,
    4177,
    4198,
    4233,
    5279,
    5956,
    7103,
    7152,
    7156,
    7281,
    7559,
    8319,
    8742,
    8854,
    8886,
)






@dataclasses.dataclass(frozen=True, slots=True)
class WarpGenConfig:
    count: int = 12
    awg: bool = True
    check_agy: bool = False
    proxy_url: str = ""
    out_path: Path = Path(WARP_OUTPUT_FILENAME)
    preflight_timeout: float = 5.0
    use_payload_check: bool = True
    payload_timeout: float = 8.0
    geo_precheck_timeout: float = 8.0
    probe_timeout: float = 60.0
    print_timeout: str = AGY_PRINT_TIMEOUT_DEFAULT
    workers: int = 3


@dataclasses.dataclass(frozen=True, slots=True)
class WarpRunSummary:
    tested: int
    alive: int
    agy_ok: int
    exported: int
    out_path: Path
    servers: list[Server]


def generate_wg_keypair(singbox_bin: str | Path) -> WarpKeyPair:
    """Генерирует пару ключей Curve25519 через встроенную команду sing-box."""
    raw = subprocess.check_output(
        [str(singbox_bin), "generate", "wg-keypair"],
        text=True,
        timeout=10,
    )
    priv = ""
    pub = ""
    for line in raw.splitlines():
        if line.startswith("PrivateKey:"):
            priv = line.removeprefix("PrivateKey:").strip()
        elif line.startswith("PublicKey:"):
            pub = line.removeprefix("PublicKey:").strip()
    if not priv or not pub:
        raise RuntimeError(f"sing-box generate wg-keypair вернул некорректный вывод: {raw!r}")
    return WarpKeyPair(private_key=priv, public_key=pub)


def build_sip_invite_i1() -> str:
    """Формирует рандомизированную сигнатуру SIP INVITE (<b 0x...>) для AWG 3.1 I1."""
    branch = "".join(random.choices("0123456789abcdef", k=16))
    call_id = random.randint(100_000_000, 999_999_999)
    tag = random.randint(1_000_000_000, 3_999_999_999)
    cseq = random.randint(1000, 50_000)
    sip = (
        f"INVITE sip:bob@biloxi.com SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK{branch}\r\n"
        f"Max-Forwards: 70\r\n"
        f"To: Bob <sip:bob@biloxi.com>\r\n"
        f"From: Alice <sip:alice@atlanta.com>;tag={tag}\r\n"
        f"Call-ID: {call_id}@pc33.atlanta.com\r\n"
        f"CSeq: {cseq} INVITE\r\n"
        f"Contact: <sip:alice@pc33.atlanta.com>\r\n"
        f"Content-Type: application/sdp\r\n"
        f"Content-Length: 0\r\n\r\n"
    ).encode("ascii")
    return f"<b 0x{sip.hex()}>"


def build_awg31_params(i1: str | None = None) -> dict[str, Any]:
    """Возвращает параметры обфускации AmneziaWG 3.1, совместимые с Cloudflare WARP."""
    return {
        "jc": 3,
        "jmin": 64,
        "jmax": 128,
        "h1": "1",
        "h2": "2",
        "h3": "3",
        "h4": "4",
        "i1": i1 or build_sip_invite_i1(),
        "content_padding_addition": "10-100",
        "rekey_after_time": "100-120",
        "rekey_timeout": "3-7",
        "reject_after_time": "150-180",
        "keepalive_timeout": "5-15",
        "max_handshake_attempts": "15-20",
    }


















def pick_warp_endpoints(
    count: int,
    *,
    assigned_host: str = "",
    assigned_ports: Sequence[int] = (),
    exclude: Sequence[tuple[str, int]] = (),
) -> list[tuple[str, int]]:
    """Подбирает (ip, port) для WARP — не более 1 порта на уникальный IP за прогон.

    Консервативная эвристика. Обзор https://github.com/DanielLavrushin/tspu-docs от 2026-12-11
    (коммит 14df465899d48e0e0a0fd4f792b8a278b8102f2a) описывает счётчик объёма соединения по сети
    назначения (~16 КБ; зависит от оператора и региона) и заморозку UDP с 10-12.11.2026; прежнее
    обоснование (L3-хэширование (src_ip, dst_ip, ip_proto) и таймеры 40-600 с из обзора 2026-11-18)
    новым обзором не подтверждено. Эвристика сохранена до живой проверки на канале замера.
    """
    target = max(1, count)
    picked: list[tuple[str, int]] = []
    excluded: set[tuple[str, int]] = set(exclude)
    seen_hosts: set[str] = set()

    if assigned_host:
        ports_seq = list(assigned_ports) if assigned_ports else [2408, 500, 1701, 4500]
        for port in ports_seq:
            hp = (assigned_host, int(port))
            if hp not in excluded:
                seen_hosts.add(assigned_host)
                picked.append(hp)
                break
        if len(picked) >= target:
            return picked

    attempts = 0
    max_attempts = target * 40
    while len(picked) < target and attempts < max_attempts:
        attempts += 1
        prefix = random.choice(WARP_SUBNET_PREFIXES)
        octet = random.randint(1, 254)
        host = f"{prefix}.{octet}"
        if host in seen_hosts:
            continue
        port = random.choice(WARP_PORTS)
        hp = (host, port)
        if hp not in excluded:
            seen_hosts.add(host)
            picked.append(hp)
    return picked


def build_warp_outbound(
    account: WarpAccount,
    host: str,
    port: int,
    *,
    awg: bool = True,
    awg_i1: str | None = None,
    tag: str = "",
) -> dict[str, Any]:
    """Формирует JSON-профиль sing-box (type=wireguard) для WARP / AmneziaWG 3.1."""
    peer: dict[str, Any] = {
        "address": host,
        "port": int(port),
        "public_key": account.peer_public_key,
        "persistent_keepalive_interval": "25-35",
    }
    if account.reserved:
        peer["reserved"] = list(account.reserved)

    ob: dict[str, Any] = {
        "type": "wireguard",
        "tag": tag or f"WARP {'AWG3.1' if awg else 'WG'} {host}:{port}",
        "address": [f"{account.ipv4}/32"],
        "mtu": 1280,
        "private_key": account.private_key,
        "peers": [peer],
    }
    if awg:
        ob["amnezia_wg"] = build_awg31_params(i1=awg_i1)
    return ob


def _load_existing_warp_entries(path: Path) -> list[dict[str, Any]]:
    """Читает ранее накопленные JSON-профили WireGuard/WARP из файла подписки."""
    if not path.is_file():
        return []
    try:
        text = path.read_text("utf-8", errors="replace")
    except OSError:
        return []
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        raw = line.strip()
        if not raw or not raw.startswith(("[", "{")):
            continue
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            continue
        items = parsed if isinstance(parsed, list) else [parsed]
        entries.extend(
            item
            for item in items
            if isinstance(item, dict) and str(item.get("type") or "").strip().lower() == "wireguard"
        )
    return entries


def _outbound_endpoint_pair(ob: dict[str, Any]) -> tuple[str, int] | None:
    hp = extract_host_port(ob)
    if hp.host and hp.port > 0:
        return (hp.host, hp.port)
    return None


def write_warp_import_file(
    servers: Sequence[Server],
    path: Path,
    *,
    accumulate: bool = True,
    agy_only: bool = False,
) -> int:
    """Экспортирует рабочие WARP-конфиги (sing-box JSON-массив) в warp-awg.txt с накоплением."""
    alive = [
        s
        for s in servers
        if (s.is_exportable if agy_only else s.is_alive_exportable) and s.import_obj
    ]
    alive.sort(key=lambda s: s.export_rank, reverse=True)
    if not alive:
        if not accumulate and path.is_file():
            tmp_path = path.with_suffix(".tmp")
            tmp_path.write_text("[]\n", encoding="utf-8")
            tmp_path.replace(path)
        return 0

    merged: list[dict[str, Any]] = []
    seen_eps: set[tuple[str, int]] = set()
    for s in alive:
        ob = copy.deepcopy(s.import_obj)
        ob.pop("detour", None)
        ob["tag"] = s.formatted_tag
        if ep := _outbound_endpoint_pair(ob):
            seen_eps.add(ep)
        merged.append(ob)

    if accumulate:
        for existing in _load_existing_warp_entries(path):
            ep = _outbound_endpoint_pair(existing)
            if ep is not None and ep in seen_eps:
                continue
            if ep is not None:
                seen_eps.add(ep)
            merged.append(existing)

    if path.exists() and path.stat().st_size > 0:
        with contextlib.suppress(OSError):
            shutil.copy2(path, path.with_suffix(".txt.bak"))

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".tmp")
    with tmp_path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(merged, ensure_ascii=False) + "\n")
    tmp_path.replace(path)
    return len(merged)


def generate_and_probe_warp_candidates(
    *,
    bins: EngineBinaries,
    count: int = 12,
    awg: bool = True,
    proxy_url: str = "",
    exclude_endpoints: Sequence[tuple[str, int]] = (),
    existing_out_path: Path | None = None,
    cache_path: Path | None = None,
    out_dir: Path | None = None,
    timeouts: ProbeTimeouts | None = None,
    use_payload_check: bool = True,
    use_geo_precheck: bool = False,
    stage2_mode: Stage2Mode = Stage2Mode.AGY,
    geo_cache: IpGeoCheckCache | None = None,
    gemini_api_key: str = "",
    workers: int = 3,
    group_id: int = 0,
    group_name: str = "warp-awg",
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
) -> list[Server]:
    """Генерирует и проверяет партию WARP-эндпоинтов через изолированные процессы sing-box."""
    logger.bind(stage="warp", count=count, awg=awg).info("Генерация ключей и регистрация Cloudflare WARP")
    keypair = generate_wg_keypair(bins.singbox)
    target_out_dir = out_dir or (existing_out_path.parent if existing_out_path else Path.cwd())
    account = register_warp_with_fallback(
        keypair,
        bins,
        proxy_url=proxy_url,
        cache_path=cache_path,
        out_dir=target_out_dir,
        stop_event=stop_event,
        registry=registry,
    )
    logger.bind(
        stage="warp",
        account_id_prefix=account.account_id[:8],
        ipv4=account.ipv4,
        endpoint_host=account.assigned_endpoint_host or "auto",
    ).info("Аккаунт Cloudflare WARP зарегистрирован")

    excluded = list(exclude_endpoints)
    if existing_out_path is not None:
        existing_entries = _load_existing_warp_entries(existing_out_path)
        excluded.extend(ep for ob in existing_entries if (ep := _outbound_endpoint_pair(ob)) is not None)

    endpoints = pick_warp_endpoints(
        count,
        assigned_host=account.assigned_endpoint_host,
        assigned_ports=account.assigned_ports,
        exclude=excluded,
    )
    shared_i1 = build_sip_invite_i1() if awg else None

    servers: list[Server] = []
    for idx, (host, port) in enumerate(endpoints, 1):
        ob = build_warp_outbound(account, host, port, awg=awg, awg_i1=shared_i1)
        servers.append(
            Server(
                group_id=group_id,
                group_name=group_name,
                name=ob["tag"],
                engine=EngineType.SINGBOX,
                server=host,
                server_port=port,
                import_obj=ob,
                source="fresh",
                index=idx,
            )
        )

    eff_timeouts = timeouts or ProbeTimeouts()
    mode_label = "AWG 3.1" if awg else "WireGuard"
    logger.bind(
        stage="warp",
        endpoints_count=len(servers),
        mode=mode_label,
        workers=max(1, workers),
    ).info("Запуск проверки WARP-эндпоинтов")

    def _probe_single(srv: Server) -> ProbeOutcome:
        outcomes = run_liveness_batch(
            str(bins.singbox),
            False,
            [srv.import_obj],
            timeouts=eff_timeouts,
            stop_event=stop_event,
            registry=registry,
            use_geo_precheck=use_geo_precheck,
            use_payload_check=use_payload_check,
            stage2_mode=stage2_mode,
            geo_cache=geo_cache,
            gemini_api_key=gemini_api_key,
        )
        first_outcome, *_ = outcomes
        return first_outcome

    tracker = ProgressCheckpointTracker(stage="warp_liveness", total=len(servers))
    done_cnt = 0
    alive_cnt = 0
    with (
        make_progress_bar(total=len(servers), desc="WARP Liveness", unit="ep") as pbar,
        concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool,
    ):
        fmap = {pool.submit(_probe_single, srv): srv for srv in servers}
        for fut in concurrent.futures.as_completed(fmap):
            srv = fmap[fut]
            try:
                outcome = fut.result()
            except Exception as exc:
                outcome = ProbeOutcome(result=RESULT_DEAD, note=f"ошибка проверки: {exc}")
            srv.apply_outcome(outcome)
            done_cnt += 1
            if srv.is_alive_exportable:
                alive_cnt += 1
            pbar.update(1)
            tracker.maybe_log(done_cnt, alive=alive_cnt)

    logger.bind(stage="warp", total=len(servers), alive=alive_cnt).info("Проверка WARP-эндпоинтов завершена")
    return servers


def run_warp_pipeline(
    cfg: WarpGenConfig,
    *,
    bins: EngineBinaries,
    agy_bin: str = "",
    agy_model: str = "",
    cache_path: Path | None = None,
    stop_event: threading.Event | None = None,
    registry: ProcessRegistry | None = None,
) -> WarpRunSummary:
    """Генерирует WARP-профили, проверяет их через sing-box (1 процесс/узел) и пишет warp-awg.txt."""
    timeouts = ProbeTimeouts(
        preflight=cfg.preflight_timeout,
        payload=cfg.payload_timeout,
        geo_precheck=cfg.geo_precheck_timeout,
        probe=cfg.probe_timeout,
    )
    servers = generate_and_probe_warp_candidates(
        bins=bins,
        count=cfg.count,
        awg=cfg.awg,
        proxy_url=cfg.proxy_url,
        existing_out_path=cfg.out_path,
        cache_path=cache_path,
        out_dir=cfg.out_path.parent,
        timeouts=timeouts,
        use_payload_check=cfg.use_payload_check,
        use_geo_precheck=cfg.check_agy,
        stage2_mode=Stage2Mode.AGY,
        workers=cfg.workers,
        stop_event=stop_event,
        registry=registry,
    )

    alive_servers = [s for s in servers if s.result == RESULT_ALIVE]
    if cfg.check_agy and agy_bin and alive_servers:
        logger.bind(stage="warp_agy", total=len(alive_servers)).info("Запуск AGY-проверки живых WARP-туннелей")
        cb = QuotaCircuitBreaker()
        for srv in alive_servers:
            if cb.is_tripped:
                break
            base_out = ProbeOutcome(
                result=RESULT_ALIVE,
                latency_ms=srv.latency_ms,
                country=srv.country,
                ip_out=srv.ip_out,
                country_code=srv.country_code,
                city=srv.city,
                org=srv.org,
                ingress_country_code=srv.ingress_country_code,
                ingress_ip=srv.ingress_ip,
                via_chain=srv.via_chain,
            )
            outcome = run_agy_probe(
                str(bins.singbox),
                False,
                srv.import_obj,
                alloc_port(),
                base_outcome=base_out,
                timeouts=timeouts,
                agy_bin=agy_bin,
                print_timeout=cfg.print_timeout,
                agy_model=agy_model or None,
                stop_event=stop_event,
                registry=registry,
                circuit_breaker=cb,
                use_geo_precheck=False,
            )
            srv.apply_outcome(outcome)
            if cb.is_tripped:
                break

    exported = write_warp_import_file(servers, cfg.out_path, agy_only=cfg.check_agy)
    alive_total = sum(1 for s in servers if s.is_alive_exportable)
    agy_ok_total = sum(1 for s in servers if s.result == RESULT_OK)

    exportable = [
        s
        for s in servers
        if (s.is_exportable if cfg.check_agy else s.is_alive_exportable)
    ]
    if exportable:
        print_results_table(exportable, mode="all", limit=0)
    else:
        logger.bind(stage="warp", tested=len(servers)).warning(
            "Ни один из проверенных WARP-эндпоинтов не прошёл отбор"
        )

    if exported > 0:
        logger.bind(
            stage="warp",
            out_path=str(cfg.out_path.resolve()),
            added=len(exportable),
            alive=alive_total,
            agy_ok=agy_ok_total,
            exported=exported,
        ).info("Экспорт WARP-подписки завершён")
    return WarpRunSummary(
        tested=len(servers),
        alive=alive_total,
        agy_ok=agy_ok_total,
        exported=exported,
        out_path=cfg.out_path,
        servers=servers,
    )


__all__ = [
    "WARP_OUTPUT_FILENAME",
    "WarpAccount",
    "WarpGenConfig",
    "WarpKeyPair",
    "WarpRunSummary",
    "build_awg31_params",
    "build_sip_invite_i1",
    "build_warp_outbound",
    "generate_and_probe_warp_candidates",
    "generate_wg_keypair",
    "pick_warp_endpoints",
    "register_warp_account",
    "register_warp_with_fallback",
    "run_warp_pipeline",
    "write_warp_import_file",
]
