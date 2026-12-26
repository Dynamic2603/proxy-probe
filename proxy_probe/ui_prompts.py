"""Интерактивные TUI-промпты выбора групп и параметров прогона proxy-probe."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import ThroneGroup

from .models import Stage2Mode
from .ui import console


def select_main_action_interactive() -> str:
    """Отображает главное интерактивное меню TUI proxy-probe (SSOT)."""
    if not sys.stdin or not sys.stdin.isatty():
        return "probe"

    from InquirerPy import inquirer
    from InquirerPy.base.control import Choice

    choices = [
        Choice(
            value="probe",
            name="1. Проверить и обновить пул прокси",
        ),
        Choice(
            value="gen_warp",
            name="2. Сгенерировать и проверить WARP (AWG 3.1) -> warp-awg.txt",
        ),
        Choice(
            value="clear_dead",
            name="3. Очистить кэш results.json от нерабочих записей (DEAD)",
        ),
        Choice(
            value="exit",
            name="0. Выход",
        ),
    ]
    try:
        console.print()
        selected = inquirer.select(
            message="Выберите действие proxy-probe (pxp):",
            choices=choices,
            cycle=True,
        ).execute()
        return str(selected) if selected else "exit"
    except (EOFError, KeyboardInterrupt):
        return "exit"


@dataclass(frozen=True, slots=True)
class WarpRunOptions:
    """Параметры генерации и проверки WARP/AWG, выбранные пользователем в TUI."""

    count: int = 12
    awg: bool = True
    check_agy: bool = False


def prompt_warp_options_interactive() -> WarpRunOptions | None:
    """Интерактивный опрос параметров генерации и проверки WARP/AWG."""
    if not sys.stdin or not sys.stdin.isatty():
        return WarpRunOptions()

    from InquirerPy import inquirer
    from InquirerPy.base.control import Choice

    try:
        raw_count = inquirer.text(
            message="Сколько эндпоинтов WARP сгенерировать и проверить:",
            default="12",
            validate=lambda v: v.strip().isdigit() and 1 <= int(v.strip()) <= 100,
            invalid_message="Введите число от 1 до 100",
        ).execute()
        awg = bool(
            inquirer.select(
                message="Режим WireGuard:",
                choices=[
                    Choice(value=True, name="AWG 3.1 (AmneziaWG обфускация против ТСПУ)"),
                    Choice(value=False, name="Обычный WireGuard (без amnezia_wg)"),
                ],
                default=True,
            ).execute()
        )
        check_agy = bool(
            inquirer.select(
                message="Проверять ли выжившие WARP-туннели через agy (Gemini API):",
                choices=[
                    Choice(value=False, name="Нет — только Liveness (gstatic 204) и гео"),
                    Choice(value=True, name="Да — полный прогон Stage 1 + Stage 2 (agy)"),
                ],
                default=False,
            ).execute()
        )
        return WarpRunOptions(count=int(str(raw_count).strip()), awg=awg, check_agy=check_agy)
    except (EOFError, KeyboardInterrupt):
        return None


@dataclass(frozen=True, slots=True)
class ProbeRunOptions:
    """Параметры запуска проверки, выбранные пользователем в TUI."""

    refresh_mode: str = "ttl"
    stage2_mode: Stage2Mode = Stage2Mode.AGY
    chain_enabled: bool = True
    chain_proxy: str | None = None
    chain_tcp_dead: bool = False


def prompt_probe_options_interactive(
    *,
    default_refresh_mode: str = "ttl",
    default_stage2_mode: Stage2Mode = Stage2Mode.AGY,
    default_chain_enabled: bool = True,
    default_chain_proxy: str | None = None,
    default_chain_tcp_dead: bool = False,
    suggested_proxies: list[tuple[str, str]] | None = None,
) -> ProbeRunOptions | None:
    """Интерактивный выбор режима кэша, Stage 2 и входного прокси Stage 3 для TUI."""
    if not sys.stdin or not sys.stdin.isatty():
        return ProbeRunOptions(
            refresh_mode=default_refresh_mode,
            stage2_mode=default_stage2_mode,
            chain_enabled=default_chain_enabled,
            chain_proxy=default_chain_proxy,
            chain_tcp_dead=default_chain_tcp_dead,
        )

    from InquirerPy import inquirer
    from InquirerPy.base.control import Choice

    refresh_choices = [
        Choice(value="ttl", name="По умолчанию (пропускать актуальный кэш по TTL)"),
        Choice(value="dead", name="Обновить только DEAD (--refresh-dead)"),
        Choice(value="alive_blocked", name="Перепроверить ALIVE и AGY-BLOCK (сохранить DEAD)"),
        Choice(value="all", name="Перепроверить всё заново (--refresh-cache)"),
    ]
    valid_modes = {"ttl", "dead", "alive_blocked", "all"}
    refresh_default = default_refresh_mode if default_refresh_mode in valid_modes else "ttl"

    chain_choices: list[Choice] = []
    seen_vals: set[str] = set()
    if default_chain_proxy:
        chain_choices.append(
            Choice(value=("saved", default_chain_proxy), name=f"Последний: {default_chain_proxy}")
        )
        seen_vals.add(default_chain_proxy)
    for val, label in suggested_proxies or []:
        if val and val not in seen_vals:
            chain_choices.append(Choice(value=("suggested", val), name=f"Через {label}"))
            seen_vals.add(val)
    chain_choices.extend(
        [
            Choice(value=("auto", None), name="Автовыбор (топ-5 прямых живых прокси)"),
            Choice(value=("custom", None), name="Указать прокси вручную (host:port или имя)..."),
            Choice(value=("off", None), name="Отключить Stage 3 (--no-chain)"),
        ]
    )

    if not default_chain_enabled:
        chain_default: tuple[str, str | None] = ("off", None)
    elif default_chain_proxy:
        chain_default = ("saved", default_chain_proxy)
    else:
        chain_default = ("auto", None)

    try:
        refresh_mode = str(
            inquirer.select(
                message="Режим кэша (results.json):",
                choices=refresh_choices,
                default=refresh_default,
                cycle=True,
            ).execute()
        )
        stage2_raw = inquirer.select(
            message="Режим проверки Gemini (Stage 2):",
            choices=[
                Choice(value=Stage2Mode.AGY.value, name="agy CLI (полная проверка аккаунтом Antigravity)"),
                Choice(
                    value=Stage2Mode.TOKENLESS.value,
                    name="tokenless (безтокенная проверка Chrome uTLS gemini.google.com)",
                ),
                Choice(
                    value=Stage2Mode.API_KEY.value,
                    name="api-key (проверка Gemini API models.list с GEMINI_API_KEY без расхода токенов)",
                ),
            ],
            default=default_stage2_mode.value,
            cycle=True,
        ).execute()
        selected_stage2 = Stage2Mode(str(stage2_raw))
        chain_sel = inquirer.select(
            message="Входной прокси для Stage 3 (цепочка для недоступных напрямую):",
            choices=chain_choices,
            default=chain_default,
            cycle=True,
        ).execute()
        kind, val = chain_sel
        if kind == "off":
            return ProbeRunOptions(
                refresh_mode=refresh_mode,
                stage2_mode=selected_stage2,
                chain_enabled=False,
                chain_proxy=None,
                chain_tcp_dead=False,
            )
        resolved_proxy: str | None
        if kind == "custom":
            raw = inquirer.text(
                message="Введите host:port или подстроку имени прокси (пусто — автовыбор):",
                default=default_chain_proxy or "",
            ).execute()
            custom_val = str(raw).strip() if raw else ""
            resolved_proxy = custom_val or None
        else:
            resolved_proxy = str(val) if val else None

        chain_tcp_dead = bool(
            inquirer.select(
                message="Перепроверять через мост серверы с TCP-таймаутом Stage 0 (--chain-tcp-dead):",
                choices=[
                    Choice(value=False, name="Нет — только сброшенные DPI на Stage 1 (быстро)"),
                    Choice(
                        value=True,
                        name=(
                            "Да — отправлять TCP-dead напрямую в Stage 3a "
                            "(спасает IP-баны, заметно дольше)"
                        ),
                    ),
                ],
                default=default_chain_tcp_dead,
                cycle=True,
            ).execute()
        )
        return ProbeRunOptions(
            refresh_mode=refresh_mode,
            stage2_mode=selected_stage2,
            chain_enabled=True,
            chain_proxy=resolved_proxy,
            chain_tcp_dead=chain_tcp_dead,
        )
    except (EOFError, KeyboardInterrupt):
        return None


def prompt_resume_interactive(
    *,
    stage: str,
    remaining_count: int,
    total_count: int,
    created_at: str,
) -> bool | None:
    """Спрашивает в TUI, продолжить ли обнаруженный незавершённый прогон."""
    if not sys.stdin or not sys.stdin.isatty():
        return True

    from InquirerPy import inquirer
    from InquirerPy.base.control import Choice

    try:
        sel = inquirer.select(
            message=(
                f"Найден прерванный прогон от {created_at} "
                f"(стадия {stage}, осталось {remaining_count} из {total_count}):"
            ),
            choices=[
                Choice(value=True, name="Продолжить с места остановки (--resume)"),
                Choice(value=False, name="Начать новый цикл заново (--no-resume)"),
            ],
            default=True,
            cycle=True,
        ).execute()
        return bool(sel)
    except (EOFError, KeyboardInterrupt):
        return None


def select_groups_interactive(
    groups: list[ThroneGroup],
    counts: dict[int, int],
    *,
    default_selected: set[int] | None = None,
) -> set[int]:
    if not sys.stdin or not sys.stdin.isatty():
        return {g.id for g in groups}

    from InquirerPy import inquirer
    from InquirerPy.base.control import Choice

    choices: list[Choice] = []
    for g in groups:
        gid = g.id
        cnt = counts.get(gid, 0)
        label = f"[{gid:>2}] {g.name} (серверов: {cnt})"
        enabled = gid in default_selected if default_selected is not None else cnt > 0 if gid < 0 else True
        choices.append(Choice(value=gid, name=label, enabled=enabled))

    try:
        selected = inquirer.checkbox(
            message="Выберите подписки (Пробел — выбор/снятие, Enter — подтвердить):",
            choices=choices,
            cycle=True,
            transformer=lambda result: f"выбрано {len(result)} из {len(choices)}",
        ).execute()
        return set(selected) if selected else set()
    except (EOFError, KeyboardInterrupt):
        return set()


