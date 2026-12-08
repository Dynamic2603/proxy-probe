# Проектное дополнение: proxy-probe (`pxp`)

Кроссплатформенный (`Windows` / `Linux`, Python 3.11+, `uv`, `curl-cffi`,
`Rich`, `InquirerPy`, `loguru`, `tqdm`) многоступенчатый пробер и селектор
прокси-пулов на базе `sing-box` и `Xray` с поддержкой Proxy Chaining, генерации
Cloudflare WARP (AmneziaWG 3.1) и синхронизации списков в GitHub Secret Gist.

## Команды запуска, сборки и проверок

- Интерактивный TUI-режим: `run.cmd` или `uv run pxp` (без аргументов).
- Прямой CLI-прогон пула: `uv run pxp --group <id[,id...]> / --all-groups`
  (автономный headless-режим без `throne.db` и `agy`:
  `--stage2-mode tokenless --subs-file subscriptions.json --include-pool --auto-warp --lock-file data/.pxp.lock --table none --no-pause`).
- Генерация WARP (AWG 3.1):
  `uv run pxp --gen-warp [--warp-count N] [--warp-agy]`; очистка `DEAD` из кэша:
  `uv run pxp --clear-dead`.
- Контроль качества (обязателен перед завершением правок):
  - Линтеры и типы (`ruff`, `mypy`, `vulture`):
    `uv run --directory projects/proxy-probe --with pre-commit pre-commit run --all-files`
  - Модульные тесты: `uv run --directory projects/proxy-probe pytest -q`
  - Проверка на секреты (из корня Control Plane):
    `uv run --no-sync detect-secrets-hook <изменённые_файлы>`

## Архитектурные границы и инварианты (SSOT)

- Пользовательское описание режимов, флагов и схемы кэша ---
  [`README.ru.md`](README.ru.md) и [`README.md`](README.md); архитектурный
  бэклог --- [`TODO.md`](TODO.md).
- Конвейер проверки (`cli.py`, `prober.py`, `chain.py`): `Stage 0` (L4 TCP
  предфильтр, UDP-протоколы `hysteria2`/`tuic`/`wireguard` проходят напрямую) ->
  `Stage 1` (пакетные in-memory песочницы `run_liveness_batch` с фильтром
  представителей `(server, server_port, sni)` по `gstatic.com/generate_204` +
  скачивание `>= 64 КБ` несжатого payload против обрыва ТСПУ + гео по `tm.geo` и
  `geo_precheck` через `curl_cffi` Chrome uTLS) -> `Stage 2` (`agy` с
  дедупликацией по `ip_out` и защитой `QuotaCircuitBreaker` либо безтокенный
  `tokenless`) -> `Stage 3` (`ChainBridge` `urltest` для узлов, сброшенных DPI
  на Stage 1, и опционально `--chain-tcp-dead`).
- Идентичность, жизненный цикл и 4-файловый экспорт (`models.py`, `cache.py`,
  `reporter.py`, `sources.py`): кэш `data/results.json` индексируется по
  `Server.cache_key` (`config_identity` с учётом `fp`), `ok_count`/`score`
  начисляются строго за `AGY-OK` (при `AGY-BLOCK` рейтинг `AO` сбрасывается с
  сохранением `STATE_ACTIVE` для `proxy-alive-*` и `--include-pool`, а
  `AO -> ALIVE` и `DEAD` дают Grace Period `STATE_DEGRADED`); TTL задаётся через
  CLI `--ttl-*` или `PROXY_PROBE_TTL_*` (`deploy/systemd/proxy-probe.service`
  использует `10800` с для живых статусов). Экспорт дедуплицируется по
  `endpoint_identity` (`Server.export_rank`) в 4 файла (`proxy-ok-direct.txt` /
  `proxy-ok-chain.txt` со скором `[score]` и `proxy-alive-direct.txt` /
  `proxy-alive-chain.txt` без `[score]` и без `[chain]`; пустые списки
  записываются как `[]\n`).
- Безопасность (`security.py`): небезопасные конфигурации (открытый трафик без
  TLS, `allowInsecure` без пиннинга, потоковые шифры Shadowsocks
  `STREAM_CIPHERS`) безусловно отсеиваются на входе, при загрузке кэша и перед
  экспортом.

## Ловушки среды и безопасность (Gotchas)

- **Кастомный форк `sing-box` для AmneziaWG 3.1 (`engines.py`):** апстримный
  `SagerNet/sing-box` не поддерживает секцию `amnezia_wg`; маркер
  `"singbox_fork": "throneproj"` в `bin/current.json` защищает кастомный
  бинарник `bin/sing-box` от перезаписи при `force=False`. Профили `wireguard` в
  `sing-box 1.13+` размещаются в `endpoints[]` (с `allowed_ips`) и изолируются
  по одному процессу на профиль.
- **Ограничение ТСПУ для WARP (`warp.py`):** в `pick_warp_endpoints` отбирается
  не более 1 порта на уникальный IP за прогон, чтобы не сбрасывать
  40--600-секундные таймеры блокировки ТСПУ на паре `(src_ip, dst_ip)`.
- **Изоляция прокси и секретов (`logging.py`, `gist.py`):** перед запуском
  дочерних `sing-box`/`Xray` переменные `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
  очищаются (`clean_proxy_env()`); активный системный TUN-интерфейс искажает
  проверку. Все логи (`stderr` и `data/proxy-probe.jsonl`) и вывод Gist проходят
  сквозную санитизацию токенов, URL подписок и `Gist ID` (`mask_gist_id`,
  `sanitize_log_text`). В код, тесты и документацию этого публичного репозитория
  запрещено вносить приватные имена хостов, IP-адреса и детали других локальных
  проектов пользователя.
