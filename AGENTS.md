# Проектное дополнение: proxy-probe (`pxp`)

Кроссплатформенный (`Windows` / `Linux`, Python 3.11+, `uv`, `curl-cffi`,
`Rich`, `InquirerPy`, `loguru`, `tqdm`, `segno`) многоступенчатый пробер и
селектор прокси-пулов на базе `sing-box` и `Xray` с поддержкой Proxy Chaining, генерации
Cloudflare WARP (AmneziaWG 3.1) и синхронизации списков в GitHub Secret Gist.

## Команды запуска, сборки и проверок

- Интерактивный TUI-режим: `run.cmd` или `uv run pxp` (без аргументов).
- Прямой CLI-прогон пула: `uv run pxp --group <id[,id...]> / --all-groups`
  (автономный headless-режим без `throne.db` и `agy`:
  `--stage2-mode tokenless --subs-file subscriptions.json --include-pool --auto-warp --lock-file data/.pxp.lock --table none --no-pause`,
  опционально `--sub-url-public`, `--gist-private`, `--gist-public`,
  `--private-include-public`).
- Генерация WARP (AWG 3.1):
  `uv run pxp --gen-warp [--warp-count N] [--warp-agy]`; очистка `DEAD` из кэша:
  `uv run pxp --clear-dead`.
- Контроль качества (обязателен перед завершением правок):
  - Линтеры и типы (`ruff`, `mypy`, `vulture`):
    `uv run --directory projects/proxy-probe --with pre-commit pre-commit run --all-files`
  - Модульные тесты: `uv run --directory projects/proxy-probe pytest -q`
  - Проверка на секреты (из корня Control Plane):
    `uv run --no-sync detect-secrets-hook <изменённые_файлы>`
  - Отправка в `origin` (проектное исключение): после успешного адресного
    коммита и зелёных проверок (`pre-commit run --all-files` и `pytest -q`)
    допускается автономный неинтерактивный `git push origin main`
    (`GCM_INTERACTIVE=never`, `GIT_TERMINAL_PROMPT=0`, с сохранением
    локального ключа персоны).

## Архитектурные границы и инварианты (SSOT)

- Пользовательское описание режимов, флагов и схемы кэша ---
  [`README.ru.md`](README.ru.md) и [`README.md`](README.md).
- Конвейер проверки (`cli_args.py`, `cli_runtime.py`, `cli_stages.py`,
  `cli_pool.py`, `prober_http.py`, `prober_geo.py`, `prober_sandbox.py`,
  `prober_liveness.py`,
  `prober_agy.py`, `chain.py`): `Stage 0` (L4 TCP
  предфильтр, UDP-протоколы `hysteria2`/`tuic`/`wireguard` проходят напрямую) ->
  `Stage 1` (пакетные in-memory песочницы `run_liveness_batch` с предвалидацией
  `uTLS`/`ws path`, per-host лимитом `<= 2` одновременных проб на IP, per-SNI
  лимитом `<= 2` (`max_per_sni`), фильтром
  представителей `(server, server_port, sni)` по `gstatic.com/generate_204` +
  скачивание `>= 64 КБ` несжатого payload против обрыва ТСПУ + гео по `tm.geo` и
  `geo_precheck` через `curl_cffi` Chrome uTLS) ->   `Stage 2` (`agy` с
  дедупликацией по `ip_out` и защитой `QuotaCircuitBreaker`, безтокенный
  `tokenless` со строгим пересечением `gemini.google.com/app?hl=en` и
  `policies.google.com/terms?hl=en-US` без Cookie, либо `api-key`,
  пересекающий оба Web-источника с `GET /v1beta/models?pageSize=1` по
  `GEMINI_API_KEY` без расхода токенов генерации; `CAPTCHA`/`INDETERMINATE`
  удерживаются в `ALIVE`, в заметку выводится alpha-3 код региона Google) -> `Stage 3` (`ChainBridge`
  для узлов, сброшенных DPI на Stage 1, и опционально `--chain-tcp-dead`
  напрямую в `Stage 3a`, с масштабированием сетевых таймаутов через
  `scale_chain_timeouts` под двойную цепочку; с 2026-12-22 включаются и
  `wireguard`-цели, мост по-прежнему строится только из не-WireGuard входных
  хопов).
- Парсинг и оркестрация (`parsers.py`, `orchestrator.py`): онлайн-подписки
  загружаются через `curl_cffi` (`impersonate="chrome"`, базовые
  `User-Agent: Throne/1.4.6` и `Accept: */*`, регистронезависимо дополняемые
  необязательным словарём `headers` из `subscriptions.json` без вывода значений
  в логи/ошибки; для `file://` сохраняется `urllib`); `parse_vmess`
  поддерживает как legacy `vmess://<base64-JSON>`, так и URI-формат
  `vmess://uuid@host:port` (с декодированием HTML-сущностей `&amp;`); `vless://` с
  `type=xhttp` или `security=reality` направляются в `EngineType.XRAY`, а
  `vless + tls` остаётся на `sing-box` для совместимости с `urltest` в
  `ChainBridge`. В режимах `tokenless` и `api-key` узлы Cloudflare Workers/Pages
  (кроме `wireguard`) не повышаются до `AGY-OK` и удерживаются в `ALIVE`; при
  сбое/пропуске старта моста Stage 3 кэш `results.json` защищается от записи
  `DEAD` для `dpi_candidates`.
- Идентичность, жизненный цикл и раздельный экспорт (`models.py`,
  `models_core.py`, `cache.py`, `reporter.py`, `sources.py`): `subscriptions.json` требует обязательного поля
  `"visibility": "private" | "public"` (`conf/`, `warp-awg.txt` и `--sub-url`
  всегда `private`, `--sub-url-public` --- `public`), в `results.json` хранится
  `visibilities` (по умолчанию `["private"]`). Экспорт выполняется независимой
  дедупликацией по `endpoint_identity` (`Server.export_rank`) в два подкаталога
  `data/private/` и `data/public/` (по 4 файла в каждом: `proxy-ok-direct.txt`,
  `proxy-ok-chain.txt`, `proxy-alive-direct.txt`, `proxy-alive-chain.txt`;
  пустые списки пишутся как `[]\n`; при `--private-include-public` /
  `PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC=true` в `data/private/` дополнительно
  включаются `public`-узлы после `private`-узлов, при этом в `data/private/`
  приватные узлы маркируются префиксом `[🔒]`, а в `data/public/` бейджи
  рейтинга и капчи отключены), с независимой синхронизацией
  в `PROXY_PROBE_GIST_PRIVATE_ID` / `PROXY_PROBE_GIST_PUBLIC_ID` и автогенерацией
  `README.md` в каждом Gist (вечные `raw/`-ссылки без commit SHA, счётчики
  профилей и гибридные QR-коды: локальный Unicode QR через `segno` для
  `private`, PNG `api.qrserver.com` для `public`). При сбоях
  `preflight`/`payload` в `DEBUG`-лог записывается хвост `stderr` движка
  (`engine_tail`). `ok_count`/`score` начисляются строго за `AGY-OK`; `Stage 3a`
  на чекпоинтах каждые `250` узлов / `120` с сбрасывает кэш, обновляет
  локальные `.txt` (с защитой `preserve_non_empty=True` от затирания уже
  непустого файла пустым) и публикует непустые списки в Gist по интервалу
  `--gist-sync-interval` (по умолчанию `1800` с, `include_readme=False`), а
  `prune_expired_dead()` вызывается в финале завершённого прогона; снимок
  прерванного прогона `data/run_state.json` сохраняется на чекпоинтах и при
  `Ctrl+C`/`SIGTERM` для продолжения с места остановки через `--resume`
  (давность до `--resume-max-age` = `43200` с, с очисткой файла при полном
  завершении). TTL задаётся
  через `--ttl-*` или `PROXY_PROBE_TTL_*` (`STATE_DEGRADED` со статусом `DEAD`
  наследует короткий `ttl_alive` при `ttl_alive > 0`,
  `deploy/systemd/proxy-probe.service` задаёт `MALLOC_ARENA_MAX=2`, `--stage2-mode api-key`,
  `--preflight-timeout 8.0`, `10800` с для живых статусов, `172800` с для `DEAD`,
  `--batch-size 4` и `--jobs 2` без `--chain-tcp-dead`).
- Безопасность (`security.py`): небезопасные конфигурации (открытый трафик без
  TLS, `allowInsecure` без пиннинга, потоковые шифры Shadowsocks
  `STREAM_CIPHERS`) безусловно отсеиваются на входе, при загрузке кэша и перед
  экспортом.

## Ловушки среды и безопасность (Gotchas)

- **Кастомный форк `sing-box` для AmneziaWG 3.1 (`engines.py`,
  `engines_base.py`):** апстримный
  `SagerNet/sing-box` не поддерживает секцию `amnezia_wg`; маркер
  `"singbox_fork": "throneproj"` в `bin/current.json` защищает кастомный
  бинарник `bin/sing-box` от перезаписи при `force=False`. Профили `wireguard` в
  `sing-box 1.13+` размещаются в `endpoints[]` (с `allowed_ips`), исключаются из
  автовыбора моста `ChainBridge` и изолируются по одному процессу на профиль (в
  `ChainBridge` при автовыборе исключаются `STATE_DEGRADED` и `AGY-BLOCK` при
  наличии `ACTIVE`-узлов, приоритет отдаётся `ACTIVE` `sing-box` `AGY-OK` с
  сортировкой по качеству/задержке выше `public`, а при их отсутствии
  допускается `ACTIVE` `Xray` `AGY-OK`).
- **UDP-способность входного хопа моста (`chain.py`):** для `wireguard`-целей
  Stage 3 проверять TCP-здоровье моста и UDP-проход через входной хоп (debug
  `sing-box`: `outbound/socks[chain-proxy]` → `endpoint/wireguard`); `sing-box`
  shadowsocks-хоп может не пропускать UDP, `Xray` VLESS пропускает (замер
  2026-12-22: `5/12` WARP `ALIVE` через Xray VLESS против `0/12` через
  shadowsocks). `select_chain_proxies(prefer_udp=True)` при `wireguard`-целях
  предпочитает Xray VLESS.
- **Ограничение ТСПУ для WARP (`warp.py`, `warp_api.py`):** в `pick_warp_endpoints`
  отбирается не более 1 порта на уникальный IP за прогон; обзор `tspu-docs`
  от 2026-12-11 описывает счётчик объёма соединения по сети назначения и
  заморозку UDP, прежнее обоснование L3-хэширования не подтверждает; эвристика
  оставлена до живой проверки.
- **Изоляция прокси и секретов (`logging.py`, `gist.py`):** перед запуском
  дочерних `sing-box`/`Xray` переменные `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
  очищаются (`clean_proxy_env()`); активный системный TUN-интерфейс искажает
  проверку. Все логи (`stderr` и `data/proxy-probe.jsonl`) и вывод Gist проходят
  сквозную санитизацию токенов, URL подписок и `Gist ID` (`mask_gist_id`,
  `sanitize_log_text`). В код, тесты и документацию этого публичного репозитория
  запрещено вносить приватные имена хостов, IP-адреса и детали других локальных
  проектов пользователя.
- **Ротация JSONL-журнала (`logging.py`):** журнал `data/proxy-probe.jsonl`
  ротируется по `10` МБ (`retention=3`); при диагностике длинных прогонов с
  `DEBUG`-логами `Stage 3a` следует читать потоково всю цепочку
  `proxy-probe.jsonl.*` + `proxy-probe.jsonl`, а не брать срез хвоста `[-N:]`
  только из основного файла.
- **Схема артефактов кэша и экспорта (`cache.py`, `reporter.py`):**
  `data/results.json` имеет верхнеуровневый объект
  `{"meta": {...}, "servers": {<cache_key>: {...}}}` (словари узлов лежат
  строго под ключом `servers`), а каждый `data/{private,public}/proxy-*.txt`
  содержит `1` или `2` JSON-массива построчно (строка `1` --- `sing-box` из
  `outbounds`/`endpoints`, строка `2` при наличии --- `xray`).

<!-- TODO:
# TODO

## ThroneCore как движок проверки (AWG 3.1 / WireGuard)

Контекст: апстримные `sing-box.exe` / `xray.exe` (`bin/`) не понимают
`amnezia_wg` (`endpoints[0].amnezia_wg: unknown field`). Профиль AWG 3.1 из
`throne.db` (`type: wireguard`) поэтому падает в Stage 1 как `DEAD`.
`ThroneCore.exe` собран на форках `throneproj/*` (sing-box, wireguard-go,
xray-core, sing, utls) и AWG поддерживает.

### Вариант A (выбран, ЗАБЛОКИРОВАН): управлять ThroneCore.exe по Named Pipe + Protobuf

> Блокер: в релизной сборке `core/internal/parentcheck` (`CheckParentProcess`,
> build-tag `!debug && !noparentcheck`) на старте требует, чтобы родитель был
> `Throne.exe` из того же каталога, что и `ThroneCore.exe` (иначе `log.Fatalf`).
> Python-процесс pxp родителем быть не может; обход (копия/переименование exe,
> подмена родителя) --- это обход защитной проверки, не делаем. Легитимные пути:
> сборка ThroneCore из исходников с тегом `debug`/`noparentcheck` (по сути
> Вариант C) либо согласование с автором Throne. - \[ \] Проверить безопасность
> параллельного запуска со штатным Throne (guard, sysdns, tun, elevation).
> Сделано частично: pipe-имя и THRONE_CORE_SOCKET уникальны для процесса;
> guard/sysdns/tun активируются только при Tun-конфиге (`tun_ipv4_cidr`) --- pxp
> его не передаёт. - \[ \] Сгенерировать Python-классы из `.proto`
> (`throneproj/Throne`, `core/gen`). - \[ \] Клиент Named Pipe (Windows) с
> фреймингом: req `[u32 reqId][u16 methodLen][method][u32 payloadLen][payload]`,
> resp `[u32 reqId][u8 status][u32 dataLen][data]` (little-endian). - \[ \]
> Окружение: `THRONE_CORE_SOCKET=<pipe>`, pipe создаёт pxp; ThroneCore сверяет
> PID сервера пайпа с PID родителя. - \[ \] Методы: `Start` / `Stop` /
> `CheckConfig` (+ при необходимости `Test`, `IPTest`). - \[ \] Новый слой
> `engines`/`prober`: бэкенд `thronecore` рядом с `sing-box`/`xray`;
> `Server.config_identity` учитывать `amnezia_wg` (i1, jc/jmin/jmax,
> content_padding_addition). - \[ \] Заменить `bin/sing-box.exe` и
> `bin/xray.exe` на ThroneCore (по решению: полная замена).

### Вариант C (ВЫПОЛНЕНО): собственный CLI-бинарник на форках throneproj

- [x] Собран `bin/sing-box.exe` (`1.15.0-alpha.13-throne`, Go `1.27.4`,
  `CGO_ENABLED=0`) из `throneproj/sing-box`
  (`183cf759ed909d9200d2baccab233f3221d034b1`) + `throneproj/wireguard-go` +
  `throneproj/sing`.
- [x] Защита форка в `ensure_binaries` (`proxy_probe/engines.py`): маркер
  `"singbox_fork": "throneproj"` в `bin/current.json` не даёт перезаписать
  кастомный `sing-box`/`sing-box.exe` апстримом при автообновлении
  `xray`/`xray.exe` (при `force=False`).
- [x] Поддержка `wireguard` + `amnezia_wg` в `proxy_probe/engines.py`:
  `build_singbox_config` и `build_singbox_batch_config` нормализуют
  `wireguard` в `endpoints[]` (с дефолтным
  `allowed_ips: ["0.0.0.0/0", "::/0"]`), `validate_outbound_config`
  проверяет обязательные поля.
- [x] Идентичность и кэш (`proxy_probe/models.py`, `proxy_probe/cache.py`):
  `ConfigParts` учитывает хэш `private_key`, `peers`, `address` и
  `amnezia_wg`, не раскрывая секреты и не допуская коллизий на одном
  `IP:port`.
- [x] Кроссплатформенная загрузка движков (`PlatformEngineSpec`, `linux/arm64`
  `.tar.gz`/`.zip`), автономные источники (`proxy_probe/sources.py`,
  `subscriptions.json`, `--include-pool`, `--auto-warp`), безтокенный Stage
  2 на `gemini.google.com` с Chrome TLS (`curl_cffi` + `IpGeoCheckCache`),
  раздельный 4-файловый экспорт и очистка истёкших `DEAD`
  (`prune_expired_dead()`).

### Отвергнуто

- Вариант B (`Throne --headless` + Throne-api :9095): конфликтует с параллельно
  работающим Throne пользователя.

## Автономный серверный режим (headless Linux) и оптимизация Stage 2

- [ ] **Подключение `--stage2-mode agy` на headless Linux-хостах с ограниченным
  ОЗУ (`~225` MiB RSS у `agy linux_arm64`):** проверить сохранение
  OAuth-сессии на `dbus-user-session` (при необходимости с `gnome-keyring`)
  при `--agy-concurrency 1` и измерить фактический пиковый RSS при
  инференсе.
- [ ] **Проверка шлюза Antigravity (`daily-cloudcode-pa.googleapis.com`) без
  запуска инференса и расхода квоты:** неавторизованные запросы
  `loadCodeAssist` / `generativelanguage` / `aistudio` в калибровке вернули
  одинаковые коды (`401`/`400`/`200`) для `AGY-OK` и `AGY-BLOCK` (с ключом
  `GEMINI_API_KEY` эндпоинт `GET /v1beta/models?pageSize=1` различает геоблок
  без токенов генерации — реализовано в `--stage2-mode api-key`); остаётся
  исследовать поведение лёгких не-инференс вызовов шлюза Antigravity
  (`fetchAvailableModels` / `loadCodeAssist`) против эталонного `agy -p`.
- [ ] **Контроль роста накопительного пула (`--include-pool`) при фоновых
  запусках:** при росте времени цикла из-за накопления `ALIVE`-записей из
  бесплатных подписок ограничить авто-перепроверку пропавших узлов только
  бывшими `AGY-OK` либо верхним порогом пула по `score`.

## Структурное сокращение кодовой базы, тестов и категорий контекста (`SSOT` / `SRP` / `DRY`)

- [ ] **Удаление рудиментов и неиспользуемых обёрток:** удалить устаревшие
  публичные функции, вытесненные новой архитектурой 4-файлового экспорта и
  пакетных проверок (`write_import_file` в `reporter.py`, одиночный комбайн
  `run_probe` и `web_probe` в `prober_agy.py`/`prober_http.py`), с очисткой реэкспортов в
  `proxy_probe/__init__.py`.
- [ ] **Унификация управления процессами песочниц и HTTP-клиента:** объединить
  дублирующуюся логику жизненного цикла `subprocess.Popen` / потоков чтения
  логов между `sandbox_engine` (`prober_sandbox.py`), `run_liveness_batch`
  (`prober_liveness.py`) и `ChainBridge` (`chain.py`); унифицировать HTTP-запросы через туннель
  вокруг `curl_cffi` / единого адаптера.
- [ ] **Прореживание избыточных тестов и фикстур:** сократить дублирующиеся
  модульные тесты (`tests/test_*.py`, `~92k` токенов), оставив компактные
  параметризованные проверки ключевых инвариантов по Классической школе
  тестирования.
- [ ] **Декомпозиция категорий в `project.json`:** разделить монолитную
  категорию `Proxy-Probe: ядро и CLI` (`~132k` токенов) на независимые
  подкатегории (ядро/модели/парсеры против сетевого пробера/WARP и CLI/TUI),
  чтобы не загружать весь пакет в контекст при точечных правках.

- [ ] **Опциональный внешний Go-префильтр для сверхкрупных дампов:** оценить
  подключение однопроцессного внешнего чекера (например, `xray-knife`) как
  Stage 0/1 префильтра для многодесятимегабайтных сырых списков перед основным
  конвейером `pxp`.

## Обновление tspu-docs (14df465, обзор 2026-12-11)

Связи и пороги в `models_core.py`/`warp.py` ранее были закреплены на `964e6c4` (обзор 2026-11-18).
Новый обзор уточняет: обрыв по счёту объёма зависит от оператора/региона и сети
назначения (~16 КБ; ~8 пакетов в мобильной сети); UDP затронут с 10–12 ноября;
адреса блокируются точечно и обратимо (4 дня – 3 месяца); SNI сверяется с адресом
сервера; мобильные сети режут семь хостингов после 16 КБ. Критерий закрытия
каждого кандидата ниже — живой замер на канале процесса `pxp`.
Срез выполнен 2026-12-22; результаты — в тексте пунктов.

- [ ] **Ревизия эвристики `pick_warp_endpoints` (`warp.py`, `warp_api.py`):** обоснование
  L3-хэширования `(src_ip, dst_ip, ip_proto)` и таймеров 40–600 с новым обзором
  не подтверждено; описан счётчик объёма соединения по сети назначения.
  Текст в `warp.py`/README пересмотрен; однократный замер WARP не прошёл, польза
  нескольких портов на IP не проверена.
- [ ] **TTL и повторы для точечных адресных блокировок (гипотеза):** блокировки
  снимаются через ~4 дня без трафика либо 1–3 месяца; `--ttl-dead 172800`.
  Проверка отложена — нужно многодневное наблюдение (однократный срез не закрывает).

## Плановое развитие (перенесено из README)

- [ ] **Мультитаргетная валидация:** подключаемые модули проверки под разные
  утилиты и сервисы.
- [ ] **Маркировка серверов при экспорте:** внедрение бейджей работающих
  таргетов в имена профилей.
- [ ] **Поддержка других клиентов:** адаптеры импорта/экспорта для v2rayN,
  Clash Verge Rev / Mihomo, Nekoray и чистого sing-box.
- [ ] **Графический интерфейс (GUI):** настольный/веб интерфейс для визуального
  управления пулом, выбора таргетов и запуска проверок в один клик.
-->
