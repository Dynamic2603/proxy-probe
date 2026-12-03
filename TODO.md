# TODO

## ThroneCore как движок проверки (AWG 3.1 / WireGuard)

Контекст: апстримные `sing-box.exe` / `xray.exe` (`bin/`) не понимают `amnezia_wg`
(`endpoints[0].amnezia_wg: unknown field`). Профиль AWG 3.1 из `throne.db` (`type: wireguard`)
поэтому падает в Stage 1 как `DEAD`. `ThroneCore.exe` собран на форках `throneproj/*`
(sing-box, wireguard-go, xray-core, sing, utls) и AWG поддерживает.

### Вариант A (выбран, ЗАБЛОКИРОВАН): управлять ThroneCore.exe по Named Pipe + Protobuf
> Блокер: в релизной сборке `core/internal/parentcheck` (`CheckParentProcess`, build-tag `!debug && !noparentcheck`)
> на старте требует, чтобы родитель был `Throne.exe` из того же каталога, что и `ThroneCore.exe`
> (иначе `log.Fatalf`). Python-процесс pxp родителем быть не может; обход (копия/переименование exe,
> подмена родителя) — это обход защитной проверки, не делаем. Легитимные пути: сборка ThroneCore
> из исходников с тегом `debug`/`noparentcheck` (по сути Вариант C) либо согласование с автором Throne.
- [ ] Проверить безопасность параллельного запуска со штатным Throne (guard, sysdns, tun, elevation).
      Сделано частично: pipe-имя и THRONE_CORE_SOCKET уникальны для процесса; guard/sysdns/tun активируются
      только при Tun-конфиге (`tun_ipv4_cidr`) — pxp его не передаёт.
- [ ] Сгенерировать Python-классы из `.proto` (`throneproj/Throne`, `core/gen`).
- [ ] Клиент Named Pipe (Windows) с фреймингом:
      req `[u32 reqId][u16 methodLen][method][u32 payloadLen][payload]`,
      resp `[u32 reqId][u8 status][u32 dataLen][data]` (little-endian).
- [ ] Окружение: `THRONE_CORE_SOCKET=<pipe>`, pipe создаёт pxp; ThroneCore сверяет PID сервера пайпа с PID родителя.
- [ ] Методы: `Start` / `Stop` / `CheckConfig` (+ при необходимости `Test`, `IPTest`).
- [ ] Новый слой `engines`/`prober`: бэкенд `thronecore` рядом с `sing-box`/`xray`; `Server.config_identity` учитывать `amnezia_wg` (i1, jc/jmin/jmax, content_padding_addition).
- [ ] Заменить `bin/sing-box.exe` и `bin/xray.exe` на ThroneCore (по решению: полная замена).

### Вариант C (ВЫПОЛНЕНО): собственный CLI-бинарник на форках throneproj
- [x] Собран `bin/sing-box.exe` (`1.15.0-alpha.13-throne`, Go `1.27.4`, `CGO_ENABLED=0`) из `throneproj/sing-box` (`183cf759ed909d9200d2baccab233f3221d034b1`) + `throneproj/wireguard-go` + `throneproj/sing`.
- [x] Защита форка в `ensure_binaries` (`proxy_probe/engines.py`): маркер `"singbox_fork": "throneproj"` в `bin/current.json` не даёт перезаписать кастомный `sing-box`/`sing-box.exe` апстримом при автообновлении `xray`/`xray.exe` (при `force=False`).
- [x] Поддержка `wireguard` + `amnezia_wg` в `proxy_probe/engines.py`: `build_singbox_config` и `build_singbox_batch_config` нормализуют `wireguard` в `endpoints[]` (с дефолтным `allowed_ips: ["0.0.0.0/0", "::/0"]`), `validate_outbound_config` проверяет обязательные поля.
- [x] Идентичность и кэш (`proxy_probe/models.py`, `proxy_probe/cache.py`): `ConfigParts` учитывает хэш `private_key`, `peers`, `address` и `amnezia_wg`, не раскрывая секреты и не допуская коллизий на одном `IP:port`.
- [x] Кроссплатформенная загрузка движков (`PlatformEngineSpec`, `linux/arm64` `.tar.gz`/`.zip`), автономные источники (`proxy_probe/sources.py`, `subscriptions.json`, `--include-pool`, `--auto-warp`), безтокенный Stage 2 на `gemini.google.com` с Chrome TLS (`curl_cffi` + `IpGeoCheckCache`), раздельный 4-файловый экспорт и очистка истёкших `DEAD` (`prune_expired_dead()`).

### Отвергнуто
- Вариант B (`Throne --headless` + Throne-api :9095): конфликтует с параллельно работающим Throne пользователя.

## Автономный серверный режим (headless Linux) и оптимизация Stage 2

- [ ] **Подключение `--stage2-mode agy` на headless Linux-хостах с ограниченным ОЗУ (`~225` MiB RSS у `agy linux_arm64`):** проверить сохранение OAuth-сессии на `dbus-user-session` (при необходимости с `gnome-keyring`) при `--agy-concurrency 1` и измерить фактический пиковый RSS при инференсе.
- [ ] **Проверка шлюза Antigravity (`daily-cloudcode-pa.googleapis.com`) без запуска инференса и расхода квоты:** неавторизованные запросы `loadCodeAssist` / `generativelanguage` / `aistudio` в калибровке вернули одинаковые коды (`401`/`400`/`200`) для `AGY-OK` и `AGY-BLOCK`; исследовать поведение авторизованных лёгких не-инференс вызовов шлюза Antigravity (например, `fetchAvailableModels` / `loadCodeAssist` с OAuth-токеном `agy`) против эталонного `agy -p`.
- [ ] **Контроль роста накопительного пула (`--include-pool`) при фоновых запусках:** при росте времени цикла из-за накопления `ALIVE`-записей из бесплатных подписок ограничить авто-перепроверку пропавших узлов только бывшими `AGY-OK` либо верхним порогом пула по `score`.
