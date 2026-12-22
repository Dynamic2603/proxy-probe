# proxy-probe (`pxp`)

[English](README.md) \| **Русский**

--------------------------------------------------------------------------------

Инструмент многоступенчатой проверки, отбора и каскадной маршрутизации (Proxy
Chaining) прокси-серверов под Antigravity (`agy`) и Google Gemini: освежает
подписки из БД Throne, автономного файла `subscriptions.json` / `--sub-url`,
локальной папки `conf/` и накопительного пула `data/results.json`; отсеивает
недоступные сокеты быстрым L4 TCP-предфильтром (Stage 0); проверяет проходимость
туннелей и передачу `>= 64 КБ` по `http://www.gstatic.com/generate_204` в
in-memory песочницах `sing-box` / `Xray` (Stage 1); проверяет доступность Gemini
через `agy` или безтокенный `--stage2-mode tokenless` с Chrome uTLS (Stage 2);
перепроверяет упавшие из-за DPI/IP-блокировок узлы через мост `urltest` (Stage
3); экспортирует раздельные наборы `data/private/` и `data/public/` (по 4 списка
в каждом: `proxy-ok-direct.txt`, `proxy-ok-chain.txt`, `proxy-alive-direct.txt`,
`proxy-alive-chain.txt`), публикует их в независимые GitHub Secret Gist и ведёт
структурированный JSONL-журнал (`data/proxy-probe.jsonl`).

--------------------------------------------------------------------------------

## Требования

- **Python**: 3.11+ (полная поддержка версий 3.11--3.14).
- **Пакетный менеджер**: [uv](https://docs.astral.sh/uv/) (рекомендуется).

## Запуск

- **Единый интерактивный лаунчер (`run.cmd` / `uv run pxp`)**: выставляет
  кодировку UTF-8 (`chcp 65001`) и открывает главное TUI-меню в цикле сессии
  (запоминая последние выбранные группы, режим кэша и входной прокси Stage 3 в
  `results.json`):
  1. Проверка и обновление пула прокси
     (`Stage 0 Direct TCP -> Stage 1 URL Liveness -> Stage 2 Direct AGY -> Stage 3 Chain Retry`).
  2. Генерация и проверка профилей Cloudflare WARP (AWG 3.1 / WireGuard) в
     `warp-awg.txt` (`uv run pxp --gen-warp`).
  3. Очистка кэша `results.json` от нерабочих записей `DEAD`
     (`uv run pxp --clear-dead`).

- **Через CLI (`uv`)**:
  ```bash
  uv run pxp [параметры]
  # или полное имя команды:
  uv run proxy-probe [параметры]
  ```

### Примеры параметров

```bash
# Проверить первые 5 серверов
uv run pxp --subset 5

# Запустить в 8 потоков без подтверждения выхода
uv run pxp --jobs 8 --no-pause

# Проверить выбранные группы (через запятую или пробел; -1 = локальная папка conf/) либо все активные группы
uv run pxp --group 14,3,26
uv run pxp --all-groups --refresh-alive --refresh-blocked

# Принудительно перепроверить только упавшие серверы (DEAD), сохранив AGY-OK и AGY-BLOCK
uv run pxp --refresh-dead

# Принудительно перепроверить все серверы в обход кэша
uv run pxp --refresh-cache

# Сгенерировать и проверить профили Cloudflare WARP (AWG 3.1) -> warp-awg.txt (с --warp-agy для проверки Gemini)
uv run pxp --gen-warp --warp-count 12 --warp-agy

# Опубликовать приватные и публичные списки в независимые GitHub Secret Gist (флаг --gist-prune-legacy разово удалит старые proxy-ok.txt и proxy-alive.txt)
uv run pxp --gist-private <PRIVATE_GIST_ID> --gist-public <PUBLIC_GIST_ID>

# Автономный серверный/Linux запуск без throne.db и agy (безтокенная проверка региона Gemini, перепроверка пула и авто-WARP; эталонные юниты — deploy/systemd/)
uv run pxp --all-groups --stage2-mode tokenless --subs-file subscriptions.json --include-pool --auto-warp --batch-size 8 --jobs 4 --ttl-dead 172800 --out data --cache data/results.json --lock-file data/.pxp.lock --table none --no-pause --gist-private <PRIVATE_GIST_ID> --gist-public <PUBLIC_GIST_ID>
```

--------------------------------------------------------------------------------

## Настройка через `.env`

Скопируйте шаблон `.env.example` в `.env` для постоянного сохранения настроек
окружения:

```bash
copy .env.example .env
```
Поддерживаемые переменные:

- `PROXY_PROBE_GIST_PRIVATE_ID`: ID секретного гиста GitHub для приватных
  списков (`data/private/`).
- `PROXY_PROBE_GIST_PUBLIC_ID`: ID секретного гиста GitHub для публичных списков
  (`data/public/`).
- `PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC`: при значении `true`/`1` включает
  `public`-результаты в выгрузку `data/private/` (приватные серверы всегда идут
  в начале списка; переопределяется CLI `--private-include-public` /
  `--no-private-include-public`, по умолчанию `false`).
- `GITHUB_TOKEN`: Personal Access Token GitHub (с правом `gist`; обязателен при
  использовании `--gist-private`/`--gist-public` или `PROXY_PROBE_GIST_*_ID`).
- `GEMINI_API_KEY` (или `GOOGLE_API_KEY`): ключ Gemini API для режима
  `--stage2-mode api-key` (проверка геоблока через
  `GET /v1beta/models?pageSize=1` без расхода токенов генерации).
- `AGY_BIN`: путь к исполняемому файлу `agy.exe`.
- `AGY_MODEL`: предпочтительная Flash-модель Gemini (например,
  `gemini-2.5-flash-lite`).
- `THRONE_DIR`: путь к каталогу данных Throne.
- `PROXY_PROBE_DATA_DIR`: каталог выходных файлов, кэша `results.json` и
  JSONL-логов (по умолчанию `data/`).
- `PROXY_PROBE_BIN_DIR`: каталог кэша бинарных движков sing-box и Xray.
- `PROXY_PROBE_CONF_DIR`: каталог локальных `.conf` файлов WireGuard / AmneziaWG
  (по умолчанию `conf/`).
- `PROXY_PROBE_SUBS_FILE`: путь к автономному JSON-конфигу подписок (по
  умолчанию `subscriptions.json`, шаблон --- `subscriptions.example.json`).
- `PROXY_PROBE_LOG_LEVEL`: уровень логов в `stderr`
  (`TRACE|DEBUG|INFO|WARNING|ERROR|CRITICAL`, по умолчанию `INFO`).
- `PROXY_PROBE_LOG_FILE`: путь к ротируемому `JSONL`-файлу логов (по умолчанию
  `<out>/proxy-probe.jsonl`, отключение `--no-log-file`).
- `PROXY_PROBE_TTL_OK`, `PROXY_PROBE_TTL_ALIVE`, `PROXY_PROBE_TTL_BLOCKED`,
  `PROXY_PROBE_TTL_DEAD`: переопределение TTL кэша в секундах (приоритет у
  CLI-флагов `--ttl-*`; по умолчанию `259200` для OK/ALIVE/BLOCK и `86400` для
  DEAD).

--------------------------------------------------------------------------------

## Нюансы и ограничения

1. **TOS, безтокенный режим и режим с API-ключом**: прямых вызовов API с
   извлечёнными OAuth-токенами нет --- в режиме `--stage2-mode agy` (по
   умолчанию) используется штатный бинарник `agy`, в `--stage2-mode tokenless`
   выполняется неавторизованный запрос к `gemini.google.com/app?hl=en` с Chrome
   uTLS (`curl_cffi`), а в `--stage2-mode api-key` вызывается официальный
   метаданный эндпоинт `GET /v1beta/models?pageSize=1` с пользовательским
   `GEMINI_API_KEY` (0 токенов генерации).

2. **Режим TUN (VPN) в Throne искажает прогон**: переменные системного прокси
   (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`) автоматически очищаются перед
   запуском дочерних `sing-box` и `Xray`, однако активный виртуальный сетевой
   интерфейс (**TUN mode**) в Throne или другом VPN-клиенте перехватывает трафик
   на сетевом уровне ОС --- тогда egress-IP окажется от верхнего туннеля, а не
   от тестируемого сервера. Для чистых результатов отключайте режим TUN на время
   прогона.

3. **Одиночный AGY-OK нестабилен**: репутация egress-IP у Gemini меняется со
   временем.

4. **`agy models` --- не проб**: с заблокированного IP модели перечисляются,
   гео-гейт срабатывает только в print-прогоне.

5. **`agyp`**: вспомогательный враппер `agy` через прокси Throne (порт 2080).
   Внешний файл в одной из папок PATH:
   ```bat
   @echo off
   set HTTP_PROXY=http://127.0.0.1:2080
   set HTTPS_PROXY=http://127.0.0.1:2080
   set ALL_PROXY=http://127.0.0.1:2080
   set NO_PROXY=
   agy.exe %*
   ```

6. **Кэш результатов, скоринг, раздельный экспорт и защита от сбоя сети**:
   - Записи в `results.json` индексируются по ключу `Server.cache_key`
     (`{host}:{port}:{engine}:{sha256(config_identity)[:8]}`), поэтому разные
     конфигурации и uTLS-отпечатки на одном `host:port` (например, за CDN)
     хранятся в кэше без коллизий. При экспорте выполняется дедупликация по
     сервисному эндпоинту (`endpoint_identity`) с выбором сильнейшего профиля по
     `Server.export_rank` (прямые узлы `via_chain=False` имеют абсолютный
     приоритет над `via_chain=True`).
   - **Скоринг надежности ($0..100$)**: счётчик `ok_count` и рейтинг (`70`
     баллов при первом `AGY-OK`, бонус до `+20` за серию `AGY-OK` и штраф за
     задержку) начисляются строго за `AGY-OK`. Бейджи рейтинга и капчи (`[95⭐]`
     при `score >= 90`, `[70]` для обычных, `[40⚠️]` на испытательном сроке и
     `[captcha]`) добавляются только в `data/private/proxy-ok-*`, тогда как в
     `data/public/` (`proxy-ok-*` и `proxy-alive-*`) и всех `proxy-alive-*`
     записываются чистые теги без бейджей скора, `[captcha]` и лишнего префикса
     `[chain]`; стрелка маршрута `➔` выводится только при несовпадении стран
     входа и выхода (с подавлением ложного префикса штаб-квартиры для
     Cloudflare Anycast).
   - **Раздельный экспорт (`private` / `public`), жизненный цикл и фильтрация
     безопасности**: результаты выгружаются раздельно в `data/private/` и
     `data/public/` (по 4 файла: `proxy-ok-direct.txt`, `proxy-ok-chain.txt`
     строго `AGY-OK`, а также `proxy-alive-direct.txt`, `proxy-alive-chain.txt`
     для `AGY-OK`, `ALIVE`, `AGY-BLOCK`) с независимой дедупликацией эндпоинтов
     внутри каждой категории. В `data/private/` (`proxy-ok-*` и
     `proxy-alive-*`) узлы из приватных источников помечаются префиксом `[🔒]`,
     при этом в `data/public/` метка `[🔒]` никогда не выводится. При включении
     `--private-include-public` (или `PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC=true`)
     в `data/private/` после приватных серверов добавляются публичные узлы, а
     `data/public/` остаётся строго публичным. Пустые списки сохраняются как
     валидный JSON `[]`, чтобы
     не ломать подписки Gist. Небезопасные конфигурации (открытый трафик без
     TLS, `allowInsecure` без пиннинга, устаревшие потоковые шифры Shadowsocks)
     безусловно отсеиваются на всех границах. При `DEAD` и при переходе
     `AGY-OK -> ALIVE` история `ok_count` сохраняется в `STATE_DEGRADED` до 3
     циклов, а при `AGY-BLOCK` рейтинг `AO` (`ok_count`/`score`) обнуляется с
     сохранением живого туннеля в `STATE_ACTIVE` для `proxy-alive-*` и
     `--include-pool`.
   - **Автономные подписки и накопительный пул (`--subs-file`, `--sub-url`,
     `--sub-url-public`, `--include-pool`)**: `pxp` умеет работать без
     `throne.db` по конфигу `subscriptions.json` (шаблон
     `subscriptions.example.json`, где для каждой подписки обязательно поле
     `"visibility": "private" | "public"` и при необходимости задаётся словарь
     HTTP-заголовков `"headers"` — например, `"X-HWID"` или `"User-Agent"`),
     `--sub-url` (по умолчанию `private`)
     и `--sub-url-public` (`public`); локальные `conf/` и `warp-awg.txt` всегда
     относятся к `private`. В `results.json` хранится `visibilities` (старые
     записи по умолчанию трактуются как `["private"]`). Флаг `--include-pool`
     дозагружает в цикл перепроверки ранее успешные
     (`STATE_ACTIVE`/`STATE_DEGRADED`, включая живые `AGY-BLOCK`) узлы из
     `results.json` даже после их удаления из внешних подписок, а протухшие
     финальные `STATE_DEAD`-записи автоматически очищаются
     (`prune_expired_dead()`) при финальном сохранении кэша по завершении
     прогона (внутри Stage 3a прогресс сохраняется инкрементальными чекпоинтами
     каждые 250 узлов / 120 с). HTTP/HTTPS-подписки
     загружаются через `curl_cffi` с заголовком `User-Agent: Throne/1.4.6`.
   - **Предохранитель от обрыва сети и защита от наложения (`--lock-file`)**:
     если проверялось не менее 5 серверов и 100% вернули `DEAD`, штрафные
     `consecutive_fails` и автоочистка `DEAD` отключаются. Флаг `--lock-file`
     ставит межинстансную блокировку ОС (`msvcrt`/`fcntl`) для фоновых запусков
     по таймеру.
   - **Быстрая очистка (`--clear-dead`)**: удаляет из `results.json` все
     неактивные записи со статусом `DEAD`, сохраняя `AGY-OK`, `ALIVE` и
     `AGY-BLOCK`.
   - TTL по типу: OK --- 3 дня, ALIVE --- 3 дня, BLOCK --- 3 дня, DEAD --- 1
     день (`--ttl-ok`, `--ttl-alive`, `--ttl-blocked`, `--ttl-dead` либо
     `PROXY_PROBE_TTL_{OK,ALIVE,BLOCKED,DEAD}`; 0 = не устаревает; для записей
     `STATE_DEGRADED` со статусом `DEAD` применяется короткий `ttl_alive` при
     значении `> 0`, чтобы временный сбой моста не замораживал бывшие `AGY-OK`
     узлы на сутки; эталонный юнит `deploy/systemd/proxy-probe.service` передаёт
     `--stage2-mode api-key`, `--preflight-timeout 8.0`, `10800` с = 3 ч для
     живых статусов (под 4-часовой таймер для накопления `ok_count`), `172800` с
     = 48 ч для `DEAD` и `--jobs 4` без `--chain-tcp-dead`). Статусы
     `AGY-OK` / `AGY-BLOCK` отражают именно **внутреннюю геолокацию и репутацию
     egress IP у Google для Gemini**, тогда как проходимость канала от клиента
     до прокси сквозь ТСПУ проверяется отдельно payload-тестом Stage 1 и
     каскадированием Stage 3.

7. **Защита от исчерпания квоты (`Individual quota reached`) и пакетный
   мультипортовый запуск**:
   - Автоматически выбирается легчайшая модель по цепочке приоритетов
     `flash -> hydrogen` (`flash.*low` -> `flash.*medium` -> `flash` ->
     `hydrogen.*low` -> `hydrogen.*medium` -> `hydrogen`) через
     `detect_best_agy_model` (настройка: `--agy-model` или переменная
     `AGY_MODEL`). Выбор кэшируется в `results.json` на 24 часа.
   - **Пакетная мультипортовая песочница (`run_liveness_batch`), проверка
     payload `>= 64 КБ` и дедупликация по выходному IP**: в Stage 1 и Stage 3
     профили проходят предвалидацию (`validate_outbound_config`, включая
     проверку `uTLS fingerprint` `sing-box` и `path` WebSocket), группируются в
     пачки до `--batch-size` (по умолчанию `64`) серверов в одном in-memory
     процессе `sing-box` / `Xray` с ограничением конкурентности на один хост
     (`max_per_host=2`), проверяются как по
     `gstatic.com/generate_204`, так и скачиванием `>= 64 КБ` несжатых данных
     (`payload_check` с `Accept-Encoding: identity`, отключение
     `--no-payload-check`, `--payload-timeout 8.0`) для отсева соединений с
     зарубежными хостингами, молча обрываемых после `~16 КБ` (в мобильной сети
     около `8` пакетов); порог зависит от оператора, региона и сети назначения,
     а с `10–12 ноября 2026` затронут и UDP (опора на
     [`DanielLavrushin/tspu-docs`](https://github.com/DanielLavrushin/tspu-docs),
     коммит `14df465899d48e0e0a0fd4f792b8a278b8102f2a`, обзор от `2026-12-11`;
     при будущих изменениях ТСПУ пороги могут уточняться; Stage 1 измеряет
     один канал — канал процесса `pxp` — и не гарантирует проходимость списков
     в мобильных сетях и у других операторов), проходят
     `geo_precheck` и фильтр представителей `(server, server_port, sni)`
     (разделяющий разные CDN/Anycast-бэкенды при схлопывании дублей по `fp`), а
     в Stage 2 и Stage 3b вызовы `agy` (`--agy-concurrency 4`) дедуплицируются
     по уникальному выходному IP (`ip_out`).
   - L4 TCP предфильтр (Stage 0) работает в 200 потоков
     (`--tcp-concurrency 200`), отсекая недоступные TCP-сокеты до запуска
     движков (UDP-протоколы `hysteria2`/`tuic`/`wireguard` проходят напрямую в
     Stage 1).
   - Загрузка онлайн-подписок выполняется параллельно пулом воркеров
     (`fetch_subscriptions_batch`), а база кэша сохраняется в компактном формате
     (`separators=(',', ':')`), ускоряя I/O в 10 раз.
   - При исчерпании квоты аккаунта автомат `QuotaCircuitBreaker` мгновенно
     отключает последующие вызовы `agy`, при этом живые туннели сохраняют статус
     `ALIVE` и попадают в `proxy-alive-direct.txt` / `proxy-alive-chain.txt`.

8. **Предфильтр на `gemini.google.com` (Chrome uTLS) и безтокенный режим
   (`--stage2-mode tokenless`)**:
   - На Stage 1/2 `geo_precheck` отправляет неаутентифицированный запрос к
     `https://gemini.google.com/app?hl=en` (`Cookie: SOCS=CAI`) с десктопным
     TLS-отпечатком Chrome через `curl_cffi` (с кэшированием `IpGeoCheckCache`
     по `ip_out`) и извлекает 3-буквенный внутренний код региона Google
     (`,2,1,200,"([A-Z]{3})"`).
   - Узлы с запрещёнными регионами (`RUS`, `BLR`, `CHN` и др.) сразу получают
     статус `AGY-BLOCK` без запуска `agy`.
   - При `--stage2-mode agy` (по умолчанию) узлы со статусами `ALLOWED`,
     `CAPTCHA` (`429`/`/sorry/`) и `INDETERMINATE` передаются в `agy`; при
     `--stage2-mode tokenless` узлы `ALLOWED` получают `AGY-OK`, а прокси на
     базе Cloudflare Workers/Pages (кроме WireGuard/WARP, из-за ротации общих
     egress IP), узлы с капчей (`[captcha]`) или сбоем TLS остаются в `ALIVE`
     (`proxy-alive-*`).
   - При `--stage2-mode api-key` (требует `GEMINI_API_KEY` или `GOOGLE_API_KEY`
     в `.env`/окружении) Stage 1/3a вызывает `GET /v1beta/models?pageSize=1`
     через Chrome uTLS (`IpGeoCheckCache` по `ip_out`, 0 токенов инференса):
     `200` даёт `AGY-OK`, `400 FAILED_PRECONDITION` (`User location is not
     supported`) даёт `AGY-BLOCK`, а ошибки ключа/лимита/TLS и Cloudflare
     Workers/Pages остаются в `ALIVE`.
   - Флаги управления: `--no-geo-precheck`, `--geo-precheck-timeout` (по
     умолчанию `8.0` с), `--stage2-mode {agy,tokenless,api-key}`, `--check-web`.

9. **Каскадная проверка через цепочку прокси (Stage 3 Proxy Chaining)**:
   - Для серверов, у которых TCP-порт открыт (прошли Stage 0), но туннель или
     передача `>= 64 КБ` payload обрывается на уровне ТСПУ/DPI в Stage 1
     (`preflight:`, кроме UDP-профилей `wireguard`), автоматически запускается
     Stage 3 (`--chain`, отключение: `--no-chain`) без драйверов ядра и прав
     Администратора. Флаг `--chain-tcp-dead` (или соответствующая опция в TUI)
     напрямую передаёт в `Stage 3a: Chain URL` серверы с L4 TCP-отказом Stage 0
     (без промежуточного `SOCKS5` TCP-фильтра, так как `sing-box` и `Xray`
     отвечают оптимистичным `REP=0`), позволяя спасать VPS, заблокированные ТСПУ
     по IP или подсети (увеличивает время `Stage 3a` на больших пулах).
   - Мост `ChainBridge` поднимает локальный in-memory процесс `sing-box` с
     группой автовыбора `urltest` до 5 прямых не-WireGuard прокси
     (`--chain-top 5`) либо явный узел (`--chain-proxy <индекс|host:port|имя>`).
     Автовыбор исключает `STATE_DEGRADED` и `AGY-BLOCK` при наличии `ACTIVE`
     кандидатов, ставит `ACTIVE` `AGY-OK`, скор надёжности и задержку выше
     признака `public` (используя `public` лишь как тай-брейкер) и переходит на
     `ACTIVE` `Xray` `AGY-OK` при отсутствии `ACTIVE` `sing-box` `AGY-OK`. При
     сбое старта моста или отсутствии входных прокси `dpi_candidates` не
     записываются в кэш со статусом `DEAD`.
   - Ссылки `VLESS` с `security=reality` или `type=xhttp` маршрутизируются на
     движок `Xray`, тогда как `VLESS + TLS` остаётся на `sing-box`.
   - В Stage 3a кандидаты проверяются через мост пакетными мультипортовыми
     песочницами (`run_liveness_batch` с фильтром представителей эндпоинтов) по
     `gstatic.com/generate_204`, передаче `>= 64 КБ` payload и проверке
     региона `gemini.google.com` с масштабированными таймаутами двойной цепочки
     (`preflight >= 2x / 12 с`, `payload >= 2x / 12 с`,
     `geo_precheck >= 2.5x / 20 с`), пополняя `proxy-alive-chain.txt`, а в
     режимах `tokenless` и `api-key` сразу и `proxy-ok-chain.txt`; в режиме `agy`
     выжившие дополнительно проверяются в Stage 3b через `agy`
     (`proxy-ok-chain.txt`).
   - Спасённые через цепочку серверы выгружаются в `proxy-ok-chain.txt` /
     `proxy-alive-chain.txt` (`via_chain=True`); если в последующем запуске
     такой сервер проходит Stage 1 напрямую, пометка `via_chain` в кэше
     автоматически снимается.

10. **WireGuard / AmneziaWG (AWG 3.1), папка `conf/`, генератор WARP
    (`--gen-warp`, `--auto-warp`) и кроссплатформенные движки**:
    - Локальные `.conf` файлы из `conf/` (переопределяется `--conf-dir` или
      `PROXY_PROBE_CONF_DIR`; `conf/*.conf` в `.gitignore`) автоматически
      подхватываются как виртуальная группа `-1` (`Локальные .conf`) с
      поддержкой стандартного WireGuard и AmneziaWG 1.0--3.1.
    - Флаг `--gen-warp` (`--warp-count`, `--warp-no-awg`, `--warp-agy`)
      регистрирует бесплатное устройство Cloudflare WARP, отбирает **не более 1
      порта на уникальный IP за прогон** (консервативная эвристика: обзор
      [`DanielLavrushin/tspu-docs`](https://github.com/DanielLavrushin/tspu-docs)
      от `2026-12-11`, коммит `14df465899d48e0e0a0fd4f792b8a278b8102f2a`,
      описывает счётчик объёма соединения по сети назначения и заморозку UDP с
      `10–12 ноября 2026`, а прежнее обоснование L3-хэширования
      `(src_ip, dst_ip, ip_proto)` и таймеров 40–600 с не подтверждает),
      проверяет кандидатов в изолированных однопрофильных процессах `sing-box`
      (включая `payload_check >= 64 КБ`) и накапливает рабочие профили в
      `warp-awg.txt`. Флаг `--auto-warp` (`--warp-min 5`, `--warp-batch 12`,
      `--warp-workers 1`, `--warp-awg-file`) подключает `warp-awg.txt` в общий
      пул, автоматически догенерирует эндпоинты при нехватке живых WARP-туннелей
      и выгружает прошедшие проверку узлы в `proxy-ok-direct.txt` /
      `proxy-alive-direct.txt`.
    - **Кроссплатформенность и форк `sing-box` для AmneziaWG**:
      `ensure_binaries` автоматически определяет ОС и архитектуру
      (`windows`/`linux`/`darwin`, `amd64`/`arm64`, `.zip`/`.tar.gz`).
      Апстримный `SagerNet/sing-box` отвергает секцию `amnezia_wg`; для AWG 3.1
      требуется бинарник `bin/sing-box` (`bin/sing-box.exe` на Windows),
      собранный из форка `throneproj/sing-box`, с маркером
      `"singbox_fork": "throneproj"` в `bin/current.json` (защищает форк от
      перезаписи, если `force=False`).

--------------------------------------------------------------------------------

## Подключение выходных списков как подписок в Throne

### Вариант А: Локальная подписка (на том же ПК)

Вместо разового ручного импорта сформированные `.txt`-списки можно подключить
как постоянные локальные подписки (без необходимости поднимать локальный
веб-сервер):

1. В клиенте Throne: **Группы** (`Groups`) -> **Добавить группу** (`Add Group`).
2. Заполнить параметры:
   - **Имя**: `PROXY-OK-DIRECT` (или `PROXY-OK-CHAIN`)
   - **Тип**: `Подписка`
   - **URL подписки**:
     `file:///C:/path/to/proxy-probe/data/private/proxy-ok-direct.txt` *(или
     `data/public/proxy-ok-direct.txt`; укажите абсолютный путь к файлу в вашей
     системе, обязательно 3 прямых слэша перед буквой диска на Windows)*.
3. По кнопке «Обновить» Throne считывает локальный файл через файловый движок Qt
   (`QNetworkReplyFileImpl`) и автоматически синхронизирует профили (удаляя
   выбывшие и добавляя новые).

### Вариант Б: Удалённая приватная доставка через GitHub Secret Gist (Zero-Server Remote Sync)

Для автоматической доставки пула на мобильные устройства, ноутбуки или удалённые
ПК без развёртывания веб-серверов:

1. **Создайте Secret Gist (один раз)**:
   ```bash
   gh gist create proxy-ok.txt --desc "Throne Proxy Pool"
   ```
   *(GitHub CLI создаст секретную заметку с 128-битным хэшем, например
   `5b0e0062eb8e9654adad7bb1d81cc75f`).*

2. **Настройте автообновление**: Укажите `PROXY_PROBE_GIST_PRIVATE_ID=<PRIV_ID>`
   и/или `PROXY_PROBE_GIST_PUBLIC_ID=<PUB_ID>` в `.env` (или передавайте флаги
   `--gist-private` / `--gist-public`). Каждый запуск `pxp` будет
   автоматически актуализировать в каждом настроенном гисте свои 4 файла ---
   `proxy-ok-direct.txt`, `proxy-ok-chain.txt`, `proxy-alive-direct.txt` и
   `proxy-alive-chain.txt` --- вместе с автогенерируемым `README.md` (сводка со
   счётчиками, вечные `raw/`-ссылки без commit SHA и гибридные QR-коды:
   локальный Unicode QR через `segno` для `private` и PNG через
   `api.qrserver.com` для `public`) единым запросом `PATCH` на каждый гист
   (маскируя секретные ID гистов в выводе терминала; флаг `--gist-prune-legacy`
   разово удалит старые `proxy-ok.txt` и `proxy-alive.txt`). Флаг `--no-gist`
   полностью отключает синхронизацию с Gist, даже если `--gist-*` или
   `PROXY_PROBE_GIST_*_ID` заданы в аргументах, окружении или `.env`
   (локальные файлы `data/` при этом пишутся как обычно).

3. **В Throne на любом устройстве**:
   - **Gemini OK (Direct)**:
     `https://gist.githubusercontent.com/<username>/<gist_id>/raw/proxy-ok-direct.txt`
   - **Gemini OK (Chain)**:
     `https://gist.githubusercontent.com/<username>/<gist_id>/raw/proxy-ok-chain.txt`
   - **Все живые (Direct)**:
     `https://gist.githubusercontent.com/<username>/<gist_id>/raw/proxy-alive-direct.txt`
   - **Все живые (Chain)**:
     `https://gist.githubusercontent.com/<username>/<gist_id>/raw/proxy-alive-chain.txt`
   - **Интервал обновления**: например, 30 или 60 минут.
   - GitHub Fastly CDN кэширует эти динамические пермалинки всего на 5 минут
     (`max-age=300`), гарантируя регулярное обновление подписок на всех
     устройствах.

--------------------------------------------------------------------------------

## Плановый бэклог (TODO)

- [ ] **Мультитаргетная валидация**: подключаемые модули проверки под разные
  утилиты и сервисы.
- [ ] **Маркировка серверов при экспорте**: внедрение бейджей работающих
  таргетов в имена профилей (например, `[AGY|GH] 🇩🇪 Germany`).
- [x] **Автономный серверный режим и ротация пула**: конфиг
  `subscriptions.json`, `--include-pool`, `--auto-warp` и безтокенный
  `--stage2-mode tokenless` на Chrome uTLS (кроссплатформенно на
  `linux/arm64` без UI Throne и `agy`).
- [ ] **Поддержка других клиентов**: адаптеры импорта/экспорта для v2rayN, Clash
  Verge Rev / Mihomo, Nekoray, чистый sing-box.
- [ ] **Графический интерфейс (GUI)**: настольный/веб интерфейс для визуального
  управления пулом, выбора таргетов и запуска проверок в один клик.

--------------------------------------------------------------------------------

## Лицензия

Проект распространяется под свободной лицензией [MIT](LICENSE).
