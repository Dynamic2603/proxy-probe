# Рекомендации и контекст для агентов (AGENTS.md)

Код — документация: механика проверки описана в пакете `proxy_probe` (константы, классификатор, схемы конфигов движков, кэш).

## Команды запуска и верификации

- Единая интерактивная точка входа TUI: `run.cmd` (или `uv run pxp` без аргументов — открывает цикл главного меню `InquirerPy` + `Rich`).
- Прямые CLI-режимы `pxp` (`proxy_probe.cli:main`):
  - Проверка пула (Stage 0 TCP -> Stage 1 URL Liveness -> Stage 2 AGY -> Stage 3 Chain Retry): `uv run pxp --group <id>` (или `--subset <N>`, `--refresh-dead`, `--refresh-cache`, `--no-chain`, `--chain-proxy <query>`, `--chain-top <N>`).
  - Очистка кэша от `DEAD`: `uv run pxp --clear-dead`.
- Контроль качества перед завершением правок:
  - Единый прогон линтеров (`ruff`, `mypy`, `vulture`): `uv run --with pre-commit pre-commit run --all-files`
  - Модульные тесты: `uv run pytest -q`

---

## Внешние источники информации и движки

1. **Репозиторий Throne**: `https://github.com/throneproj/Throne` (C++/Qt, движки sing-box и Xray).
   - Каталог данных: `%LOCALAPPDATA%\Throne` или `%APPDATA%\Throne`.
   - `config\throne.db` — SQLite: активные группы, URL подписок, схемы `outbound_json`. Скрипт использует безопасный снимок БД с WAL в `%TEMP%\proxy-probe\snapshot\`.
   - `ThroneCore.exe` — определяет версии движков при запуске.
2. **Официальные релизы движков (GitHub Releases)**:
   - Актуальные версии определяются динамически из `ThroneCore.exe` (sing-box `https://github.com/SagerNet/sing-box/releases` и Xray `https://github.com/XTLS/Xray-core/releases`).
   - Бинарники кэшируются в папке `bin/` в корне проекта (или переопределяются через `PROXY_PROBE_BIN_DIR`) и валидируются по SHA-256 из релизов upstream (`.dgst` / `.sha256`).
3. **Целевой API и гео**:
   - `https://generativelanguage.googleapis.com/v1beta/...` — Gemini API (маркер гео-блока: `User location is not supported`).
   - `proxy_probe/ip_lookup.py` — каскад гео- и ISP-определения (`ipwho.is` -> `ipapi.co` -> `https://whois.ru/`, включая XHR `get-my-ip` и парсинг WHOIS HTML) для отчётов и детекта входящей сети.
4. **Защита от исчерпания квот agy / Gemini**:
   - Автоматический выбор легковесной модели через `detect_best_agy_model` и `resolve_lightest_flash_model` (приоритет: `flash.*low` -> `flash.*medium` -> `flash` -> `hydrogen.*low` -> `hydrogen.*medium` -> `hydrogen`; переопределение через `--agy-model` / `AGY_MODEL`).
   - Кэширование выбранной модели в метаданных `results.json` (`meta.best_model`, TTL 24ч) устраняет повторные вызовы `agy models` (9с) при регулярных запусках.
   - Семафор ограничения параллелизма к `agy` (`--agy-concurrency`, по умолчанию 2 процесса).
   - Автомат аварийного отключения `QuotaCircuitBreaker`: при ошибке `individual quota reached` вызовы `agy` мгновенно отключаются для последующих серверов; туннели, прошедшие Stage 1 (`gstatic.com/generate_204`), сохраняют статус `ALIVE` и попадают в `proxy-alive.txt`.
   - Предстартовая проверка `check_agy_health` предупреждает об исчерпании квоты до запуска тестирования пула.
5. **Дедупликация и кэширование по конфигурации (SSOT)**:
   - Канонический ключ `Server.config_identity` нормализует параметры между диалектами Xray и sing-box (`protocol:host:port:cred:sni:reality_pk:fingerprint:flow:alpn:path`).
   - Ленивая мемоизация SSOT-свойств (`config_identity`, `cache_key`, `sni`, `fingerprint`, `is_tcp_protocol`) на экземпляре `Server` устраняет десятки тысяч избыточных вычислений и ускоряет дедупликацию в 20 раз (0.02с на 14k серверов).
   - Идентичность устраняет зависимость от диалекта и исключает артефакты БД (например `packet_encoding: xudp`), позволяя свежим записям из онлайна (`fresh`) вытеснять устаревшие копии из локальной БД Throne (`db`).
   - Профили с различными uTLS фингерпринтами (`chrome`, `firefox`, ...) сохраняют независимость в кэше и пуле проверки.
6. **L4 TCP предфильтр (Stage 0)**:
   - Быстрый отсев недоступных хостов по сокетному 3-way handshake (`socket.create_connection`) перед запуском локальных движков `sing-box` / `Xray`.
   - SSOT дедупликация эндпоинтов `(server, server_port)`: уникальный хост проверяется строго один раз параллельно (`batch_probe_tcp`), результат проецируется на все профили этого эндпоинта.
   - Изоляция UDP-протоколов: `hysteria2`, `tuic`, `wireguard` прозрачно минуют предфильтр (`Server.is_tcp_protocol`).
   - CLI-флаги управления: `--no-tcp-prefilter`, `--tcp-timeout` (по умолчанию 1.5с), `--tcp-concurrency` (по умолчанию 200 воркеров).
7. **Двухступенчатая проверка движками (Stage 1 URL Liveness & Stage 2 AGY)**:
   - In-Memory запуск (`_sandbox_engine` в `proxy_probe/prober.py`): передача конфигурации в `sing-box` (`-c stdin`) и `Xray` (`-c stdin:`) через `stdin`, сбор вывода через in-memory пайп без временных файлов на диске.
   - Декомпозиция по SRP:
     - **Stage 1 (`run_liveness_probe`)**: проверяет прохождение трафика по `LIVENESS_URL = "http://www.gstatic.com/generate_204"` и определяет гео (`fetch_geo`, `resolve_ingress_country`) на полной скорости пула `--jobs` без блокировки на семафоре `agy`. Все живые узлы получают статус `ALIVE` и сразу экспортируются в `proxy-alive.txt`.
     - **Stage 2 (`run_agy_probe`)**: запускается исключительно для серверов со статусом `ALIVE`, выполняя `geo_precheck` (`aistudio.google.com`) и `agy_probe`. Успешные узлы получают `AGY-OK` и экспортируются в `proxy-ok.txt`.
   - Фильтрация по представителям эндпоинтов (Host-Representative First): применяется в Stage 1 при отключённом Stage 0 TCP-предфильтре (`--no-tcp-prefilter`, отключение: `--no-rep-filter`).
   - Настройка сетевого конвейера: `--preflight-timeout` (по умолчанию 2.5с), адаптивный дефолт параллелизма `--jobs` (`min(32, max(8, cpu*2))`).
8. **Интеллектуальное именование и метаданные egress (SSOT)**:
   - 100% генерация собственного канонического имени (`Server.formatted_tag`): полный отказ от эвристик, разбора или угадывания паттернов в исходных названиях подписок. Имя формируется строго из объективных фактов.
   - Извлечение расширенных данных egress-геолокации (`ipwho.is`): `country_code`, `city`, `org`/`isp`, `flag`.
   - Автоматическое обогащение накопленного кэша `results.json` недостающими гео-полями по `ip_out` (`enrich_cached_ok_geo`).
   - Формирование канонического имени: `{flag} {code}, {city} | {org} (sni: {sni}, fp: {fp})`. При отсутствии гео детерминированный фоллбэк на `{server}:{server_port} (sni: {sni}, fp: {fp})`.
   - Экспорт в `proxy-ok.txt` с каноническим тегом для каждого проверенного узла.
9. **Сквозной порядок серверов как в UI Throne (SSOT)**:
   - Порядок вкладок подписок/групп: строго `groups_order.display_order` из `throne.db`.
   - Порядок профилей внутри каждой группы: строго `groups.profiles_json` из `throne.db` (порядок ручной сортировки / drag-and-drop в UI Throne).
   - Порядок онлайн-подписок: сохранение исходной последовательности ссылок в потоке подписки.
   - Сквозная нумерация `s.index = 1..N` фиксирует UI-порядок при первом сборе.
   - Очередь выполнения Stage 0 (L4 TCP) и Stage 1 (движки), терминальная таблица, итоговый отчёт `report.md` и экспорт `proxy-ok.txt` строго следуют UI-порядку `s.index` без пересортировки по статусам или ключам словаря.
10. **Скоринг надежности и удержание серверов (Grace Period & Lifecycle)**:
    - Разделение факта проверки (`ProbeResult`: `AGY-OK`, `ALIVE`, `AGY-BLOCK`, `DEAD`) и политики удержания (`LifecycleState`: `ACTIVE`, `DEGRADED`, `DEAD`).
    - Разграничение пулов `proxy-alive.txt` и `proxy-ok.txt` (`is_alive_exportable` против `is_exportable` с флагом `was_agy_ok`): любой живой туннель (`AGY-OK`, `ALIVE`, `AGY-BLOCK`, `DEGRADED`) экспортируется в `proxy-alive.txt`, тогда как в `proxy-ok.txt` попадают только узлы `AGY-OK` и находящиеся в `DEGRADED` узлы с подтверждённым ранее `was_agy_ok=True`.
    - Рейтинг надежности `score` (0..100): базовые 70 баллов при первом успехе, бонус до +20 за повторные успешные проверки, штраф за высокую задержку (>150мс) и штраф -30 за каждый сбой подряд.
    - Grace Period: при случайном сетевом сбое ранее проверенный узел переводится в статус `DEGRADED` (испытательный срок 1/3 и 2/3). Полное выбывание в `DEAD` происходит строго после 3 сбоев подряд.
    - Индикация в `formatted_tag`: `[95⭐]` для стабильных (`score >= 90`), `[70]` для активных (`score < 90`), `[40⚠️]` для деградировавших узлов, `[chain]` для серверов, доступных через цепочку прокси.
    - Реабилитация прямого доступа: если узел, ранее спасённый через цепочку (`via_chain=True`), в новом прогоне проходит Stage 1 напрямую, `via_chain` в кэше автоматически сбрасывается в `False`.
    - Предохранитель от локального обрыва сети (`_is_mass_network_outage`): если проверено `>= 5` серверов и 100% из них вернули `DEAD`, штрафные баллы (`consecutive_fails`) для ранее рабочих (`ACTIVE`/`DEGRADED`) узлов в `results.json` не начисляются.
    - Быстрый сброс неактивных записей (`--clear-dead`): мгновенно очищает из `results.json` все записи со статусом `DEAD`, сохраняя `AGY-OK`, `ALIVE` и `AGY-BLOCK`.
11. **Оптимизация сетевого конвейера и I/O (High-Throughput Ingestion)**:
    - Мгновенный показ интерактивного меню (0.05с) за счёт подсчёта групп по локальной БД Throne без упреждающего скачивания невыбранных подписок.
    - Параллельная загрузка онлайн-подписок (`fetch_subscriptions_batch`, пул из 8 воркеров) ускоряет сетевой сбор в 3–4 раза (~8.7с вместо 28.8с).
    - Компактная сериализация базы кэша `results.json` (`separators=(',', ':')`): сохранение ускорено в 10 раз (0.5с вместо 4.5с), размер файла уменьшен на 27% (с 19.1 МБ до 13.9 МБ).
12. **Компактный консольный вывод и агрегированная аналитика (Clean Terminal UX)**:
    - Защита консоли от переполнения: по умолчанию выводятся только рабочие серверы (`--table ok`, `AGY-OK` и `DEGRADED`) с ограничением до 20 строк (`--table-limit 20`).
    - Изоляция emoji-флагов: в консоли не используются региональные индикаторы эмодзи, ломающие рендеринг в Windows (CMD/PowerShell). Страны отображаются текстовыми кодами и названиями (`DE (Германия)`).
    - Выделенный модуль расчёта статистики `proxy_probe/stats.py` (`SummaryStats`, SRP/SSOT): агрегирует гео-распределение, задержки (min/median/avg), эффективность подписок (% OK) и категоризацию причин сбоев (L4 TCP, отсев по узлу, геоблок Gemini, таймауты).
    - Обогащенная итоговая панель `print_summary_panel` предоставляет структурированную аналитическую сводку пула без необходимости просмотра всего сырого списка.
13. **Рейтинг хостинг-провайдеров и автономных систем (ISP/Hosting Analytics)**:
    - Вычисление рейтинга дата-центров и хостинг-провайдеров (`OrgStat`) в `proxy_probe/stats.py` на основе нормализованного `normalize_org_name(s.org)`.
    - Метрики каждого провайдера: число рабочих и всего узлов, средняя задержка (`avg_latency_ms`), средний скор надежности (`avg_score`), список стран присутствия (`countries`).
    - Ранжирование: по числу рабочих серверов (убывание) и средней задержке (возрастание).
    - Компактный блок в консоли `print_summary_panel` (топ-5) и отдельная таблица в `report.md`.
14. **Автоматическая синхронизация подписки с GitHub Secret Gist (Zero-Server Remote Sync)**:
    - Приватная доставка пула `proxy-ok.txt` на удалённые устройства (ПК, ноутбук, телефон с Throne) через Secret Gist без развёртывания воркеров и промежуточных серверов.
    - Автоматическая публикация при наличии переменной `PROXY_PROBE_GIST_ID` (или CLI-флага `--gist <ID>`).
    - Бесшовная аутентификация через `gh auth token` (или `GITHUB_TOKEN` / `GH_TOKEN`), не требующая явного ввода секретов.
    - Выделенный модуль `proxy_probe/gist.py` (SRP, OCP, Anti-brittleness): сетевые сбои изолированы и не блокируют работу основного пайплайна.
    - Динамический пермалинк `https://gist.githubusercontent.com/<user>/<id>/raw/proxy-ok.txt` с TTL кэша 5 минут для регулярного автообновления в Throne.
15. **Zero-Quota Geo Precheck и проверка веб-доступности (Web Capability)**:
    - Ультра-быстрый предфильтр геоблоков Google через легковесный неаутентифицированный HTTP-запрос к `aistudio.google.com` (150–250мс) до захвата семафора и запуска тяжелого бинарника `agy`. При `403 Forbidden` / `User location is not supported` узел сразу маркируется `AGY-BLOCK`, экономя 100% индивидуальной квоты API и ускоряя отсев геоблоков на 95%.
    - Управление предфильтром: CLI-флаги `--no-geo-precheck`, `--geo-precheck-timeout` (по умолчанию 2.5с).
    - Ортогональный статус веб-доступности: `--check-web` тестирует `gemini.google.com` на наличие интерактивного челленджа Google CAPTCHA (`google.com/sorry`).
    - Семантика и SSOT: капча на вебе не является блокировкой API (`AGY-OK`), сервер не дисквалифицируется, а получает информационный атрибут `web_status: "captcha"` и бейдж `[captcha]` в `formatted_tag` (`proxy-ok.txt`), консольной таблице и отчётах.
16. **Дедупликация профилей по TLS-отпечаткам при экспорте (uTLS Fingerprint Deduplication)**:
    - Разграничение семантики: `host_port` (физический L4-сокет для предфильтра), `config_identity` (полная конфигурация с отпечатком для кэша `results.json`) и `endpoint_identity` (служба прокси без учёта симуляции браузера для подписки `proxy-ok.txt`).
    - SSOT и DRY: единый метод `Server._parse_config_parts()` извлекает канонический кортеж параметров, используемый как для `config_identity`, так и для `endpoint_identity`.
    - Иерархия отбора лучшего профиля (`Server.export_rank`): объективные замеры имеют абсолютный приоритет (`ACTIVE` > `DEGRADED`, больший `score`, меньший `latency_ms`, свежая проверка `fresh/db` > старый `cache`). Приоритет отпечатка (`FINGERPRINT_PRIORITIES`: `chrome` > `firefox` > `safari` > ...) используется исключительно как финальный тай-брейкер для защиты от эвристик DPI.
    - Изоляция ответственности (SRP): чистая функция `deduplicate_by_endpoint` в `proxy_probe/reporter.py` отбирает ровно один лучший рабочий профиль на каждый эндпоинт, устраняя клоны одного сервера с разными `fp` в `proxy-ok.txt` и снижая нагрузку на Throne.
17. **Цепочки прокси для обхода блокировок IP и DPI (Stage 3 Proxy Chaining, `proxy_probe/chain.py`)**:
    - Работа без драйверов ядра и прав Администратора: обход как L7 DPI, так и L3/L4 блокировок IP-подсетей зарубежных хостингов (Hetzner, OVH, Cloudflare, DigitalOcean) выполняется через каскадирование прокси (`ChainBridge`).
    - Автоматический выбор входного моста (`select_chain_proxies`, `build_chain_bridge_config`): из серверов, прошедших прямую проверку в текущем прогоне (`via_chain=False`), отбираются топ-5 лучших узлов (по статусу `AGY-OK`, скору и минимальному пингу, дедуплицированных по `endpoint_identity`) и объединяются в нативную группу `urltest` (`http://www.gstatic.com/generate_204`) внутри одного in-memory процесса `sing-box` на локальном SOCKS5-порту. Ручной выбор узла поддерживается через `--chain-proxy <index|host:port|name>`.
    - Трёхшаговый конвейер Stage 3 для всех серверов, получивших `DEAD` в Stage 0 или Stage 1 (включён по умолчанию `--chain`, отключение `--no-chain`):
      - **Stage 3a (Chain TCP)**: быстрый параллельный отсев физически мёртвых серверов в 200 потоков через легковесный `SOCKS5 CONNECT` (`probe_tcp_via_socks5`, с передачей доменных имён через `ATYP=0x03` для обхода DNS-спуфинга) к локальному мосту без запуска отдельных движков.
      - **Stage 3b (Chain URL Liveness)**: выжившие после Stage 3a узлы проверяются через движок с маршрутизацией в мост (`apply_chain_detour`: `detour` для `sing-box`, `sockopt.dialerProxy` для `Xray`) по `gstatic.com/generate_204`. Живые узлы получают `RESULT_ALIVE`, `via_chain=True`, бейдж `[chain]` и пополняют `proxy-alive.txt`.
      - **Stage 3c (Chain AGY)**: выжившие в Stage 3b узлы проверяются через мост на доступность Gemini API (`geo_precheck` + `agy_probe`); успешные получают `RESULT_OK`, `via_chain=True` и пополняют `proxy-ok.txt`.
    - В `Server.export_rank` прямые серверы (`direct_weight = 1`) имеют приоритет над цепочечными (`direct_weight = 0`) при равном статусе `ACTIVE`/`DEGRADED`.



