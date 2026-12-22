# proxy-probe (`pxp`)

**English** \| [Русский](README.ru.md)

--------------------------------------------------------------------------------

Multi-stage proxy testing, selection, and Proxy Chaining pipeline for
Antigravity (`agy`) and Google Gemini: Refreshes subscriptions via Throne DB,
standalone `subscriptions.json` / `--sub-url`, local WireGuard/AmneziaWG
`conf/`, and accumulating `data/results.json` pool; filters unreachable sockets
via a fast L4 TCP prefilter (Stage 0); verifies tunnel liveness and `>= 64 KB`
payload transfer via `http://www.gstatic.com/generate_204` inside in-memory
`sing-box` / `Xray` sandboxes (Stage 1); validates Gemini regional availability
via `agy` or tokenless Chrome uTLS `--stage2-mode tokenless` (Stage 2); re-tests
DPI/IP-blocked (`DEAD`) nodes through a `urltest` proxy chain bridge (Stage 3);
exports split direct/chain lists into `data/private/` and `data/public/`
(`proxy-ok-direct.txt`, `proxy-ok-chain.txt`, `proxy-alive-direct.txt`,
`proxy-alive-chain.txt`), syncs each scope to its own GitHub Secret Gist, and
writes structured JSONL logs (`data/proxy-probe.jsonl`).

--------------------------------------------------------------------------------

## Requirements

- **Python**: 3.11+ (fully tested on Python 3.11--3.14).
- **Package manager**: [uv](https://docs.astral.sh/uv/) (recommended).

## Usage

- **Unified interactive launcher (`run.cmd` / `uv run pxp`)**: Sets UTF-8
  encoding (`chcp 65001`) and opens the interactive TUI menu in a persistent
  session loop (remembering the last group selection, cache refresh mode, and
  Stage 3 bridge proxy in `results.json`):
  1. Probe and update proxy pool
     (`Stage 0 Direct TCP -> Stage 1 URL Liveness -> Stage 2 Direct AGY -> Stage 3 Chain Retry`).
  2. Generate and probe Cloudflare WARP (AWG 3.1 / WireGuard) endpoints into
     `warp-awg.txt` (`uv run pxp --gen-warp`).
  3. Prune dead (`DEAD`) entries from `results.json`
     (`uv run pxp --clear-dead`).

- **Via CLI (`uv`)**:
  ```bash
  uv run pxp [options]
  # or using the full command alias:
  uv run proxy-probe [options]
  ```

### CLI Examples

```bash
# Test the first 5 servers
uv run pxp --subset 5

# Run with 8 concurrent workers without confirmation prompt on exit
uv run pxp --jobs 8 --no-pause

# Probe specific groups (comma- or space-separated; -1 = local conf/ folder) or all active groups
uv run pxp --group 14,3,26
uv run pxp --all-groups --refresh-alive --refresh-blocked

# Force recheck only dead servers, keeping cached AGY-OK and AGY-BLOCK
uv run pxp --refresh-dead

# Force recheck all servers bypassing cache
uv run pxp --refresh-cache

# Generate and probe Cloudflare WARP (AWG 3.1) configs -> warp-awg.txt (add --warp-agy for Gemini check)
uv run pxp --gen-warp --warp-count 12 --warp-agy

# Publish split lists independently to private and public GitHub Secret Gists (pass --gist-prune-legacy once to drop old proxy-ok.txt / proxy-alive.txt)
uv run pxp --gist-private <PRIVATE_GIST_ID> --gist-public <PUBLIC_GIST_ID>

# Autonomous headless/Linux run without throne.db or agy (tokenless Gemini region check, pool re-probing, auto WARP refill; reference units in deploy/systemd/)
uv run pxp --all-groups --stage2-mode tokenless --subs-file subscriptions.json --include-pool --auto-warp --batch-size 8 --jobs 4 --ttl-dead 172800 --out data --cache data/results.json --lock-file data/.pxp.lock --table none --no-pause --gist-private <PRIVATE_GIST_ID> --gist-public <PUBLIC_GIST_ID>
```

--------------------------------------------------------------------------------

## Configuration via `.env`

Copy `.env.example` to `.env` to configure persistent environment variables:

```bash
copy .env.example .env
```
Supported variables:

- `PROXY_PROBE_GIST_PRIVATE_ID`: GitHub Secret Gist ID for private subscription
  lists (`data/private/`).
- `PROXY_PROBE_GIST_PUBLIC_ID`: GitHub Secret Gist ID for public subscription
  lists (`data/public/`).
- `PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC`: Set to `true`/`1` to include `public`
  results inside `data/private/` exports (private servers are always ordered
  first; overridden by CLI `--private-include-public` /
  `--no-private-include-public`, default: `false`).
- `GITHUB_TOKEN`: GitHub Personal Access Token (with `gist` scope; required when
  `--gist-private`/`--gist-public` or `PROXY_PROBE_GIST_*_ID` is used).
- `GEMINI_API_KEY` (or `GOOGLE_API_KEY`): Gemini API key for
  `--stage2-mode api-key` (geoblock check via `GET /v1beta/models?pageSize=1`
  with zero inference token usage).
- `AGY_BIN`: Path to `agy.exe`.
- `AGY_MODEL`: Specific Gemini model preference (e.g. `gemini-2.5-flash-lite`).
- `THRONE_DIR`: Custom path to Throne data directory.
- `PROXY_PROBE_DATA_DIR`: Custom directory for runtime outputs, cache, and JSONL
  logs (default: `data/`).
- `PROXY_PROBE_BIN_DIR`: Custom binary directory for engine caches.
- `PROXY_PROBE_CONF_DIR`: Custom directory for local WireGuard / AmneziaWG
  `.conf` files (default: `conf/`).
- `PROXY_PROBE_SUBS_FILE`: Custom path to standalone JSON subscription config
  (default: `subscriptions.json`; see `subscriptions.example.json`).
- `PROXY_PROBE_LOG_LEVEL`: Console `stderr` log level
  (`TRACE|DEBUG|INFO|WARNING|ERROR|CRITICAL`, default: `INFO`).
- `PROXY_PROBE_LOG_FILE`: Custom path to rotating `JSONL` log file (default:
  `<out>/proxy-probe.jsonl`; disable with `--no-log-file`).
- `PROXY_PROBE_TTL_OK`, `PROXY_PROBE_TTL_ALIVE`, `PROXY_PROBE_TTL_BLOCKED`,
  `PROXY_PROBE_TTL_DEAD`: Cache TTL overrides in seconds (overridden by CLI
  `--ttl-*` flags; defaults: `259200` for OK/ALIVE/BLOCK and `86400` for DEAD).

--------------------------------------------------------------------------------

## Caveats and Constraints

1. **Terms of Service, Tokenless & API-Key Modes**: No direct API calls using
   extracted OAuth tokens --- `--stage2-mode agy` (default) uses the authentic
   `agy` CLI with your real signed-in account, `--stage2-mode tokenless` relies
   solely on unauthenticated `gemini.google.com/app?hl=en` region detection via
   Chrome uTLS (`curl_cffi`), and `--stage2-mode api-key` calls the official
   `GET /v1beta/models?pageSize=1` metadata endpoint using your own
   `GEMINI_API_KEY` (zero inference tokens).

2. **Throne TUN (VPN) Mode Interference**: System proxy environment variables
   (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`) are automatically stripped before
   spawning child `sing-box` and `Xray` processes, but an active virtual network
   adapter (**TUN mode**) in Throne or another VPN client intercepts traffic at
   the OS routing layer --- causing probes to exit through the parent tunnel
   rather than the tested proxy node. Disable TUN mode before running a batch.

3. **Transient AGY-OK**: Egress IP reputation on Gemini API can fluctuate over
   time.

4. **`agy models` is not a probe**: Banned egress IPs still allow listing
   models; the geo-gate only triggers on actual inference / print operations.

5. **`agyp` wrapper**: Optional helper script to run `agy` through a local proxy
   port (e.g., Throne on port 2080). Place on your PATH:
   ```bat
   @echo off
   set HTTP_PROXY=http://127.0.0.1:2080
   set HTTPS_PROXY=http://127.0.0.1:2080
   set ALL_PROXY=http://127.0.0.1:2080
   set NO_PROXY=
   agy.exe %*
   ```

6. **Results Cache, Reliability Scoring, Split Export, and Network Outage
   Guard**:
   - Entries in `results.json` are keyed by `Server.cache_key`
     (`{host}:{port}:{engine}:{sha256(config_identity)[:8]}`), so distinct
     configurations and uTLS fingerprints sharing the same `host:port` (e.g.
     behind a CDN) are cached without collisions. On export, profiles are
     deduplicated by `endpoint_identity`, retaining the highest-ranked profile
     per `Server.export_rank` (`via_chain=False` strictly outranks
     `via_chain=True`).
   - **Reliability Scoring ($0..100$)**: `ok_count` and reliability score (`70`
     base on first `AGY-OK`, up to `+20` bonus for consecutive `AGY-OK` runs,
     and latency penalties) are tracked strictly for `AGY-OK` nodes. Score and
     captcha badges (`[95⭐]` for `score >= 90`, `[70]` for active, `[40⚠️]`
     for probation, `[captcha]`) are added only in `data/private/proxy-ok-*`,
     whereas `data/public/` (`proxy-ok-*` and `proxy-alive-*`) and all
     `proxy-alive-*` lists export clean tags without `[score]`, `[captcha]`, or
     redundant `[chain]` prefixes; ingress arrows (`➔`) are rendered only when
     the entry country differs from the exit country (suppressing HQ-only
     Anycast entries such as Cloudflare).
   - **Scoped (`private` / `public`) 4-File Split Export, Lifecycle, and
     Mandatory Security Filtering**: exports are written separately into
     `data/private/` and `data/public/` as `proxy-ok-direct.txt`,
     `proxy-ok-chain.txt` (`AGY-OK` only) and `proxy-alive-direct.txt`,
     `proxy-alive-chain.txt` (`AGY-OK`, `ALIVE`, `AGY-BLOCK`), with independent
     endpoint deduplication per scope. In `data/private/` (both `proxy-ok-*` and
     `proxy-alive-*`), nodes from private sources are prefixed with `[🔒]`,
     while `data/public/` never exposes `[🔒]`. Passing
     `--private-include-public` (or `PROXY_PROBE_PRIVATE_INCLUDE_PUBLIC=true`)
     appends `public` nodes to `data/private/` after `private` nodes while
     keeping `data/public/` strictly public. Empty lists write valid `[]` JSON
     arrays so Gist subscriptions
     never break. Insecure configurations (plaintext/raw traffic,
     `allowInsecure` TLS without pinning, legacy Shadowsocks stream ciphers) are
     unconditionally filtered across subscription ingestion, cache loading
     (`results.json`), and export. Network failures (`DEAD`) and
     `AGY-OK -> ALIVE` transitions preserve `ok_count` in `STATE_DEGRADED` for
     up to 3 runs before reset, whereas `AGY-BLOCK` resets `ok_count`/`score` to
     `0` while keeping the live tunnel `STATE_ACTIVE` for `proxy-alive-*` and
     `--include-pool`.
   - **Accumulating Pool & Scoped Subscriptions (`--subs-file`, `--sub-url`,
     `--sub-url-public`, `--include-pool`)**: `pxp` works without `throne.db`
     using `subscriptions.json` (template: `subscriptions.example.json`, where
     each subscription must specify `"visibility": "private" | "public"` and
     may optionally define custom HTTP `"headers"` such as `"X-HWID"` or
     `"User-Agent"`),
     `--sub-url` (`private` by default), and `--sub-url-public` (`public`);
     local `conf/` and `warp-awg.txt` are always `private`. `results.json`
     tracks `visibilities` (defaulting legacy entries to `["private"]`). Passing
     `--include-pool` re-probes previously active nodes
     (`STATE_ACTIVE`/`STATE_DEGRADED`, including live `AGY-BLOCK` tunnels) from
     `results.json` after TTL expiry even after upstream subscriptions drop
     them. Expired final `STATE_DEAD` entries are automatically pruned
     (`prune_expired_dead()`) during final cache saves at run completion (while
     Stage 3a saves incremental checkpoints every 250 nodes / 120 s).
     Subscriptions are
     fetched over HTTP/HTTPS via `curl_cffi` (`User-Agent: Throne/1.4.6`).
   - **Local Network Outage Guard & Overlap Lock (`--lock-file`)**: if at least
     5 servers are probed in a run and 100% return `DEAD`, `consecutive_fails`
     penalties and expired-dead pruning are suppressed. `--lock-file` enforces
     single-instance OS locking (`msvcrt`/`fcntl`) for scheduled runs.
   - **Fast Pruning (`--clear-dead`)**: removes all `DEAD` entries from
     `results.json` while preserving `AGY-OK`, `ALIVE`, and `AGY-BLOCK`.
   - TTL per status: OK --- 3 days, ALIVE --- 3 days, BLOCK --- 3 days, DEAD ---
     1 day (`--ttl-ok`, `--ttl-alive`, `--ttl-blocked`, `--ttl-dead` or
     `PROXY_PROBE_TTL_{OK,ALIVE,BLOCKED,DEAD}`; 0 = never expires; `STATE_DEGRADED`
     entries with `DEAD` use `ttl_alive` when `> 0` so transient bridge errors
     re-probe in the next cycle; `deploy/systemd/proxy-probe.service` uses
     `--stage2-mode api-key`, `--preflight-timeout 8.0`, `10800` s = 3 h for
     live statuses so 4 h timer runs accumulate `ok_count`, `172800` s = 48 h for
     `DEAD`, and `--jobs 4` without `--chain-tcp-dead`). Note that `AGY-OK` /
     `AGY-BLOCK`
     characterizes **Google's internal egress IP geolocation / reputation for
     Gemini**, whereas client-to-proxy passability through ISP DPI/TSPU is
     verified independently by Stage 1 payload checks and Stage 3 chaining.

7. **Quota Exhaustion Protection (`Individual quota reached`) and Batch
   Multi-Inbound Probing**:
   - Automatically detects and caches (for 24h in `results.json`) the lightest
     available Flash or Hydrogen model (`flash.*low` -> `flash.*medium` ->
     `flash` -> `hydrogen.*low` -> `hydrogen.*medium` -> `hydrogen`) via
     `detect_best_agy_model` (configurable via `--agy-model` or `AGY_MODEL`
     env).
   - **Batch Multi-Inbound Sandbox (`run_liveness_batch`), >= 64 KB Payload
     Verification, and Egress IP Deduplication**: Stage 1 and Stage 3
     pre-validate outbound configs (`validate_outbound_config`, including
     `sing-box` uTLS fingerprints and WebSocket `path`), group profiles into
     batches of up to `--batch-size` (default `64`) outbounds inside a single
     in-memory `sing-box` / `Xray` process with a per-host concurrency cap
     (`max_per_host=2`), verify both
     `gstatic.com/generate_204` and a `>= 64 KB` uncompressed transfer
     (`payload_check` with `Accept-Encoding: identity`, disable via
     `--no-payload-check`, `--payload-timeout 8.0`) to filter out foreign
     hosting connections silently stalled after `~16 KB` (`~8` packets in
     mobile networks); the threshold depends on the operator, region, and
     destination network, and since `10–12 Nov 2026` UDP is affected too
     (based on
     [`DanielLavrushin/tspu-docs`](https://github.com/DanielLavrushin/tspu-docs),
     commit `14df465899d48e0e0a0fd4f792b8a278b8102f2a`, review date
     `2026-12-11`; future TSPU changes may require tuning these thresholds;
     Stage 1 measures the single channel of the `pxp` process and does not
     guarantee list passability in mobile networks or on other operators), run
     early `geo_precheck`, and apply Host-Representative filtering by
     `(server, server_port, sni)` (isolating distinct CDN/Anycast backends while
     deduplicating `fp` clones), while Stage 2 and Stage 3b deduplicate `agy`
     probes by unique egress IP (`ip_out`, `--agy-concurrency 4`).
   - Stage 0 L4 TCP prefilter runs across 200 threads (`--tcp-concurrency 200`),
     filtering dead TCP sockets before spawning engines (UDP protocols
     `hysteria2`/`tuic`/`wireguard` pass directly to Stage 1).
   - Online subscriptions are fetched in parallel (`fetch_subscriptions_batch`),
     and `results.json` is serialized compactly (`separators=(',', ':')`).
   - Fail-fast `QuotaCircuitBreaker`: when an account quota exhaustion error is
     encountered, subsequent `agy` invocations are immediately skipped while
     verified tunnels retain `ALIVE` status and are saved to
     `proxy-alive-direct.txt` / `proxy-alive-chain.txt`.

8. **Zero-Quota `gemini.google.com` Chrome uTLS Precheck & Tokenless Mode
   (`--stage2-mode tokenless`)**:
   - During Stage 1/2, `geo_precheck` sends an unauthenticated request to
     `https://gemini.google.com/app?hl=en` (`Cookie: SOCS=CAI`) using a desktop
     Chrome TLS fingerprint via `curl_cffi` (deduplicated per `ip_out` by
     `IpGeoCheckCache`) and extracts Google's internal alpha-3 region code
     (`,2,1,200,"([A-Z]{3})"`).
   - Nodes resolving to restricted regions (`RUS`, `BLR`, `CHN`, etc.) are
     classified as `AGY-BLOCK` without invoking `agy`.
   - Under `--stage2-mode agy` (default), `ALLOWED`, `CAPTCHA`
     (`429`/`/sorry/`), and `INDETERMINATE` nodes proceed to `agy`; under
     `--stage2-mode tokenless`, `ALLOWED` becomes `AGY-OK`, while Cloudflare
     Workers/Pages proxies (except WireGuard/WARP, due to rotating shared egress
     IPs), `CAPTCHA` (`[captcha]`), and TLS/indeterminate responses remain
     `ALIVE` in `proxy-alive-*`.
   - Under `--stage2-mode api-key` (requires `GEMINI_API_KEY` or
     `GOOGLE_API_KEY` in `.env`/environment), Stage 1/3a queries
     `GET /v1beta/models?pageSize=1` via Chrome uTLS (`IpGeoCheckCache` per
     `ip_out`, zero inference tokens): `200` becomes `AGY-OK`,
     `400 FAILED_PRECONDITION` (`User location is not supported`) becomes
     `AGY-BLOCK`, while key/rate-limit/TLS errors and Cloudflare Workers/Pages
     remain `ALIVE`.
   - Control flags: `--no-geo-precheck`, `--geo-precheck-timeout` (default `8.0`
     s), `--stage2-mode {agy,tokenless,api-key}`, `--check-web`.

9. **Proxy Chaining Retry (Stage 3 Chain Bridge)**:
   - Servers whose TCP port is open (passed Stage 0) but whose tunnel handshake
     or `>= 64 KB` payload transfer is dropped/stalled by DPI in Stage 1
     (`preflight:`, excluding `wireguard` UDP configs) are automatically
     re-tested in Stage 3 (`--chain`, disable via `--no-chain`) without
     requiring kernel drivers or Administrator privileges. Passing
     `--chain-tcp-dead` (or enabling it in the TUI) forwards Stage 0 L4 TCP-dead
     endpoints directly into `Stage 3a: Chain URL` (without a SOCKS5 TCP
     pre-check, as `sing-box` and `Xray` return optimistic `SOCKS5 REP=0`) to
     rescue VPS nodes blocked by TSPU at the IP/subnet level (note: increases
     Stage 3a runtime on large pools).
   - `ChainBridge` launches a single in-memory `sing-box` `urltest` group over
     up to 5 verified direct non-WireGuard proxies (`--chain-top 5`) or an
     explicit proxy (`--chain-proxy <index|host:port|name>`). Auto-selection
     excludes `STATE_DEGRADED` and `AGY-BLOCK` nodes whenever `ACTIVE` nodes
     exist, ranks `ACTIVE` `AGY-OK`, reliability score, and latency above
     `public` visibility (tie-breaker only), and falls back to an `ACTIVE`
     `Xray` `AGY-OK` hop if no `ACTIVE` `sing-box` `AGY-OK` hop is available. If
     the bridge fails to start or no entry hop is available, `dpi_candidates` are
     protected from being cached as `DEAD`.
   - `VLESS` links with `security=reality` or `type=xhttp` are routed to `Xray`,
     while `VLESS + TLS` stays on `sing-box`.
   - Stage 3a verifies `gstatic.com/generate_204`, `>= 64 KB` payload transfer,
     and `gemini.google.com` / API checks (`proxy-alive-chain.txt`, and
     `proxy-ok-chain.txt` directly in `tokenless` or `api-key` mode) with
     scaled double-hop
     timeouts (`preflight >= 2x / 12 s`, `payload >= 2x / 12 s`,
     `geo_precheck >= 2.5x / 20 s`) via batch multi-inbound sandboxes and
     endpoint representative filtering; under `--stage2-mode agy`, Stage 3b
     verifies Gemini API (`proxy-ok-chain.txt`).
   - Rescued servers are exported to `proxy-ok-chain.txt` /
     `proxy-alive-chain.txt` (`via_chain=True`); if a previously chained server
     later passes Stage 1 directly, its `via_chain` flag is automatically
     cleared in cache.

10. **WireGuard / AmneziaWG (AWG 3.1), Local `conf/` Folder, WARP Generator
    (`--gen-warp`, `--auto-warp`), and Cross-Platform Engines**:
    - Local `.conf` files in `conf/` (override via `--conf-dir` or
      `PROXY_PROBE_CONF_DIR`; `conf/*.conf` is gitignored) are automatically
      loaded as virtual group `-1` (`Локальные .conf`), supporting standard
      WireGuard and AmneziaWG 1.0--3.1 parameters.
    - `--gen-warp` (`--warp-count`, `--warp-no-awg`, `--warp-agy`) registers a
      free Cloudflare WARP device, picks at most **1 port per unique IP per
      run** (a conservative heuristic: the `2026-12-11` review of
      [`DanielLavrushin/tspu-docs`](https://github.com/DanielLavrushin/tspu-docs),
      commit `14df465899d48e0e0a0fd4f792b8a278b8102f2a`, describes a
      per-destination-network volume counter and UDP freezing since
      `10–12 Nov 2026`, and does not support the earlier L3
      `(src_ip, dst_ip, ip_proto)` hashing / 40–600s timers rationale), probes
      candidate endpoints in isolated single-endpoint `sing-box` processes
      (including `>= 64 KB` payload verification), and accumulates verified
      profiles into `warp-awg.txt`. Passing `--auto-warp` (`--warp-min 5`,
      `--warp-batch 12`, `--warp-workers 1`, `--warp-awg-file`) integrates
      `warp-awg.txt` into the shared pipeline, refills endpoints automatically
      when live WARP nodes fall below `--warp-min`, and exports them to
      `proxy-ok-direct.txt` / `proxy-alive-direct.txt`.
    - **Cross-platform & AmneziaWG fork support**: `ensure_binaries` detects
      OS/architecture (`windows`/`linux`/`darwin`, `amd64`/`arm64`,
      `.zip`/`.tar.gz`). Upstream `SagerNet/sing-box` rejects `amnezia_wg`
      fields; probing AWG 3.1 profiles requires a `bin/sing-box`
      (`bin/sing-box.exe` on Windows) built from `throneproj/sing-box` with
      `"singbox_fork": "throneproj"` in `bin/current.json` (which prevents
      `ensure_binaries` from overwriting it when `force=False`).

--------------------------------------------------------------------------------

## Connecting Output Lists as Subscriptions in Throne

### Option A: Local File Subscription (Same PC)

Instead of manual one-time imports, the generated `.txt` lists can be linked as
auto-updating local subscriptions (without setting up a local web server):

1. In Throne: **Groups** -> **Add Group**.
2. Configure settings:
   - **Name**: `PROXY-OK-DIRECT` (or `PROXY-OK-CHAIN`)
   - **Type**: `Subscription`
   - **Subscription URL**:
     `file:///C:/path/to/proxy-probe/data/private/proxy-ok-direct.txt` *(or
     `data/public/proxy-ok-direct.txt`; replace with your system's absolute path
     and keep three slashes `file:///` before the drive letter on Windows)*.
3. Clicking **Update** prompts Throne to read the local file via Qt's file
   engine (`QNetworkReplyFileImpl`) and automatically synchronize profiles
   (pruning invalid nodes and adding working ones).

### Option B: Remote Delivery via GitHub Secret Gist (Zero-Server Remote Sync)

To deliver verified proxies to mobile devices, laptops, or remote PCs without
running web servers:

1. **Create a Secret Gist (once)**:
   ```bash
   gh gist create proxy-ok.txt --desc "Throne Proxy Pool"
   ```
   *(GitHub CLI creates an unlisted Secret Gist with a 128-bit hash ID, e.g.
   `5b0e0062eb8e9654adad7bb1d81cc75f`).*

2. **Configure auto-sync**: Set `PROXY_PROBE_GIST_PRIVATE_ID=<PRIV_ID>` and/or
   `PROXY_PROBE_GIST_PUBLIC_ID=<PUB_ID>` in `.env` (or pass `--gist-private` /
   `--gist-public`). Every `pxp` run will automatically push all four split
   files (`proxy-ok-direct.txt`, `proxy-ok-chain.txt`, `proxy-alive-direct.txt`,
   `proxy-alive-chain.txt`) together with an auto-generated `README.md`
   (profile counts, permanent `raw/` URLs without commit SHA, and hybrid QR
   codes: local Unicode QR via `segno` for `private` Gists and PNG via
   `api.qrserver.com` for `public` Gists) in a single `PATCH` request per scope
   (masking secret Gist IDs in terminal output; pass `--gist-prune-legacy` once
   to delete old `proxy-ok.txt` and `proxy-alive.txt`). Pass `--no-gist` to
   disable Gist sync completely, even if `--gist-*` flags or
   `PROXY_PROBE_GIST_*_ID` are set in the arguments, environment or `.env`
   (local `data/` files are still written as usual).

3. **In Throne on any device**:
   - **Gemini OK (Direct)**:
     `https://gist.githubusercontent.com/<username>/<gist_id>/raw/proxy-ok-direct.txt`
   - **Gemini OK (Chain)**:
     `https://gist.githubusercontent.com/<username>/<gist_id>/raw/proxy-ok-chain.txt`
   - **All Alive (Direct)**:
     `https://gist.githubusercontent.com/<username>/<gist_id>/raw/proxy-alive-direct.txt`
   - **All Alive (Chain)**:
     `https://gist.githubusercontent.com/<username>/<gist_id>/raw/proxy-alive-chain.txt`
   - **Update Interval**: e.g., 30 or 60 minutes.
   - GitHub Fastly CDN caches these dynamic permalinks for 5 minutes
     (`max-age=300`), ensuring all devices receive the latest verified proxies
     automatically.

--------------------------------------------------------------------------------

## Roadmap (TODO)

- [ ] **Multi-target validation**: Pluggable probe modules for diverse tools and
  services.
- [ ] **Server badging on export**: Prefixing profile names with working target
  badges (e.g. `[AGY|GH] 🇩🇪 Germany`).
- [x] **Autonomous standalone mode & pool rotation**: Standalone
  `subscriptions.json`, `--include-pool`, `--auto-warp`, and Chrome uTLS
  `--stage2-mode tokenless` (cross-platform `linux/arm64` support without
  Throne UI or `agy`).
- [ ] **Extended client adapters**: Direct import/export for v2rayN, Clash Verge
  Rev / Mihomo, Nekoray, and raw sing-box configs.
- [ ] **Graphical User Interface (GUI)**: Desktop/web UI for visual pool
  management, target selection, and one-click testing.

--------------------------------------------------------------------------------

## License

This project is licensed under the [MIT License](LICENSE).
