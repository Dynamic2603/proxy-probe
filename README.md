# proxy-probe (`pxp`)

**English** | [Русский](README.ru.md)

---

Multi-stage proxy testing, selection, and Proxy Chaining pipeline for Antigravity (`agy`) and Google Gemini API:
Refreshes subscriptions via URL and local Throne database, filters unreachable sockets via a fast L4 TCP prefilter (Stage 0), verifies tunnel liveness via `http://www.gstatic.com/generate_204` inside in-memory `sing-box` / `Xray` sandboxes and exports all working proxies to `proxy-alive.txt` (Stage 1), tests alive nodes against Google Gemini API (`AGY-OK` vs `AGY-BLOCK`) and exports verified nodes to `proxy-ok.txt` (Stage 2), re-tests failed (`DEAD`) nodes through an auto-selected `urltest` proxy chain bridge to bypass ISP IP/DPI blocks (Stage 3), and generates analytical reports (`report.md`).

---

## Requirements

- **Python**: 3.11+ (fully tested on Python 3.11–3.14).
- **Package manager**: [uv](https://docs.astral.sh/uv/) (recommended).


## Usage

- **Unified interactive launcher (`run.cmd` / `uv run pxp`)**: Sets UTF-8 encoding (`chcp 65001`) and opens the interactive TUI menu in a persistent session loop:
  1. Probe and update proxy pool (`Stage 0 Direct TCP -> Stage 1 URL Liveness -> Stage 2 Direct AGY -> Stage 3 Chain Retry`).
  2. Prune dead (`DEAD`) entries from `results.json` (`uv run pxp --clear-dead`).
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

# Force recheck only dead servers, keeping cached AGY-OK and AGY-BLOCK
uv run pxp --refresh-dead

# Force recheck all servers bypassing cache
uv run pxp --refresh-cache

# Automatically publish verified proxies to a GitHub Secret Gist
uv run pxp --gist <GIST_ID>
```

---

## Configuration via `.env`

Copy `.env.example` to `.env` to configure persistent environment variables:
```bash
copy .env.example .env
```
Supported variables:
- `PROXY_PROBE_GIST_ID`: GitHub Secret Gist ID for automatic remote subscription delivery.
- `GITHUB_TOKEN`: GitHub Personal Access Token (optional; defaults to `gh auth token` from GitHub CLI).
- `AGY_BIN`: Path to `agy.exe`.
- `AGY_MODEL`: Specific Gemini model preference (e.g. `gemini-2.5-flash-lite`).
- `THRONE_DIR`: Custom path to Throne data directory.
- `PROXY_PROBE_BIN_DIR`: Custom binary directory for engine caches.

---

## Caveats and Constraints

1. **Terms of Service**: No direct API calls using extracted OAuth tokens — probing uses the authentic `agy.exe` executable with your real signed-in account.
2. **Throne TUN (VPN) Mode Interference**: System proxy environment variables (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`) are automatically stripped before spawning child `sing-box` and `Xray` processes, but an active virtual network adapter (**TUN mode**) in Throne or another VPN client intercepts traffic at the OS routing layer — causing probes to exit through the parent tunnel rather than the tested proxy node. Disable TUN mode before running a batch.
3. **Transient AGY-OK**: Egress IP reputation on Gemini API can fluctuate over time.
4. **`agy models` is not a probe**: Banned egress IPs still allow listing models; the geo-gate only triggers on actual inference / print operations.
5. **`agyp` wrapper**: Optional helper script to run `agy` through a local proxy port (e.g., Throne on port 2080).
   Place on your PATH:
   ```bat
   @echo off
   set HTTP_PROXY=http://127.0.0.1:2080
   set HTTPS_PROXY=http://127.0.0.1:2080
   set ALL_PROXY=http://127.0.0.1:2080
   set NO_PROXY=
   agy.exe %*
   ```
6. **Results Cache, Reliability Scoring, Grace Period, and Network Outage Guard**:
   - Entries in `results.json` are keyed by `Server.cache_key` (`{host}:{port}:{engine}:{sha256(config_identity)[:8]}`), so distinct configurations and uTLS fingerprints sharing the same `host:port` (e.g. behind a CDN) are cached without collisions. On export to `proxy-ok.txt`, profiles are deduplicated by `endpoint_identity`, retaining the highest-ranked profile per `Server.export_rank`.
   - **Reliability Scoring ($0..100$)**: nodes receive a base score of 70 on first success, up to +20 bonus for consecutive successes, and latency penalties. Canonical tags include badges: `[95⭐]` for stable (`score >= 90`), `[70]` for active, and `[40⚠️]` for nodes on probation.
   - **Strict Alive-Only Dual Export (`proxy-alive.txt` and `proxy-ok.txt`) and Mandatory Security Filtering**: `proxy-alive.txt` exports all nodes with a verified live tunnel (`AGY-OK`, `ALIVE`, `AGY-BLOCK`), while `proxy-ok.txt` strictly exports verified `AGY-OK` nodes. Insecure configurations (plaintext/raw traffic, `allowInsecure` TLS without pinning, legacy Shadowsocks stream ciphers) are unconditionally filtered across subscription ingestion, cache loading (`results.json`), and export. Servers that fail (`DEAD`) in the current run are never exported to subscriptions, while their `ok_count` history is retained in `results.json` (up to 3 consecutive failures) to restore their score bonus when they recover.
   - **Accumulating Pool Pattern**: keeping the local or Gist `PROXY-OK` (`agy-ok`) subscription group selected in Throne allows `pxp` to accumulate and re-verify working configurations across runs even after upstream public subscriptions rotate or remove them.
   - **Local Network Outage Guard**: if at least 5 servers are probed in a run and 100% return `DEAD`, `consecutive_fails` penalties are suppressed for previously working cache entries.
   - **Fast Pruning (`--clear-dead`)**: removes all `DEAD` entries from `results.json` while preserving `AGY-OK`, `ALIVE`, and `AGY-BLOCK`.
   - TTL per status: OK — 3 days, ALIVE — 3 days, BLOCK — 7 days, DEAD — 1 day (`--ttl-ok`, `--ttl-alive`, `--ttl-blocked`, `--ttl-dead`; 0 = never expires).

7. **Quota Exhaustion Protection (`Individual quota reached`) and Batch Multi-Inbound Probing**:
   - Automatically detects and caches (for 24h in `results.json`) the lightest available Flash or Hydrogen model (`flash.*low` -> `flash.*medium` -> `flash` -> `hydrogen.*low` -> `hydrogen.*medium` -> `hydrogen`) via `detect_best_agy_model` (configurable via `--agy-model` or `AGY_MODEL` env).
   - **Batch Multi-Inbound Sandbox (`run_liveness_batch`) and Egress IP Deduplication**: Stage 1 and Stage 3 pre-validate outbound configs (`validate_outbound_config`), group profiles into batches of up to 64 outbounds inside a single in-memory `sing-box` / `Xray` process with early `geo_precheck`, and apply Host-Representative filtering (`(server, server_port)`), while Stage 2 and Stage 3b deduplicate `agy.exe` probes by unique egress IP (`ip_out`, `--agy-concurrency 4`).
   - Stage 0 L4 TCP prefilter runs across 200 threads (`--tcp-concurrency 200`), filtering dead TCP sockets before spawning engines (UDP protocols `hysteria2`/`tuic`/`wireguard` pass directly to Stage 1).
   - Online subscriptions are fetched in parallel (`fetch_subscriptions_batch`), and `results.json` is serialized compactly (`separators=(',', ':')`).
   - Fail-fast `QuotaCircuitBreaker`: when an account quota exhaustion error is encountered, subsequent `agy` invocations are immediately skipped while verified tunnels retain `ALIVE` status and are saved to `proxy-alive.txt`.

8. **Zero-Quota Geo Precheck and Web Capability (`--check-web`)**:
   - Before spawning `agy` in Stage 2, a lightweight unauthenticated HTTP precheck is sent through the tunnel to `aistudio.google.com` (150–250ms).
   - If Google Edge already returns `403 Forbidden` or `User location is not supported`, the node is immediately classified as `AGY-BLOCK` without consuming account quota or the `agy` semaphore; nodes passing precheck proceed to full `agy` verification.
   - Control flags: `--no-geo-precheck`, `--geo-precheck-timeout` (default 2.5s).
   - `--check-web`: probes `gemini.google.com` to detect interactive Google CAPTCHA challenges (`google.com/sorry`), adding an informational `[captcha]` badge without disqualifying `AGY-OK` API capability.

9. **Proxy Chaining Retry (Stage 3 Chain Bridge)**:
   - Servers whose TCP port is open (passed Stage 0) but whose tunnel handshake is dropped by DPI in Stage 1 (`preflight:`) are automatically re-tested in Stage 3 (`--chain`, disable via `--no-chain`) without requiring kernel drivers or Administrator privileges.
   - `ChainBridge` launches a single in-memory `sing-box` instance with a native `urltest` group over the top-5 fastest freshly verified direct proxies (`--chain-top 5`, or explicit selection via `--chain-proxy <index|host:port|name>`).
   - Stage 3a verifies `gstatic.com/generate_204` (`proxy-alive.txt`) using batch multi-inbound sandboxes and endpoint representative filtering through the bridge, and Stage 3b verifies Gemini API (`proxy-ok.txt`).
   - Rescued servers receive the `[chain]` badge in their canonical tag; if a previously chained server later passes Stage 1 directly, its `via_chain` flag is automatically cleared in cache.

---

## Connecting `proxy-ok.txt` as a Subscription in Throne

### Option A: Local File Subscription (Same PC)
Instead of manual one-time imports, `proxy-ok.txt` can be linked as an auto-updating local subscription (without setting up a local web server):

1. In Throne: **Groups** -> **Add Group**.
2. Configure settings:
   - **Name**: `PROXY-OK`
   - **Type**: `Subscription`
   - **Subscription URL**: `file:///C:/path/to/proxy-probe/proxy-ok.txt` *(replace with your system's absolute path; note the three slashes `file:///` before drive letter on Windows)*.
3. Clicking **Update** prompts Throne to read the local file via Qt's file engine (`QNetworkReplyFileImpl`) and automatically synchronize profiles (pruning invalid nodes and adding working ones).

### Option B: Remote Delivery via GitHub Secret Gist (Zero-Server Remote Sync)
To deliver verified proxies to mobile devices, laptops, or remote PCs without running web servers:

1. **Create a Secret Gist (once)**:
   ```bash
   gh gist create proxy-ok.txt --desc "Throne Proxy Pool"
   ```
   *(GitHub CLI creates an unlisted Secret Gist with a 128-bit hash ID, e.g. `5b0e0062eb8e9654adad7bb1d81cc75f`).*
2. **Configure auto-sync**:
   Set `PROXY_PROBE_GIST_ID=<GIST_ID>` in `.env` (or pass `--gist <GIST_ID>`).
   Every `pxp` run will automatically push both `proxy-ok.txt` and `proxy-alive.txt` to the Gist (masking the secret Gist ID in terminal output).
3. **In Throne on any device**:
   - **Subscription URL (Gemini OK)**: `https://gist.githubusercontent.com/<username>/<gist_id>/raw/proxy-ok.txt`
   - **Subscription URL (All Alive)**: `https://gist.githubusercontent.com/<username>/<gist_id>/raw/proxy-alive.txt`
   - **Update Interval**: e.g., 30 or 60 minutes.
   - GitHub Fastly CDN caches this dynamic permalink for 5 minutes (`max-age=300`), ensuring all devices receive the latest verified proxies automatically.

---

## Roadmap (TODO)

- [ ] **Multi-target validation**: Pluggable probe modules for diverse tools and services.
- [ ] **Server badging on export**: Prefixing profile names with working target badges (e.g. `[AGY|GH] 🇩🇪 Germany`).
- [ ] **Autonomous local database**: Managing and rotating proxy pools independently of any specific client UI.
- [ ] **Extended client adapters**: Direct import/export for v2rayN, Clash Verge Rev / Mihomo, Nekoray, and raw sing-box configs.
- [ ] **Graphical User Interface (GUI)**: Desktop/web UI for visual pool management, target selection, and one-click testing.

---

## License

This project is licensed under the [MIT License](LICENSE).
