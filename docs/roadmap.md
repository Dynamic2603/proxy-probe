# Roadmap and Engineering Notes (`proxy-probe`)

## ThroneCore as verification engine (AWG 3.1 / WireGuard)

- **Option A (blocked):** Driving `ThroneCore.exe` over Named Pipe + Protobuf is blocked by `parentcheck` (`CheckParentProcess`) requiring parent `Throne.exe`.
- **Option C (completed):** Custom `bin/sing-box` (`1.15.0-alpha.13-throne`, Go `1.27.4`) built from `throneproj/sing-box` with `"singbox_fork": "throneproj"` marker in `bin/current.json`, `endpoints[]` support for `wireguard` + `amnezia_wg`, `ConfigParts` hashing, cross-platform engine downloads, `tokenless`/`api-key` Stage 2, split 4-file export and `prune_expired_dead()`.
- **Rejected (Option B):** `Throne --headless` + `Throne-api :9095` conflicts with the user's running `Throne`.

## Headless Linux Server Mode & Stage 2 Optimization

- Verify `--stage2-mode agy` on RAM-constrained headless Linux (`dbus-user-session`, peak RSS with `--agy-concurrency 1`).
- Investigate lightweight non-inference Antigravity gateway calls (`fetchAvailableModels` / `loadCodeAssist`) against reference `agy -p`.
- Bound cumulative `--include-pool` growth by re-probing only former `AGY-OK` entries or capping by `score`.

## Codebase, Tests & Context Category Reduction

- Remove obsolete unused helpers (`write_import_file` in `reporter.py`, legacy single `run_probe`/`web_probe`) and clean `__init__.py` re-exports.
- Unify sandbox subprocess lifecycle across `prober_sandbox.py`, `prober_liveness.py`, and `chain.py`.
- Prune redundant test fixtures into concise parameterized invariant tests.
- Split monolithic `proxy-probe/core` category in `project.json` into smaller subcategories (`core/models/parsers` vs `prober/WARP` vs `CLI/TUI`).
- Evaluate optional external Go prefilter (`xray-knife`) for multi-10-MB raw lists.

## `tspu-docs` Review (14df465, 2026-12-11)

- Re-evaluate `pick_warp_endpoints` (`warp.py`, `warp_api.py`): multi-port-per-IP benefit remains unverified until a live pass succeeds.
- Observe TTL/retry cadence for reversible IP blocks (`--ttl-dead 172800`) over multiple days.

## Planned Features (from README)

- Pluggable multi-target validation modules.
- Working-target badges in exported profile names.
- Import/export adapters for v2rayN, Clash Verge Rev / Mihomo, Nekoray, plain sing-box.
- Desktop/web GUI for pool inspection and one-click probing.
