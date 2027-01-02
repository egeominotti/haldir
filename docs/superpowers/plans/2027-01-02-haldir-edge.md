# Haldir Edge (`@haldir/edge`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `@haldir/edge` — a zero-dependency Web Standard TypeScript Edge middleware powered by Haldir's TLA+/Kani-verified `haldir-core` compiled to WebAssembly, with zero changes to any existing Haldir server crate.

**Architecture:** All Edge orchestration lives in a new pure Safe Rust workspace member `crates/haldir-edge-core` (`unsafe_code = "forbid"`, depends only inward on `haldir-core`). A minimal ~80-line excluded leaf crate `crates/haldir-wasm` bridges `haldir-edge-core` via `wasm-bindgen` to `wasm32-unknown-unknown`, and `packages/haldir-edge` wraps the compiled `.wasm` with Web Standard `Request`/`Response` handlers, pluggable `BanStore`s (in-memory LRU, Cloudflare KV/DO, and Haldir EDL sync), and thin framework adapters (Cloudflare Workers, Next.js/Vercel Edge, Bun, Node).

**Tech Stack:** Rust 2024 (`haldir-core`, `serde`, `serde_json`, `ipnet`, `blake3`), `wasm-bindgen` (`wasm32-unknown-unknown`, `--target web`), TypeScript (ESM, zero runtime dependencies, built-in `node:test` + `node:http` / `Bun.serve`).

**Spec:** `docs/superpowers/specs/2027-01-02-haldir-edge-design.md`

## Global Constraints

- Zero modifications to existing server crates (`haldir-core`, `haldir-http`, `haldir-enforce`, `haldir-storage`, `haldir-ssh`, `haldir-decoy`, `haldir-cli`, `haldir-ebpf`, `haldir-tetragon`).
- Every Rust source file under `crates/**/src/` must be `<= 300` lines.
- Root workspace keeps `unsafe_code = "forbid"`; every crate entrypoint (`crates/*/src/lib.rs`) includes `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]`.
- `crates/haldir-wasm` lives in root `Cargo.toml` `exclude`, contains zero hand-written `unsafe`, and is built via `scripts/build-wasm.sh` so native `cargo test --workspace` needs no `wasm32` toolchain.
- Zero mock crates (`mockall`, `mockito`, `wiremock`) and zero npm runtime or mock-framework dependencies; all tests use real code, real compiled `.wasm`, and real loopback HTTP servers.
- Zero `ring` dependencies/features in any `Cargo.toml`; `SafeDeceptionPayload(` remains exclusively in `crates/haldir-core/src/tarpit/sanitizer.rs`.
- Default in-isolate guard capacity cap is `4,096` tracked IPs (`max 65,536`); fail-closed on invalid config, fail-open on runtime `BanStore` or WASM parse faults.
- `./scripts/check-agent-invariants.sh` must pass `8/8` after every task.

## Review Focus

- **IPv4-mapped IPv6 allowlist bypass (`::ffff:198.51.100.5`):** Edge allowlist checks must canonicalize mapped addresses before matching `allowlist_cidrs`, preventing both false bans and bypasses (pinned in Task 1).
- **Untrusted `X-Forwarded-For` IP spoofing in `@haldir/edge`:** If `clientIpHeader` is not explicitly configured or missing, the middleware must never blindly accept arbitrary client-supplied `X-Forwarded-For` headers (pinned in Task 4).
- **Oversized or binary upstream bodies crashing WASM DLP scan:** Upstream responses larger than `dlpMaxScanBytes` (`65,536` default) or with binary MIME types (`image/*`, `application/octet-stream`, `font/*`) must bypass WASM memory copy cleanly without buffering unbounded bodies (pinned in Task 2 & Task 4).
- **Malformed/invalid JSON or null-byte URI (`/%00/`):** Null bytes in URIs must fail with `400 Bad Request` before forwarding, while malformed JSON across the WASM boundary must fail open without panicking (pinned in Task 1 & Task 3).
- **`BanStore` outage / EDL fetch failure:** If Cloudflare KV/DO or `EdlSyncBanStore` throws or times out, `@haldir/edge` must fail open for non-blocked requests, invoke `onError`, and keep serving the last good EDL snapshot (pinned in Task 4).

---

### Task 1: `crates/haldir-edge-core` — Config, Allowlist, Canary, WP Decoy, Exploit Traps & WAF Inspection

**Files:**
- Modify: `Cargo.toml` (add `"crates/haldir-edge-core"` to workspace `members`)
- Create: `crates/haldir-edge-core/Cargo.toml`
- Create: `crates/haldir-edge-core/src/lib.rs`
- Create: `crates/haldir-edge-core/src/config.rs`
- Create: `crates/haldir-edge-core/src/inspect.rs`
- Create: `crates/haldir-edge-core/src/wp_decoy.rs`
- Test: `crates/haldir-edge-core/tests/edge_inspect_real.rs`

**Interfaces:**
- Consumes: `haldir_core::{CanaryEngine, KeyRing, Company, ReaderKeys, Story, WafConfig, WafRequestView, AdaptiveRateGuard, ScriptProbeGuard, LoginAttemptGuard, canonical_ip, normalize_path_cow, detect_exploit_with_source, inspect_request_checked, render_exploit_decoy, decoys::{WpUsersTarget, render_wp_users, rest_headers, rest_single_headers}}`
- Produces:
  - `pub struct EdgeConfig` (serde JSON deserializable, fail-closed `validate()`)
  - `pub struct EdgeRequest` (`client_ip: String`, `method: String`, `uri: String`, `headers: Vec<(String, String)>`, `body: Option<String>`, `already_banned: Option<String>`)
  - `pub struct EdgeInspectOutput` (`decision: EdgeDecision`, `status: u16`, `headers: Vec<(String, String)>`, `body: Option<String>`, `reason: String`, `ban_action: Option<EdgeBanAction>`, `behavior_kv_line: Option<String>`)
  - `pub struct EdgeEngine` with `pub fn new(config_json: &str) -> Result<Self, EdgeError>` and `pub fn inspect_json(&mut self, req_json: &str, now_ms: u64) -> String`

- [ ] **Step 1: Write failing Zero-Mock tests in `crates/haldir-edge-core/tests/edge_inspect_real.rs`**

Cover:
1. `rejects_invalid_hex_secrets_and_out_of_range_caps` (fail-closed `EdgeEngine::new` on bad secret hex or `max_tracked_ips = 0` / `> 65_536`).
2. `allowlist_canonicalizes_ipv4_mapped_ipv6_and_never_bans` (`::ffff:198.51.100.5` hitting `/.env` and SQLi returns `decision == "allow"` with `ban_action == None`).
3. `null_byte_uri_returns_400_and_malformed_json_fails_open` (`/%00/admin` -> `status == 400`, `decision == "bad_request"`; `"{bad"` -> `decision == "allow"`, `reason == "invalid_input_fail_open"`).
4. `detects_canary_exploit_trap_wp_users_subpaths_and_waf` (`/.env` -> `tarpit` + decoy body + `ban_action`; `/wp-json/wp/v2/users`, `/wp-json/wp/v2/users/{id}`, `/wp-json/wp/v2/users/me` (`401`), `/wp-sitemap-users-1.xml` (`404`, no ban); `?id=1' UNION SELECT 1,2--` -> `tarpit` + `ban_action`; clean `/` -> `allow` + stealth `link` and `x-request-id` headers).

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p haldir-edge-core --test edge_inspect_real`
Expected: FAIL (crate/types not yet defined).

- [ ] **Step 3: Implement `crates/haldir-edge-core` (`Cargo.toml`, `lib.rs`, `config.rs`, `inspect.rs`, `wp_decoy.rs`)**

Keep every file `<= 300` lines, inherit `[lints] workspace = true` (`unsafe_code = "forbid"`), include `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]`, and enforce the exact inspection precedence: null-byte `400` -> `already_banned` (`drop`/`tarpit`) -> allowlist -> canary scan -> `wp_users_decoy` -> exploit trap -> zero-rule WAF + bounded guards (`AdaptiveRateGuard::with_max_tracked_ips`, `ScriptProbeGuard::with_max_tracked_ips`, `LoginAttemptGuard::with_max_tracked_ips`) -> clean allow + stealth bait headers.

- [ ] **Step 4: Run tests and invariants to verify PASS**

Run: `./scripts/check-agent-invariants.sh && cargo clippy -p haldir-edge-core --all-targets -- -D warnings && cargo test -p haldir-edge-core`
Expected: `8/8` invariants PASS, 0 clippy warnings, all tests PASS.

- [ ] **Step 5: Commit Task 1**

```bash
git add Cargo.toml Cargo.lock crates/haldir-edge-core
git commit -m "feat(edge): add pure safe haldir-edge-core inspection engine"
```

---

### Task 2: `crates/haldir-edge-core` — Tarpit/Sink Rendering, Response DLP & Behavior KV v1

**Files:**
- Create: `crates/haldir-edge-core/src/tarpit.rs`
- Create: `crates/haldir-edge-core/src/dlp.rs`
- Create: `crates/haldir-edge-core/src/behavior.rs`
- Modify: `crates/haldir-edge-core/src/lib.rs`
- Modify: `crates/haldir-edge-core/src/inspect.rs`
- Test: `crates/haldir-edge-core/tests/edge_tarpit_dlp_kv_real.rs`

**Interfaces:**
- Consumes: `EdgeEngine` from Task 1 + `haldir_core::{CognitiveTarpit, evaluate_tarpit_sink, inspect_response_leak, is_binary_mime, BehaviorSessionTracker, encode_behavior_kv_line, parse_behavior_kv_line}`
- Produces:
  - `EdgeEngine::render_tarpit_json(&mut self, req_json: &str, now_ms: u64) -> String` (`EdgeHttpResponse` JSON)
  - `EdgeEngine::scan_response_dlp(&self, content_type: &str, body: &[u8]) -> Option<String>` (JSON `{ kind, mode, block }` or `None`)
  - Populated `behavior_kv_line` in `EdgeInspectOutput` when `config.behavior_kv_enabled = true` (v1 KV format parseable losslessly by `haldir_core::parse_behavior_kv_line`).

- [ ] **Step 1: Write failing Zero-Mock tests in `crates/haldir-edge-core/tests/edge_tarpit_dlp_kv_real.rs`**

Cover:
1. `render_tarpit_serves_decoys_adaptive_sink_and_passes_passive_sanitizer` (trapped client hitting `/.git/index` gets binary `DIRC` decoy; `/wp-json/wp/v2/users/me` gets `401`; `/` gets adaptive sink/maze response passing `PassiveOnlySanitizer::sanitize`).
2. `response_dlp_detects_secret_leaks_and_skips_binary_and_oversized_bodies` (`text/plain` containing `root:x:0:0:root:/root:/bin/bash` returns `Some(...)`; `image/png` with same bytes returns `None`; body > `dlp_max_scan_bytes` truncates/skips safely without panic).
3. `behavior_kv_line_roundtrips_with_haldir_core_parser_and_tracks_seq_dt_prx` (two requests from the same IP produce `seq=1` then `seq=2`, exact `dt`, linked `prx`, zero raw IP leakage, `parse_behavior_kv_line` succeeds).

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p haldir-edge-core --test edge_tarpit_dlp_kv_real`
Expected: FAIL (methods not implemented).

- [ ] **Step 3: Implement `tarpit.rs`, `dlp.rs`, `behavior.rs` and wire into `lib.rs` / `inspect.rs`**

Keep every file `<= 300` lines; ensure all rendered tarpit/decoy outputs come strictly from `haldir-core`'s `SafeDeceptionPayload` APIs.

- [ ] **Step 4: Run tests and invariants to verify PASS**

Run: `./scripts/check-agent-invariants.sh && cargo clippy -p haldir-edge-core --all-targets -- -D warnings && cargo test -p haldir-edge-core`
Expected: `8/8` invariants PASS, 0 clippy warnings, all tests PASS.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/haldir-edge-core
git commit -m "feat(edge): add tarpit sink rendering, response DLP, and v1 behavior KV to haldir-edge-core"
```

---

### Task 3: `crates/haldir-wasm` & `scripts/build-wasm.sh` — Excluded WASM Bridge

**Files:**
- Modify: `Cargo.toml` (add `"crates/haldir-wasm"` to workspace `exclude`)
- Create: `crates/haldir-wasm/Cargo.toml`
- Create: `crates/haldir-wasm/src/lib.rs`
- Create: `scripts/build-wasm.sh` (executable)

**Interfaces:**
- Consumes: `haldir_edge_core::EdgeEngine` from Tasks 1–2
- Produces:
  - `#[wasm_bindgen] pub struct HaldirWasmEngine` with `new(config_json: &str) -> Result<Self, JsValue>`, `inspect_request(&mut self, req_json: &str, now_ms: f64) -> String`, `render_tarpit(&mut self, req_json: &str, now_ms: f64) -> String`, `scan_response_dlp(&self, content_type: &str, body: &[u8]) -> Option<String>`.
  - `scripts/build-wasm.sh` emitting `packages/haldir-edge/wasm/haldir_wasm.js`, `haldir_wasm.d.ts`, `haldir_wasm_bg.wasm`.

- [ ] **Step 1: Ensure `wasm32-unknown-unknown` target & `wasm-bindgen-cli` are installed**

Run: `rustup target add wasm32-unknown-unknown && (command -v wasm-bindgen || cargo install --locked wasm-bindgen-cli)`
Expected: `wasm32-unknown-unknown` listed in `rustup target list --installed` and `wasm-bindgen --version` succeeds.

- [ ] **Step 2: Create `crates/haldir-wasm/Cargo.toml`, `crates/haldir-wasm/src/lib.rs`, and `scripts/build-wasm.sh`**

Configure `[lib] crate-type = ["cdylib"]`, release size profile (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`), zero hand-written `unsafe`, and `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]`. Keep `src/lib.rs` `<= 100` lines.

- [ ] **Step 3: Build `.wasm` artifact and verify exports + invariants**

Run: `./scripts/build-wasm.sh && ./scripts/check-agent-invariants.sh && bash -n scripts/build-wasm.sh`
Expected: `packages/haldir-edge/wasm/haldir_wasm_bg.wasm` generated cleanly (`< 1.5 MiB`), `8/8` agent invariants PASS.

- [ ] **Step 4: Commit Task 3**

```bash
git add Cargo.toml crates/haldir-wasm scripts/build-wasm.sh
git commit -m "feat(wasm): add minimal wasm-bindgen bridge and build script for haldir-edge-core"
```

---

### Task 4: `packages/haldir-edge` (`@haldir/edge`) — Web Standard TS Middleware, Pluggable `BanStore` & Zero-Mock E2E Tests

**Files:**
- Create: `packages/haldir-edge/package.json`
- Create: `packages/haldir-edge/tsconfig.json`
- Create: `packages/haldir-edge/src/types.ts`
- Create: `packages/haldir-edge/src/ban-store.ts`
- Create: `packages/haldir-edge/src/index.ts`
- Create: `packages/haldir-edge/src/adapters.ts`
- Test: `packages/haldir-edge/test/edge_real.test.mjs`

**Interfaces:**
- Consumes: `packages/haldir-edge/wasm/haldir_wasm.js` + `haldir_wasm_bg.wasm` from Task 3
- Produces:
  - `createHaldirEdge(options: HaldirEdgeOptions): Promise<HaldirEdgeInstance>` (`handle(request, upstream, ctx?)`)
  - `MemoryBanStore` (bounded LRU), `EdlSyncBanStore` (real HTTP `ETag`/`304` + Bearer sync from `/_haldir/admin/blocklist.txt` with last-good-snapshot resilience), `CloudflareKvBanStore`, `CloudflareDoBanStore`
  - `withCloudflareWorker`, `withNextMiddleware`, `withFetchHandler`, `withNodeMiddleware`

- [ ] **Step 1: Write failing Zero-Mock E2E tests in `packages/haldir-edge/test/edge_real.test.mjs`**

Using `node:test`, `node:assert/strict`, and real `node:http` loopback servers (zero mock frameworks) against the compiled `.wasm`:
1. Clean request proxied to real loopback upstream gets `200`, stealth `link` + `x-request-id` headers, and valid `behaviorKvLine` callback.
2. `/.env` and SQLi trigger tarpit decoy + ban stored in `MemoryBanStore` -> subsequent request to `/` from same IP stays trapped; allowlisted IPv4/mapped-IPv6 never banned.
3. Unconfigured `clientIpHeader` refuses blind `X-Forwarded-For` spoofing; configured `CF-Connecting-IP` resolves client IP cleanly.
4. `wp_users_decoy` returns `200` array on `/wp-json/wp/v2/users`, `200` single object on `/users/{id}`, `401` on `/users/me`, `404` on `/wp-sitemap-users-1.xml`, and JSON array on `/?rest_route=/wp/v2/users`.
5. Upstream leaking `/etc/passwd` triggers Response DLP (`502` empty body in block mode); binary `image/png` upstream response skips DLP cleanly.
6. `EdlSyncBanStore` pulls a real loopback `/_haldir/admin/blocklist.txt` (`200` + `ETag` -> `304`), blocks listed IPs, and **fails open / preserves last-good snapshot** when the EDL server drops offline or throws.
7. Failing `BanStore` throwing an error fails open cleanly and invokes `onError`.

- [ ] **Step 2: Run test to verify it fails**

Run: `node --test packages/haldir-edge/test/edge_real.test.mjs`
Expected: FAIL (module files not yet implemented).

- [ ] **Step 3: Implement `packages/haldir-edge` (`package.json`, `tsconfig.json`, `src/{types,ban-store,index,adapters}.ts`)**

Compile TypeScript cleanly (`npm --prefix packages/haldir-edge run build`) with strict mode (`strict: true`, `noUncheckedIndexedAccess: true`) and zero runtime dependencies.

- [ ] **Step 4: Run full verification (Node + Bun + Rust invariants + workspace tests)**

Run:
```bash
npm --prefix packages/haldir-edge run build && \
node --test packages/haldir-edge/test/edge_real.test.mjs && \
bun test packages/haldir-edge/test/edge_real.test.mjs && \
./scripts/check-agent-invariants.sh && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test -p haldir-edge-core
```
Expected: All Node, Bun, Rust, Clippy, and `8/8` invariant checks PASS.

- [ ] **Step 5: Commit Task 4 & update `ARCHITECTURE.md` / `claude-progress.md`**

```bash
git add packages/haldir-edge ARCHITECTURE.md claude-progress.md docs/superpowers/
git commit -m "feat(edge): add @haldir/edge Web Standard TS runtime, BanStore adapters, and E2E tests"
```
