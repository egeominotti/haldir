# Haldir Edge (`@haldir/edge`) — Design Specification (Slice 1)

**Date:** 2027-01-02
**Status:** Proposed (awaiting approval before implementation plan)
**Scope:** Add a zero-regression WebAssembly + TypeScript Edge runtime (`@haldir/edge`) backed directly by `haldir-core` without modifying any existing Haldir server crate.

---

## 1. Intent & Why

Haldir's native Rust daemon (`haldir`) protects VPS/bare-metal/Kubernetes servers with `forward_auth`, `inline`, eBPF/XDP, Landlock, PQ Mesh, and Tetragon. However, a large fraction of modern web applications run on serverless or managed edge platforms (Cloudflare Workers, Vercel Edge / Next.js Middleware, Deno Deploy, Bun/Node PaaS) where operators cannot install a systemd Rust binary or edit Nginx/Caddy configs.

Because `haldir-core` and `haldir-sentinel-proto` are 100% pure Sans-IO Rust (zero `tokio`, zero `rusqlite`, zero C/FFI, zero `getrandom`), we can compile the exact TLA+/Kani-verified security engine to `wasm32-unknown-unknown` and expose a thin Web Standard TypeScript package (`@haldir/edge`) with **zero security-logic duplication** and **zero alterations to existing server crates**.

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Zero changes to existing Haldir server crates** (`haldir-core`, `haldir-http`, `haldir-enforce`, `haldir-storage`, `haldir-ssh`, `haldir-decoy`, `haldir-cli`, `haldir-ebpf`, `haldir-tetragon`).
- **Strict Clean Architecture (inward DAG):**
  - `packages/haldir-edge` (TS Web Standard adapters & `BanStore`) -> `crates/haldir-wasm` (~80-line `wasm-bindgen` FFI shim) -> `crates/haldir-edge-core` (100% safe pure Rust Edge orchestrator) -> `haldir-core` (pure Sans-IO domain).
- **Full core detection & deception parity at the edge:**
  - Path canonicalization + null-byte `400` guard (`normalize_path_cow`).
  - Allowlist CIDR precedence (`allowlist_cidrs`, IPv4-mapped IPv6 normalized).
  - Canary scanning (stateless route/token/header canaries + stealth bait header minting: `Link`, `X-Request-Id`).
  - Exploit traps (`/.env*`, `/.git/*`, webshells, LFI, SSRF metadata) + passive-sanitized format-faithful decoys (`render_exploit_decoy`).
  - WordPress unauthenticated user-enumeration decoy (`wp_users_decoy`: `/wp-json/wp/v2/users*`, `/?rest_route=/wp/v2/users*`, crawler-safe `404` on `/wp-sitemap-users-*.xml`).
  - Zero-rule syntactic WAF (`inspect_request_checked`: SQLi, XSS, shell, XXE, SSTI, NoSQLi, protocol anomalies) + bounded in-isolate `AdaptiveRateGuard`, `ScriptProbeGuard`, `LoginAttemptGuard`.
  - Adaptive tarpit sink / maze rendering (`evaluate_tarpit_sink`, `CognitiveTarpit`, all outputs strictly through `PassiveOnlySanitizer`).
  - Response DLP scanning (`inspect_response_leak`) on non-binary upstream responses.
  - Compressed Action|Reaction behavioral KV line encoding (`encode_behavior_kv_line`, 1:1 compatible with `haldir-sentinel-train`).
- **Runtime-agnostic Web Standard core** (`Request` / `Response`) with pluggable `BanStore`:
  - `MemoryBanStore` (bounded LRU, default zero-config for Node/Bun/Next.js/Vercel/Workers).
  - `CloudflareKvBanStore` & `CloudflareDoBanStore` (optional Cloudflare Workers state adapters).
  - `EdlSyncBanStore` (periodically pulls `GET /_haldir/admin/blocklist.txt` with `ETag`/`304` + Bearer auth from an existing Haldir server node so server bans propagate to the edge automatically).
- **Fail-open on runtime/store faults, fail-closed on invalid config.**

### Non-Goals
- No eBPF/XDP, Landlock, Tetragon, SSH tarpit, or TCP database decoys in `@haldir/edge` (inherently Linux kernel / raw-socket features belonging to the native `haldir` daemon).
- No JS reimplementation of WAF parsers, canaries, or sanitizer rules (everything delegates to `haldir-core` via WASM).
- No external npm runtime dependencies in `packages/haldir-edge`.

### Anti-Goals
- Never weaken any of the 8 `./scripts/check-agent-invariants.sh` checks (`<= 300` lines/file, `unsafe_code = "forbid"` in workspace, `deny(unwrap_used, expect_used, panic)`, zero mocks, zero `ring`, single `PassiveOnlySanitizer` constructor).
- Never break native `cargo test --workspace` for developers who do not have `wasm32-unknown-unknown` installed.
- Never leak `node_secret` or `canary_secret` into logs, responses, or client bundles.

## 3. Constraints & Invariants

1. **Workspace Safety Isolation:** Root `Cargo.toml` enforces `unsafe_code = "forbid"`. Because `#[wasm_bindgen]` expands FFI glue incompatible with `#![forbid(unsafe_code)]`, all Edge business logic lives in workspace member `crates/haldir-edge-core` (`unsafe_code = "forbid"`, 100% safe Rust, natively tested by `cargo test --workspace`), while `crates/haldir-wasm` lives in workspace `exclude` (alongside `crates/haldir-ebpf` and `fuzz`), contains **zero hand-written `unsafe`**, keeps `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`, stays `<= 300` lines/file, and only bridges JS <-> `haldir-edge-core`.
2. **Bounded Memory in Edge Isolates:** Every in-isolate map (`AdaptiveRateGuard`, `ScriptProbeGuard`, `LoginAttemptGuard`, `BehaviorSessionTracker`, `MemoryBanStore`) enforces strict capacity caps (`<= 4,096` entries by default for edge memory budgets).
3. **Zero-Mock Testing:** Rust tests in `crates/haldir-edge-core` run pure deterministic tests + real config validation; TypeScript tests in `packages/haldir-edge` execute against the **real compiled `.wasm` artifact** and **real loopback HTTP servers** in Bun/Node (no mock frameworks).

## 4. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **A. Pure JS/TS rewrite** | Reimplement WAF, traps, decoys, and tarpit in TypeScript. | Zero build step, but splits security logic in two, loses TLA+/Kani verification parity, high drift & bypass risk. | Rejected |
| **B. Direct `#[wasm_bindgen]` inside `haldir-core`** | Add optional `wasm` feature directly to `haldir-core`. | Pollutes pure Sans-IO domain crate with JS/WASM FFI, collides with workspace `unsafe_code = "forbid"`. | Rejected |
| **C. Clean leaf crates `haldir-edge-core` + `haldir-wasm` + `@haldir/edge` (Recommended)** | Pure safe `haldir-edge-core` (workspace member) + tiny `haldir-wasm` FFI bridge (`exclude`) + zero-dep Web Standard TS package with pluggable `BanStore`. | Preserves 100% of Haldir's Clean Architecture & invariants, zero changes to server crates, single source of truth from `haldir-core`, runs on CF Workers, Vercel Edge, Next.js, Bun, Node. | **Selected** |

## 5. Concrete Architecture

```text
  Cloudflare Workers / Vercel Edge / Next.js / Bun / Node
                         │
            packages/haldir-edge (TS, zero runtime deps)
            ├─ src/index.ts          (createHaldirEdge core Web Standard fetch handler)
            ├─ src/types.ts          (EdgeConfig, Decision, BanStore, BehaviorSink)
            ├─ src/ban-store.ts      (MemoryBanStore LRU, EdlSyncBanStore, CF KV/DO adapters)
            ├─ src/adapters.ts       (withCloudflareWorker, withNextMiddleware, withNodeMiddleware)
            └─ wasm/                 (built haldir_wasm.js + haldir_wasm_bg.wasm)
                         │
            crates/haldir-wasm (excluded leaf crate, ~80 lines, wasm-bindgen bridge)
                         │
            crates/haldir-edge-core (workspace member, unsafe_code="forbid", pure Safe Rust)
            ├─ src/lib.rs            (EdgeEngine API + config validation)
            ├─ src/inspect.rs        (allowlist -> canary -> wp_users -> exploit -> WAF -> bait)
            ├─ src/tarpit.rs         (decoy_for_trapped + adaptive sink + maze response renderer)
            ├─ src/dlp.rs            (inspect_response_leak wrapper + binary MIME skip)
            └─ src/behavior.rs       (BehaviorSessionTracker + v1 KV line formatter)
                         │
            crates/haldir-core (UNMODIFIED, 100% pure Sans-IO, TLA+ & Kani verified)
```

### Core Engine Contract (`crates/haldir-edge-core`)
- `EdgeEngine::new(config_json: &str) -> Result<Self, EdgeError>` — validates `node_secret_hex` (32 bytes), `canary_secret_hex` (32 bytes), `allowlist_cidrs`, `allowed_origin`, WAF/rate caps, and `wp_users_decoy`. Fails closed on invalid config.
- `inspect_request(&mut self, req_json: &str, now_ms: u64) -> String` (JSON `EdgeInspectResult`):
  - Input: `{ clientIp, method, uri, headers, body?, alreadyBannedVerdict? }`.
  - Output: `{ decision: "allow"|"tarpit"|"block"|"bad_request", status, headers, body?, reason, banAction?: { target, verdict, ttlSecs }, behaviorKvLine? }`.
- `render_tarpit(&mut self, req_json: &str, now_ms: u64) -> String` (JSON `EdgeHttpResponse`):
  - Renders trapped decoys (`wp_users_decoy`, exploit decoys, or adaptive puzzle sink / WordPress/Enterprise maze) with `PassiveOnlySanitizer` enforced.
- `scan_response_dlp(&self, content_type: &str, body: &[u8]) -> Option<String>`:
  - Returns leak finding kind if response leaks secrets/files (`DlpMode::Block` -> stealth `502`, `DlpMode::Detect` -> log/callback).

### TypeScript Wrapper Contract (`packages/haldir-edge`)
- `createHaldirEdge(opts)`:
  - Resolves client IP strictly from configured trusted header (`CF-Connecting-IP`, `X-Real-IP`, `X-Forwarded-For` with explicit opt-in — never blindly trusting spoofable headers).
  - Checks `banStore.check(clientIp, nowMs)` first (fail-open on store error with `onError` hook).
  - Calls `engine.inspectRequest(...)`; persists any returned `banAction` into `banStore.put(...)` asynchronously (`ctx.waitUntil` on Workers/Edge when present).
  - On `allow`: forwards to `upstream` (`fetch` or Next.js `NextResponse.next()`), merges stealth `Link` / `X-Request-Id` headers, optionally runs `scanResponseDlp` on text/JSON/HTML responses (`<= 64 KiB` cap).
  - Emits optional `behaviorKvLine` to operator `onBehaviorKv(line)` callback (e.g. batched POST to Logpush / R2 / Haldir telemetry collector).

### Build & CI Integration
- Local & CI build script: `scripts/build-wasm.sh` (`cargo build --manifest-path crates/haldir-wasm/Cargo.toml --target wasm32-unknown-unknown --release` + `wasm-bindgen --target web`).
- Existing `cargo test --workspace` automatically builds and tests `crates/haldir-edge-core` on every run with zero WASM toolchain requirement.
- Separate optional CI job runs `scripts/build-wasm.sh` and executes `packages/haldir-edge` Zero-Mock integration tests on Node/Bun.

## 6. Open Decisions / Builder Calls

- **Default in-isolate cap:** `4,096` tracked IPs per guard (`AdaptiveRateGuard`, `ScriptProbeGuard`, `LoginAttemptGuard`, `MemoryBanStore`) to stay safely under Cloudflare Workers' 128 MiB isolate limit (configurable up to `65,536` for Node/Bun).
- **WASM bundle target:** `--target web` + `opt-level = "z"`, `lto = true`, `codegen-units = 1` in `crates/haldir-wasm/Cargo.toml` so the same `.wasm` artifact initializes cleanly in Cloudflare Workers, Vercel Edge, Deno, Bun, and Node without bundler hacks.
- **No external JS test mocks:** All `packages/haldir-edge` tests will use Node's built-in `node:test` + real `node:http` / `Bun.serve` loopback servers against the compiled `.wasm`.
