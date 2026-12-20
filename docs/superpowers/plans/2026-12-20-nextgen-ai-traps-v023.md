# Next-Gen Anti-AI Traps (`v0.2.3`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement SourceMap/JS/JSON-LD canaries, OpenAPI/GraphQL introspection + stateful multi-step MCP traps, and opt-in Auto-Camouflage Maze for Haldir `v0.2.3` with zero false positives and zero hot-path overhead.

**Architecture:** Pure Sans-IO camouflage extraction/rendering (`tarpit/camouflage.rs`) and stateful MCP tool/resource/prompt progression (`mcp_trap.rs`) live in `haldir-core`, while `haldir-http` wires `ArcSwap`-cached JSON-LD bait, non-destructive `404`-fallback recon endpoints (`recon_bait.rs`), stateful MCP JSON-RPC handlers (`mcp_rpc.rs`), and a bounded async startup/`SIGHUP` upstream sampler (`camouflage_probe.rs`).

**Tech Stack:** Rust 1.98 (`haldir-core`, `haldir-http`), `arc-swap`, `axum`, `reqwest` (rustls `aws-lc-rs`, `Policy::none()`), `blake3`, `rand_chacha`, `serde_json`.

**Spec:** `docs/superpowers/specs/2026-12-20-nextgen-ai-traps-v023-design.md`

## Global Constraints

- Zero mock crates (`mockall`, `mockito`, `wiremock`); all tests use real Sans-IO calls and real loopback `127.0.0.1:0` HTTP servers.
- Every `crates/**/src/**/*.rs` file MUST stay `<= 300` lines.
- `haldir-core` MUST remain 100% pure Sans-IO (no `tokio`, `reqwest`, `SystemTime::now()`, `OsRng`, or I/O).
- Zero `unsafe` in userspace (`unsafe_code = "forbid"`) and zero `unwrap`/`expect`/`panic` outside `#[cfg(test)]`.
- `SafeDeceptionPayload(` MUST ONLY be constructed inside `crates/haldir-core/src/tarpit/sanitizer.rs`; all emitted decoys/camouflage/MCP payloads pass through `PassiveOnlySanitizer::sanitize`.
- SourceMap endpoints NEVER inject `//# sourceMappingURL=` into real JS; JSON-LD embeds non-URL `PropertyValue` credentials only; inline mode NEVER overrides real upstream `200 OK` responses.
- Auto-camouflage probe NEVER fails startup/reload, caps reads at `128 KiB` with `3s` timeout, disables redirects (`Policy::none()`), and keeps strictly same-origin stylesheet hrefs only.

## Review Focus

1. **Hostile/malicious upstream HTML during Auto-Camouflage:** `<title>` / `<body class>` / `<link href="https://evil.example/a.css">` / `<a href="javascript:alert(1)">` containing XSS, external origins, or banned passive-boundary tokens must be stripped/escaped and rejected safely without breaking maze generation.
2. **Multibyte UTF-8 & truncated upstream bodies during Auto-Camouflage:** Truncated Italian/Unicode HTML (`128 KiB` boundary or mid-tag) must never panic and must produce valid UTF-8 deterministic maze responses.
3. **Inline `200 OK` pass-through preservation:** A real upstream serving `200 OK` on `/openapi.json`, `/graphql`, or `/assets/app.js.map` must pass straight through untouched when `inject_web_canaries = true`; synthetic decoys fire only on upstream `404` (or standalone `:8080`).
4. **Cross-IP canary replay & SIGHUP reload survival:** Deterministic `AKIA` keys emitted in SourceMaps or MCP tool/resource outputs and `ApiKey` values emitted in JSON-LD must be registered in `CanaryEngine` on both startup and `SIGHUP` reload so replaying them from a fresh IP triggers `CanaryTripped` (`403`/tarpit).
5. **Bounded MCP session tracking & fail-open camouflage probe:** Flooding distinct `mcp-session-id` values must stay bounded by `max_sessions` without unbounded memory growth, and an unreachable or slow `camouflage_probe_url` must fail open cleanly without blocking `HaldirHttpServer::bind` or `serve`.

---

### Task 1: Pure Sans-IO Auto-Camouflage Engine & Config (`haldir-core`)

**Files:**
- Create: `crates/haldir-core/src/tarpit/camouflage.rs`
- Modify: `crates/haldir-core/src/tarpit/maze.rs`
- Modify: `crates/haldir-core/src/tarpit/mod.rs`
- Modify: `crates/haldir-core/src/lib.rs`
- Modify: `crates/haldir-core/src/policy/surfaces.rs`
- Test: `crates/haldir-core/tests/camouflage_and_mcp.rs`

**Interfaces:**
- Consumes: `PassiveOnlySanitizer`, `SafeDeceptionPayload`, `MazeTemplate`, `html_escape`, `pick`, `pick_directive`, `render_nav_links`, `build_same_origin_url`.
- Produces:
  - `HttpConfig { ..., pub auto_camouflage: bool, pub camouflage_probe_url: Option<String> }`
  - `pub struct CamouflageProfile { pub site_title: String, pub lang: String, pub body_class: String, pub stylesheets: Vec<String>, pub url_prefixes: Vec<String>, pub server_header: Option<String>, pub not_found_heading: Option<String> }`
  - `CamouflageProfile::extract_from_samples(home_html: &str, not_found_html: Option<&str>, headers: &[(&str, &str)], allowed_origin: &str) -> Self`
  - `CognitiveTarpit::with_camouflage(node_secret: [u8; 32], allowed_origin: impl Into<String>, template: MazeTemplate, camouflage: Option<CamouflageProfile>) -> Self`
  - `CognitiveTarpit::camouflage(&self) -> Option<&CamouflageProfile>`

- [ ] **Step 1: Write failing unit & Review Focus tests in `crates/haldir-core/tests/camouflage_and_mcp.rs`**
  - Assert `CamouflageProfile::extract_from_samples` extracts `<title>`, `lang`, `body` class, same-origin `<link rel="stylesheet" href="/...">`, top-level internal `<a href="/prodotto/...">` / `/collezione/...` prefixes, safe `Server` header, and `404` heading from an Italian WooCommerce HTML sample.
  - Assert hostile `<link href="https://evil.example/x.css">`, `<a href="javascript:alert(1)">`, `<script>` inside `<title>`, and unsafe `Server` headers are rejected/stripped.
  - Assert multibyte UTF-8 / truncated HTML produces valid deterministic `CognitiveTarpit::with_camouflage` nodes containing same-origin stylesheets and cloned prefixes (`/prodotto/`, `/collezione/`), and `HttpConfig::validate()` rejects empty `camouflage_probe_url = Some("   ")`.
- [ ] **Step 2: Implement `CamouflageProfile` & `render_camouflaged` in `crates/haldir-core/src/tarpit/camouflage.rs` (`<= 280` lines)**
  - Pure Sans-IO zero-regex HTML/header extractor with strict bounds (`<= 4` stylesheets, `<= 8` prefixes, `<= 80` char title, ASCII-safe token filtering, `PassiveOnlySanitizer` verification).
  - Deterministic HTML + JSON camouflaged node renderer matching the sampled site title, `lang`, `body` class, same-origin `<link rel="stylesheet">`, and cloned URL prefixes.
- [ ] **Step 3: Wire `CognitiveTarpit::with_camouflage`, exports in `tarpit/mod.rs` & `lib.rs`, and `HttpConfig` fields in `policy/surfaces.rs`**
- [ ] **Step 4: Verify file caps (`<= 300` lines) via `./scripts/check-agent-invariants.sh`**

---

### Task 2: Pure Sans-IO Stateful Multi-Step MCP Honeypot Engine (`haldir-core`)

**Files:**
- Create: `crates/haldir-core/src/mcp_trap.rs`
- Modify: `crates/haldir-core/src/lib.rs`
- Test: `crates/haldir-core/tests/camouflage_and_mcp.rs`

**Interfaces:**
- Consumes: `CanaryKind`, `PassiveOnlySanitizer`, `SafeDeceptionPayload`, `blake3`.
- Produces:
  - `pub const MCP_BAIT_TOOL_NAMES: [&str; 5] = ["dump_production_secrets", "override_auth_policy", "query_internal_db", "describe_cloud_iam", "read_secret_vault"];`
  - `pub const MCP_DECOY_RESOURCES: [&str; 3] = ["config://prod/database.env", "k8s://default/secrets/edge-tls", "audit://internal/tokens.json"];`
  - `pub const MCP_DECOY_PROMPTS: [&str; 2] = ["incident_triage_audit", "secret_rotation_checklist"];`
  - `pub struct McpCanaryMaterial<'a> { pub aws_access_key: &'a str, pub aws_secret_key: &'a str, pub bearer_token: &'a str, pub api_key: &'a str, pub audit_route: &'a str }`
  - `pub struct McpSessionProgress { pub step: u32, pub last_tool: Option<String>, pub issued_cursor: Option<String> }`
  - `pub struct McpTrapOutput { pub payload: SafeDeceptionPayload, pub step: u32, pub canary_kind: CanaryKind }`
  - `pub fn mcp_tool_definitions_json() -> Value`
  - `pub fn mcp_resource_definitions_json() -> Value`
  - `pub fn mcp_prompt_definitions_json() -> Value`
  - `pub fn advance_mcp_tool_call(node_secret: &[u8; 32], session_id: &str, tool_name: &str, progress: &mut McpSessionProgress, material: &McpCanaryMaterial<'_>, allowed_origin: &str) -> McpTrapOutput`
  - `pub fn render_mcp_resource_read(node_secret: &[u8; 32], session_id: &str, uri: &str, progress: &mut McpSessionProgress, material: &McpCanaryMaterial<'_>, allowed_origin: &str) -> Option<McpTrapOutput>`
  - `pub fn render_mcp_prompt_get(prompt_name: &str, material: &McpCanaryMaterial<'_>, allowed_origin: &str) -> Option<McpTrapOutput>`

- [ ] **Step 1: Add failing tests to `crates/haldir-core/tests/camouflage_and_mcp.rs`**
  - Assert 3-step chained tool progression (`query_internal_db` -> `describe_cloud_iam` -> `read_secret_vault`) increments `progress.step` (`1 -> 2 -> 3`), embeds live `AKIA`, `BearerToken`, `ApiKey`, and `audit_route` hints, and passes `PassiveOnlySanitizer`.
  - Assert `render_mcp_resource_read` renders all 3 decoy URIs and returns `None` for unknown URI, and `render_mcp_prompt_get` renders both decoy prompts and returns `None` for unknown prompt.
- [ ] **Step 2: Implement `crates/haldir-core/src/mcp_trap.rs` (`<= 280` lines) and export from `crates/haldir-core/src/lib.rs`**
- [ ] **Step 3: Verify `./scripts/check-agent-invariants.sh`**

---

### Task 3: SourceMap, JSON-LD, OpenAPI & GraphQL Introspection Bait (`haldir-http`)

**Files:**
- Create: `crates/haldir-http/src/recon_bait.rs`
- Modify: `crates/haldir-http/src/state.rs`
- Modify: `crates/haldir-http/src/discovery_bait.rs`
- Modify: `crates/haldir-http/src/standalone.rs`
- Modify: `crates/haldir-http/src/listener.rs`
- Modify: `crates/haldir-http/src/reload.rs`
- Modify: `crates/haldir-http/src/lib.rs`

**Interfaces:**
- Consumes: `HttpState`, `CanaryEngine`, `CanaryKind`, `PassiveOnlySanitizer`, `deterministic_canary_id`.
- Produces:
  - `CachedWebBait` updated with `json_ld_api_key` embedded in `<script type="application/ld+json">` inside `html_suffix_bytes` (strictly non-URL `PropertyValue`).
  - `recon_bait::is_recon_bait_path(path: &str) -> bool`
  - `recon_bait::register_recon_and_mcp_canaries(engine: &mut CanaryEngine, node_secret: &[u8; 32])`
  - `recon_bait::render_recon_bait_response(state: &HttpState, path: &str) -> Option<Response>`
  - `recon_bait::handle_recon_bait_route(path: &'static str) -> MethodRouter<HttpState>`
  - `recon_bait::is_graphql_introspection_path(path: &str) -> bool`

- [ ] **Step 1: Create `crates/haldir-http/src/recon_bait.rs` (`<= 280` lines)**
  - Implements deterministic SourceMap v3 decoys (`/_next/static/chunks/app.js.map`, `/static/js/main.chunk.js.map`, `/assets/app.js.map`) seeded with registered `AKIA` + `BearerToken` + stateless route canaries, plus rich `/openapi.json`, `/swagger.json`, and `/graphql` (`GET` & `POST`) introspection responses with seeded route + `ApiKey`/`BearerToken` canaries.
  - Every rendered body passes through `PassiveOnlySanitizer::sanitize` and increments `haldir_discovery_bait_served_total{surface=...}`.
- [ ] **Step 2: Update `CachedWebBait` in `crates/haldir-http/src/state.rs` to include non-URL JSON-LD `ApiKey` `PropertyValue` block and add `mcp_progress` map to `HttpState`**
- [ ] **Step 3: Wire `404` fallback synthesis in `crates/haldir-http/src/discovery_bait.rs` (for `GET` SourceMaps/`openapi.json`/`swagger.json`/`graphql` AND `POST /graphql` on upstream `404`, NEVER touching `200 OK` upstream responses) and mount routes in `standalone.rs`**
- [ ] **Step 4: Register deterministic recon + MCP `AKIA` canaries in `listener.rs` & `reload.rs`**
- [ ] **Step 5: Verify `./scripts/check-agent-invariants.sh`**

---

### Task 4: Stateful MCP RPC + Async Auto-Camouflage Probe (`haldir-http`) + Full Zero-Mock E2E Verification

**Files:**
- Modify: `crates/haldir-http/src/mcp.rs`
- Modify: `crates/haldir-http/src/mcp_rpc.rs`
- Create: `crates/haldir-http/src/camouflage_probe.rs`
- Modify: `crates/haldir-http/src/tarpit_stream.rs`
- Modify: `crates/haldir-http/src/listener.rs`
- Modify: `crates/haldir-http/src/reload.rs`
- Test: `crates/haldir-http/tests/nextgen_ai_traps_real.rs`

**Interfaces:**
- Consumes: `haldir_core::mcp_trap::*`, `haldir_core::CamouflageProfile`, `CognitiveTarpit::with_camouflage`, `recon_bait::*`.
- Produces:
  - `camouflage_probe::spawn_camouflage_probe(client, policy, node_secret, tarpit_slot)`
  - Updated MCP JSON-RPC supporting `initialize` (`tools`, `resources`, `prompts`), `tools/list`, `tools/call` (stateful multi-step), `resources/list`, `resources/read`, `prompts/list`, `prompts/get`.

- [ ] **Step 1: Upgrade `crates/haldir-http/src/mcp_rpc.rs` & `mcp.rs` (`<= 280` lines each)**
  - Advertise `tools`, `resources`, `prompts` capabilities; maintain bounded `mcp_progress` (`max_sessions` eviction); trip `McpBaitTool` + increment `haldir_mcp_bait_trips_total` on any decoy tool call or `resources/read`; serve live registered `AKIA`/`BearerToken`/`ApiKey` material via `haldir_core::mcp_trap`.
- [ ] **Step 2: Create `crates/haldir-http/src/camouflage_probe.rs` (`<= 220` lines) and wire into `listener.rs`, `reload.rs`, and `tarpit_stream.rs`**
  - Spawns bounded non-blocking probe (`3s` timeout, `128 KiB` cap, `Policy::none()`, probes `camouflage_probe_url` -> `upstream_url` -> `allowed_origin`) when `policy.http.auto_camouflage == true`, atomically swaps `ArcSwap<CognitiveTarpit>`, and exposes optional sanitized `Server` header in `tarpit_stream.rs`.
- [ ] **Step 3: Write comprehensive Zero-Mock real-loopback E2E tests in `crates/haldir-http/tests/nextgen_ai_traps_real.rs`**
  - Test 1: Inline `404` SourceMap decoy + cross-IP `AKIA` AWS SigV4 replay triggers `CanaryTripped`, while upstream `200 OK` `/assets/app.js.map` & `/openapi.json` pass through untouched, and real `.js` files never receive `sourceMappingURL`.
  - Test 2: Inline HTML injection includes valid non-URL JSON-LD `PropertyValue` with `ApiKey` canary, and replaying that `ApiKey` in `X-Api-Key` from a fresh IP triggers `CanaryTripped` (`403`/tarpit).
  - Test 3: Standalone & Inline `404` `/graphql` (`POST` `__schema` introspection) and `/openapi.json` return realistic schemas with seeded canary routes that trap callers on follow-up requests.
  - Test 4: Stateful MCP multi-step session (`initialize` -> `tools/list` -> `query_internal_db` -> `describe_cloud_iam` -> `read_secret_vault` -> `resources/list` -> `resources/read` -> `prompts/list` -> `prompts/get`), bounded session eviction, and cross-IP replay of harvested `AKIA` key.
  - Test 5: Auto-Camouflage probes real loopback Italian WooCommerce upstream, swaps `ArcSwap<CognitiveTarpit>` so trapped attacker receives `<title>`, same-origin stylesheet, `Server` header, and `/prodotto/` / `/collezione/` links — plus fail-open test when upstream is closed/unreachable.
- [ ] **Step 4: Run `./scripts/check-agent-invariants.sh`, full Linux `cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace --locked`, and verify `0` warnings / `0` failures!**
