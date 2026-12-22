# Cognitive Goal-Sink Tarpit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a configurable, pure-safe Rust, zero-LLM, O(1)-RAM Cognitive Goal-Sink tarpit (`http.tarpit_sink = "off" | "stealth" | "tetris" | "adaptive"`) combining *AgentTrap* stateful feedback, *Narrative Coherence*, *OverThink* finite constraint proofs, *CHeaT* circular re-verification loops, cyclic MCP metadata, and 3-phase *Hatetris*/*Burgiel* Impossible Tetris (`score < 10_000`).

**Architecture:** All state machines, cryptographic stateless `BLAKE3` tokens, *OverThink* puzzles, and the 10×20 bitboard Tetris engine live in Layer 0 pure Sans-IO `haldir-core::tarpit` (with every output validated exclusively through `PassiveOnlySanitizer::sanitize`). Layer 2 `haldir-http` intercepts `BanVerdict::Tarpit` requests (including `POST` on standalone routes via a pre-routing layer and first-trip transitions), reads bounded `<= 4 KiB` submissions, bypasses LLM HTTP overrides when `tarpit_sink != Off`, and streams responses under the existing `tarpit_permits` bulkhead.

**Tech Stack:** Rust 2024 (`1.98`), `blake3`, `subtle`, `base64`, `rand_chacha`, `serde`/`serde_json`, `axum`, `metrics`, `proptest`, Kani CBMC, `libfuzzer-sys`, Astro Starlight (`docs-site`).

**Spec:** [docs/superpowers/specs/2026-12-22-cognitive-goal-sink-tarpit-design.md](../specs/2026-12-22-cognitive-goal-sink-tarpit-design.md)

## Global Constraints

- `unsafe_code = "forbid"` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` across all userspace crates.
- Every `crates/**/src/**/*.rs` file MUST be `<= 300` lines (`./scripts/check-agent-invariants.sh`).
- `haldir-core` MUST remain 100% pure Sans-IO (no `tokio`, `hyper`, `reqwest`, `rusqlite`, `SystemTime::now()`, `thread_rng`, `OsRng`).
- `SafeDeceptionPayload(` MUST exist ONLY in `crates/haldir-core/src/tarpit/sanitizer.rs`; every sink HTML/JSON/MCP body MUST pass `PassiveOnlySanitizer::sanitize`.
- Zero mocks (`mockall`/`mockito`/`wiremock` forbidden) and zero `ring` in any `Cargo.toml`.
- `O(1)` server RAM per session: zero server-side per-session maps for `tarpit_sink`; bounded request body reads (`<= 4,096 B`) and bounded output (`http.tarpit_max_body_bytes`).
- Public docs (`docs-site/` + `docs/design-docs/`) MUST cite all 6 peer-reviewed/arXiv studies + Burgiel (1997) / Hatetris.

## Review Focus

1. **Cross-IP token replay & browser `GET`→`fetch()` `POST` drift**: An attacker copying a valid `sync_token` from IP `A` to IP `B` MUST reset to Step 0, while a browser/Playwright session loading HTML with `Accept: text/html` and posting moves with `Accept: application/json` + different header order MUST keep its state (tested in Task 1 & Task 4).
2. **Untrusted/hostile attacker field values echoed in Stealth Stage 1+**: Submitting `<script>`, `/dev/tcp/1.2.3.4/4444`, or `https://evil.example/` in POST form/JSON keys or values MUST NEVER bypass `PassiveOnlySanitizer` or leak raw HTML/outbound URLs (tested in Task 2 & Task 5 fuzz target).
3. **Tetris single-move score jump / out-of-bounds `(rot, col)` / topped-out board moves**: Submitting `rot = 255`, `col = -99`, `col = 99`, or clearing 4 lines at `score = 7,180` / `8,480` / `9,500` MUST NEVER panic, MUST NEVER reach `>= 10_000`, and MUST cleanly enter `ToppedOut` recovery (tested in Task 3 & Task 5 Kani/fuzz).
4. **Unauthenticated `?sink=challenge` fingerprinting in `adaptive` mode**: A step-0 scanner probing `GET /?sink=challenge` or `POST /?sink=challenge` with a forged or `step < 8` token MUST stay in `stealth` Stage 0 without revealing Tetris markup (tested in Task 3 & Task 4).
5. **Standalone `POST /` `405` & `[llm]` / `tarpit_permits` interactions**: A trapped actor sending `POST /` or `POST /wp-login.php` in `standalone`/`forward_auth` mode MUST receive `200 OK` sink output (not `405`), MUST bypass defender LLM calls even when `llm.enabled = true`, and MUST shed with `429` under `tarpit_permits` exhaustion without affecting benign traffic (tested in Task 4).

---

### Task 1: Stateless `SinkToken`, Actor Binding & `http.tarpit_sink` Config

**Files:**
- Create: `crates/haldir-core/src/tarpit/sink_state.rs`
- Create: `crates/haldir-core/src/policy/surfaces_validate.rs`
- Modify: `crates/haldir-core/src/policy/surfaces.rs`
- Modify: `crates/haldir-core/src/policy/mod.rs`
- Modify: `crates/haldir-core/src/tarpit/mod.rs`
- Modify: `crates/haldir-core/src/lib.rs`
- Test: `crates/haldir-core/tests/tarpit_sink_core.rs`

**Interfaces:**
- Consumes: `crate::canonical::CanonicalPath`, `blake3`, `subtle::ConstantTimeEq`, `base64::engine::general_purpose::URL_SAFE_NO_PAD`.
- Produces:
  - `TarpitSinkMode { Off, Stealth, Tetris, Adaptive }` (`Default::Off`, `as_str()`, `#[serde(rename_all = "snake_case")]`)
  - `HttpConfig::tarpit_sink: TarpitSinkMode`
  - `SinkActorId([u8; 8])` + `derive_sink_actor_id(ip: IpAddr, user_agent: Option<&str>, trusted_ja4: Option<&str>) -> SinkActorId`
  - `StealthState { step: u16, stage: u8, puzzle_seed: u64, epoch: u16, last_input_hash: u64 }`
  - `TetrisState { board: [u8; 25], score: u16, pieces_placed: u16, lines_cleared: u16, cur_piece: u8, bag_mask: u8, phase: u8, rng_step: u16 }`
  - `SinkPayload { Stealth(StealthState), Tetris(TetrisState) }`
  - `encode_sink_token(node_secret: &[u8; 32], actor: SinkActorId, payload: &SinkPayload) -> String`
  - `decode_sink_token(node_secret: &[u8; 32], actor: SinkActorId, raw: &str) -> Option<SinkPayload>`

- [ ] **Step 1: Write failing unit & `proptest` tests in `crates/haldir-core/tests/tarpit_sink_core.rs`**
  - `test_sink_actor_id_ip_scoped_and_fetch_stable`: proves same `(ip, ua, ja4)` yields identical `SinkActorId`, differing IP changes it (blocks cross-IP replay), differing UA changes it (preserves CGNAT isolation), and UA case-insensitivity holds.
  - `test_sink_token_roundtrip_and_tamper_rejection`: encodes both `StealthState` and `TetrisState`, checks base64url length (`54` / `70`), proves `decode_sink_token` returns `Some` for matching secret+actor and `None` on every 1-bit flip, wrong `actor`, wrong `node_secret`, or truncated/garbage input.
  - `test_http_config_tarpit_sink_defaults_off_and_parses_all_modes`: verifies `HaldirConfig::default().http.tarpit_sink == TarpitSinkMode::Off` and TOML parsing of `"off"`, `"stealth"`, `"tetris"`, `"adaptive"`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p haldir-core --test tarpit_sink_core`
  - Expected: FAIL (unresolved `TarpitSinkMode`, `encode_sink_token`, etc.).

- [ ] **Step 3: Implement `sink_state.rs` and add `http.tarpit_sink` (splitting `surfaces_validate.rs` so `surfaces.rs <= 300` lines)**
  - Implement exact 40-byte (`StealthState` 24 B + 16 B keyed `BLAKE3` MAC) and 52-byte (`TetrisState` 36 B + 16 B MAC) binary wire codecs verified with `subtle::ConstantTimeEq`.
  - Extract `validate_tls_pair` and `addrs_conflict` from `policy/surfaces.rs` into `policy/surfaces_validate.rs` and add `pub tarpit_sink: TarpitSinkMode` to `HttpConfig`.
  - Re-export types in `tarpit/mod.rs` and `lib.rs`.

- [ ] **Step 4: Run tests & invariant check**
  - Run: `cargo test -p haldir-core --test tarpit_sink_core && ./scripts/check-agent-invariants.sh`
  - Expected: PASS (all tests green, all files `<= 300` lines).

- [ ] **Step 5: Commit**
  - `git commit -m "feat(core): add stateless BLAKE3 SinkToken and http.tarpit_sink config"`

---

### Task 2: Stealth Cognitive Sink (`AgentTrap` + `Narrative Coherence` + `OverThink` + `CHeaT`)

**Files:**
- Create: `crates/haldir-core/src/tarpit/sink_overthink.rs`
- Create: `crates/haldir-core/src/tarpit/sink_overthink_render.rs` (if needed to keep every file strictly `<= 300` lines)
- Modify: `crates/haldir-core/src/tarpit/mod.rs`
- Modify: `crates/haldir-core/src/lib.rs`
- Test: `crates/haldir-core/tests/tarpit_sink_core.rs`

**Interfaces:**
- Consumes: Task 1 (`SinkActorId`, `StealthState`, `SinkPayload`, `encode_sink_token`, `decode_sink_token`), `CamouflageProfile`, `MazeTemplate`, `PassiveOnlySanitizer`, `SafeDeceptionPayload`.
- Produces:
  - `SinkSubmission<'a> { sync_token: Option<&'a str>, proof_code: Option<&'a str>, rot: Option<u8>, col: Option<i8>, action: Option<&'a str>, field_names: Vec<String>, challenge_requested: bool }`
  - `SinkRender { content_type: &'static str, body: SafeDeceptionPayload, stage_label: &'static str, overthink_solved: bool, invalid_token: bool }`
  - `generate_overthink_puzzle(seed: u64) -> OverThinkPuzzle` (`QuorumMatrix4x4` or `Mdp5State`, each with exact `expected_proof: String`, `prompt_json: Value`, `prompt_html: String`)
  - `step_stealth_sink(node_secret: &[u8; 32], actor: SinkActorId, path: &CanonicalPath, allowed_origin: &str, template: MazeTemplate, camouflage: Option<&CamouflageProfile>, accept_json: bool, expose_adaptive_link: bool, prior: Option<StealthState>, sub: &SinkSubmission<'_>, invalid_token: bool) -> SinkRender`

- [ ] **Step 1: Write failing tests in `crates/haldir-core/tests/tarpit_sink_core.rs`**
  - `test_overthink_puzzles_have_unique_deterministic_verifiable_solutions`: tests 64 seeds across both Family A (`4×4` Latin quorum matrix — every row/col contains `1..=4` exactly once when solved) and Family B (`5`-state integer MDP — exact 4-hop optimal path sum matches `expected_proof`).
  - `test_stealth_sink_progression_overthink_solve_and_cheat_loop`: walks Stage 0 → 1 → 2 (wrong proof gives partial feedback & keeps stage; exact proof sets `overthink_solved = true`, rolls `epoch + 1`, enters Stage 3 `cheat_loop` cycling across 3 coherent same-origin endpoints with progress `92..=97%`), verifies `expose_adaptive_link` emits `?sink=challenge&sync_token=` ONLY at `step >= 8`.
  - `test_stealth_sink_sanitizes_hostile_attacker_fields`: passes `<script>alert(1)</script>`, `/dev/tcp/1.2.3.4/4444`, and `https://evil.example/` in `field_names` and `proof_code`; asserts output passes `PassiveOnlySanitizer::sanitize` and contains none of the hostile substrings.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p haldir-core --test tarpit_sink_core`
  - Expected: FAIL (unresolved `step_stealth_sink`, `generate_overthink_puzzle`).

- [ ] **Step 3: Implement `sink_overthink.rs` (+ `sink_overthink_render.rs` if > 260 lines)**
  - Family A: deterministically permute rows, cols, and symbol mapping `1..=4` of a fixed valid 4×4 base Latin square and mask 6 deterministic cells with unique completion; `expected_proof` = 6-digit string.
  - Family B: deterministic 5-state (`S0..S4`), 2-action (`A`, `B`) integer transition/reward table solved via exact 4-step DP in 5 lines; `expected_proof` = exact integer sum.
  - Strictly sanitize attacker `field_names` (max 3 names, `<= 24` ASCII `[a-zA-Z0-9_-]`, `PassiveOnlySanitizer`-checked) and run every final HTML/JSON payload through `PassiveOnlySanitizer::sanitize` with static safe fallback.

- [ ] **Step 4: Run tests & invariant check**
  - Run: `cargo test -p haldir-core --test tarpit_sink_core && ./scripts/check-agent-invariants.sh`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(core): add Stealth Cognitive Sink with OverThink puzzles and CHeaT loops"`

---

### Task 3: Impossible 10×20 Bitboard Tetris Engine & Unified `evaluate_tarpit_sink`

**Files:**
- Create: `crates/haldir-core/src/tarpit/sink_tetris.rs`
- Create: `crates/haldir-core/src/tarpit/sink_tetris_render.rs`
- Modify: `crates/haldir-core/src/tarpit/mod.rs`
- Modify: `crates/haldir-core/src/lib.rs`
- Test: `crates/haldir-core/tests/tarpit_sink_core.rs`

**Interfaces:**
- Consumes: Task 1 (`TarpitSinkMode`, `SinkActorId`, `TetrisState`, `SinkPayload`, `encode_sink_token`, `decode_sink_token`), Task 2 (`SinkSubmission`, `SinkRender`, `step_stealth_sink`).
- Produces:
  - `TETRIS_TARGET_SCORE: u16 = 10_000`, `TETRIS_MAX_SCORE: u16 = 9_980`
  - `tetris_apply_move(state: &mut TetrisState, rot: u8, col: i8, node_secret: &[u8; 32], actor: SinkActorId)` (panic-free for arbitrary `rot`/`col`, bounded `<= 280` depth-1 Hatetris evaluations, Burgiel S/Z `>= 8,500`, Level-10 garbage row rise `>= 9,300`, `state.score <= 9_980 < 10_000`)
  - `evaluate_tarpit_sink(mode: TarpitSinkMode, node_secret: &[u8; 32], actor: SinkActorId, path: &CanonicalPath, allowed_origin: &str, template: MazeTemplate, camouflage: Option<&CamouflageProfile>, accept_json: bool, sub: &SinkSubmission<'_>) -> Option<SinkRender>`

- [ ] **Step 1: Write failing tests & `proptest` in `crates/haldir-core/tests/tarpit_sink_core.rs`**
  - `test_tetris_phases_hatetris_burgiel_and_unwinnable_ceiling`: plays moves through Phase 0 (7-bag `< 7,200`), Phase 1 (Hatetris depth-1 determinism `< 8,500`), Phase 2 (strictly alternating `S`/`Z` `>= 8,500` + garbage row rise `>= 9,300`), verifies `score < 10_000` even when clearing 4 lines at `score = 7,180`, `8,480`, or `9,500`, and verifies ToppedOut emits encouraging recovery state (`status = "game_over"`) with fresh token.
  - `test_tetris_html_and_json_pass_passive_sanitizer_under_12kib`: verifies inline HTML5/Canvas+DOM+`<pre id="board">`+`<form>` is `<= 12_288` bytes, contains zero `http://`/`https://` external URLs, and passes `PassiveOnlySanitizer::sanitize`.
  - `test_adaptive_mode_cryptographically_gates_tetris_at_step_8`: verifies `challenge_requested = true` with no token, tampered token, or `step = 7` stays in `stealth`, while valid `step = 8` `StealthState` transitions cleanly to Tetris and valid `TetrisState` continues without `challenge_requested`.
  - `proptest` over arbitrary `(board, score, rot, col)` confirming zero panics and `state.score < 10_000`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p haldir-core --test tarpit_sink_core`
  - Expected: FAIL.

- [ ] **Step 3: Implement `sink_tetris.rs` (bitboard + 3-phase adversary) & `sink_tetris_render.rs` (HTML5+DOM, JSON/ASCII, `evaluate_tarpit_sink`)**
  - Scoring: `+20` piece + `[0, 200, 450, 750, 1_100]` lines, clamped `.min(TETRIS_MAX_SCORE)`.
  - Hatetris depth-1 minimax evaluates `7 × 4 × 10 = <= 280` placements using stack-only `[u16; 20]` (zero heap allocs), picking the piece maximizing `min_placement(max_height * 16 + holes * 9 + bumpiness * 2 - lines * 12)` (tie-break `S, Z, O, T, J, L, I`).
  - Phase 2 (`score >= 8,500`): alternates `S`/`Z`; at `score >= 9,300` pushes 1 deterministic single-hole bottom garbage row per placement.

- [ ] **Step 4: Run tests & invariant check**
  - Run: `cargo test -p haldir-core --test tarpit_sink_core && ./scripts/check-agent-invariants.sh`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(core): add 3-phase Hatetris/Burgiel Impossible Tetris and adaptive sink"`

---

### Task 4: Cyclic MCP Metadata + HTTP Pre-Routing Interceptor & Zero-Mock E2E

**Files:**
- Create: `crates/haldir-core/src/mcp_trap_cyclic.rs` (clean split keeping `mcp_trap.rs <= 300` lines)
- Create: `crates/haldir-http/src/tarpit_sink.rs`
- Modify: `crates/haldir-core/src/mcp_trap.rs`, `crates/haldir-core/src/lib.rs`
- Modify: `crates/haldir-http/src/lib.rs`, `crates/haldir-http/src/tarpit_stream.rs`, `crates/haldir-http/src/standalone.rs`, `crates/haldir-http/src/inline_proxy.rs`, `crates/haldir-http/src/mcp_rpc.rs`
- Test: `crates/haldir-http/tests/tarpit_sink_real.rs`

**Interfaces:**
- Consumes: Task 1–3 (`TarpitSinkMode`, `derive_sink_actor_id`, `SinkSubmission`, `evaluate_tarpit_sink`), `read_bounded_body` (`MAX_SINK_BODY_BYTES = 4_096`).
- Produces:
  - `haldir_core::advance_mcp_tool_call_with_sink(..., cyclic_sink: bool) -> McpTrapOutput` (keeps existing `advance_mcp_tool_call` signature unchanged!)
  - `haldir_http::tarpit_sink::serve_tarpit_sink_or_maze(state, ctx, uri, headers, body_bytes, immediate) -> Response`
  - Pre-routing Axum middleware on `build_standalone_router` intercepting `BanVerdict::Tarpit` (exempting `/mcp`, `/sse`, `/messages`, `/_internal/verify`; preserving `GET` `wp_users_decoy` & `exploit_traps` precedence on `standalone`).
  - Prometheus counters: `haldir_tarpit_sink_steps_total{mode,stage}`, `haldir_tarpit_sink_overthink_solved_total`, `haldir_tarpit_sink_invalid_tokens_total`.

- [ ] **Step 1: Write failing Zero-Mock loopback E2E tests in `crates/haldir-http/tests/tarpit_sink_real.rs`**
  - `test_tarpit_sink_zero_fp_benign_and_allowlist_bypass`: benign & allowlisted requests in inline mode reach real loopback upstream untouched (`0%` FP).
  - `test_tarpit_sink_stealth_post_root_overthink_and_cheat_loop_no_405`: trapped actor in `standalone`/`forward_auth` sends `GET /`, `POST /` (proves no `405`!), advances through Stage 0 → 1 → 2 (solves OverThink puzzle in test) → 3 (`cheat_loop`), even with `llm.enabled = true` (proves `0` defender LLM calls).
  - `test_tarpit_sink_tetris_browser_fetch_header_drift_and_cross_ip_replay`: trapped actor plays 5 moves (`GET` HTML with `Accept: text/html`, then `POST` JSON with `Accept: application/json` + different header order) maintaining score, while replaying the exact `sync_token` from a different `X-Forwarded-For` IP resets to score `0`.
  - `test_tarpit_sink_adaptive_gating_bulkhead_shed_and_sighup_reload`: proves step-0 `GET /?sink=challenge` stays in `stealth`, step-8 transitions to Tetris, `tarpit_permits = 1` sheds concurrent flood with `429` without blocking benign inline requests, and `SIGHUP`/live policy swap switches `off → stealth → tetris`.
  - `test_mcp_cyclic_reverification_when_tarpit_sink_enabled`: proves `read_secret_vault` emits cyclic `next_recommended_tool: "query_internal_db"` + `audit_epoch` + OverThink hint when `tarpit_sink != Off`, while keeping existing `nextgen_ai_traps_real.rs` green when `tarpit_sink = "off"`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p haldir-http --test tarpit_sink_real`
  - Expected: FAIL.

- [ ] **Step 3: Implement `mcp_trap_cyclic.rs`, `haldir-http/src/tarpit_sink.rs`, pre-routing middleware, and wiring**
  - Parse `SinkSubmission` from bounded `<= 4 KiB` JSON or `application/x-www-form-urlencoded` body + query (`sync_token`, `sink=challenge`).
  - Route `serve_tarpit_node` and `serve_tarpit_immediate` through Goal-Sink Stage 0 when `policy.http.tarpit_sink != TarpitSinkMode::Off` (skipping `maybe_generate_llm_http_body` in `tarpit_stream.rs` when `tarpit_sink != Off`).
  - Keep every modified file strictly `<= 300` lines.

- [ ] **Step 4: Run full `haldir-http` & `haldir-core` test suites + invariants**
  - Run: `cargo test -p haldir-core -p haldir-http --locked && ./scripts/check-agent-invariants.sh`
  - Expected: PASS (including `nextgen_ai_traps_real.rs`, `http_mcp_proxy_real.rs`, `tarpit_sink_real.rs`).

- [ ] **Step 5: Commit**
  - `git commit -m "feat(http): wire Cognitive Goal-Sink interceptor, MCP cyclic metadata, and E2E tests"`

---

### Task 5: CLI Profiles, `haldir doctor`, 21st Kani Proof & 16th Fuzz Target

**Files:**
- Modify: `crates/haldir-cli/src/profiles.rs`
- Modify: `crates/haldir-cli/src/init.rs` (extract helper if needed to stay `<= 300` lines — currently 299 lines!)
- Modify: `crates/haldir-cli/src/doctor_cmd.rs` (stay `<= 300` lines — currently 300 lines!)
- Modify: `crates/haldir-core/src/tarpit/kani_proofs.rs`
- Create: `fuzz/fuzz_targets/fuzz_tarpit_sink.rs`
- Modify: `fuzz/Cargo.toml`
- Modify: `.github/workflows/ci.yml`
- Test: `crates/haldir-cli/tests/top_and_profiles.rs`

**Interfaces:**
- Consumes: `TarpitSinkMode`, `encode_sink_token`, `decode_sink_token`, `tetris_apply_move`, `evaluate_tarpit_sink`.
- Produces:
  - `InitProfile::default_tarpit_sink(self) -> TarpitSinkMode` (`Stealth` for `Wordpress`/`Api`/`Mcp`/`K8s` and `--auto`, `Off` for bare `Default` or `Stealth` — per spec §4.1: `Stealth` on `--auto` and `--profile wordpress|api|mcp|k8s`, `Off` on bare `Default`).
  - `haldir doctor` `config` line displays `sink=<mode>`.
  - **21st Kani CBMC proof**: `verify_tarpit_sink_token_tamper_and_tetris_unwinnable` in `crates/haldir-core/src/tarpit/kani_proofs.rs`.
  - **16th libFuzzer target**: `fuzz_tarpit_sink` registered in `fuzz/Cargo.toml` and `.github/workflows/ci.yml`.

- [ ] **Step 1: Write failing CLI profile/doctor test in `crates/haldir-cli/tests/top_and_profiles.rs`**
  - Assert `haldir init --profile wordpress` and `haldir init --auto` emit `tarpit_sink = "stealth"` and validate cleanly, and `haldir doctor` prints `sink=stealth`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p haldir-cli --test top_and_profiles`
  - Expected: FAIL.

- [ ] **Step 3: Implement CLI wiring, 21st Kani proof, and 16th fuzz target**
  - Keep `init.rs <= 300` lines and `doctor_cmd.rs <= 300` lines.
  - Add `verify_tarpit_sink_token_tamper_and_tetris_unwinnable` proving (a) 1-bit token tamper fails `decode_sink_token`, (b) `tetris_apply_move` never panics for symbolic `(rot, col)` on symbolic bounded board/score, and (c) `state.score < 10_000` always holds.
  - Add panic-free `fuzz/fuzz_targets/fuzz_tarpit_sink.rs` exercising `decode_sink_token`, `tetris_apply_move`, and `evaluate_tarpit_sink` across all 4 modes and asserting `PassiveOnlySanitizer::sanitize` holds on every output.

- [ ] **Step 4: Run CLI tests, fuzz metadata check, and invariants**
  - Run: `cargo test -p haldir-cli --test top_and_profiles --locked && cargo metadata --manifest-path fuzz/Cargo.toml --no-deps >/dev/null && ./scripts/check-agent-invariants.sh`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(cli,formal,fuzz): wire tarpit_sink profiles, 21st Kani proof, and 16th fuzz target"`

---

### Task 6: Public Docs with Academic Citations & Full Verification Gate

**Files:**
- Modify: `docs-site/src/content/docs/docs/detection.mdx`
- Modify: `docs-site/src/content/docs/docs/parallel-deception.mdx`
- Modify: `docs-site/src/content/docs/docs/benchmarks.mdx`
- Modify: `docs-site/src/pages/llms.txt.ts`
- Modify: `docs/design-docs/index.md`
- Modify: `docs/QUALITY_SCORE.md`
- Modify: `claude-progress.md`

- [ ] **Step 1: Update public docs & design-doc index with full `http.tarpit_sink` reference + Scientific References bibliography**
  - Document `http.tarpit_sink = "off" | "stealth" | "tetris" | "adaptive"`, `O(1)` stateless `BLAKE3` tokens, Prometheus metrics, 21 Kani proofs, and 16 fuzz targets.
  - Include explicit **Scientific References** citing all 7 studies from Spec §8 (*CHeaT* USENIX Security ’25, *OverThink* `arXiv:2502.02542`, *Overthinking Loops* `arXiv:2602.14798`, *Narrative Coherence* `arXiv:2611.22589`, *AgentTrap* `arXiv:2610.02869`, *Xie et al.* `arXiv:2609.08093`, and *Burgiel 1997* / *Hatetris*) with their measured findings.

- [ ] **Step 2: Run full mandatory verification gate & docs-site build**
  - Run: `./scripts/verify-all.sh && (cd docs-site && npm run build)`
  - Expected: `All Haldir verification gates completed successfully.` (exit 0) and Astro builds all pages cleanly with 0 errors.

- [ ] **Step 3: Commit**
  - `git commit -m "docs: document Cognitive Goal-Sink tarpit with peer-reviewed scientific citations"`
