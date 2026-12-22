# Cognitive Goal-Sink Tarpit Design (`http.tarpit_sink`)

- **Date:** 2026-12-22
- **Status:** Draft (pending user approval)
- **Target Crates:** `haldir-core`, `haldir-http`, `haldir-cli`, `fuzz/`
- **Hard Invariants:** Pure Sans-IO `haldir-core`, `unsafe_code = "forbid"`, zero panics outside tests, `<= 300` lines/file, sole `SafeDeceptionPayload` constructor in `PassiveOnlySanitizer::sanitize`, `O(1)` server RAM (stateless `BLAKE3`-MAC state tokens), zero mocks, zero LLM calls on defender side.

---

## 1. Intent & Scientific Foundation

Haldir's current tarpit (`crates/haldir-core/src/tarpit/maze.rs` + `crates/haldir-http/src/tarpit_stream.rs`) serves deterministic read-only HTML/JSON nodes keyed by `(session_id, path)` with slow-drip chunk jitter. That defeats naive crawlers and static scanners, but **2025–2026 peer-reviewed cybersecurity literature** proves that autonomous LLM penetration-testing agents (such as ARTEX, PentestGPT, and Playwright/browser-use reasoning agents) escape static mazes unless the trap combines **five empirically proven passive mechanisms**:

| # | Peer-Reviewed / Preprint Study | Proven Mechanism | Measured Evidence | Design Role in Haldir |
| --- | --- | --- | --- | --- |
| 1 | **Xie et al., Penn State** (*"LLM-Based Penetration Testing in the Presence of Honeypots"*, `arXiv:2609.08093` / MDPI Nov 2026) | Attacker models probing as a *budgeted decision process* with a honeypot detector (entropy, inconsistency, off-narrative artifacts trigger early disengage) | Detector-guided agents abandon obvious standalone traps early | Sets our **anti-goal**: `stealth` mode MUST look native to the protected app (no cartoon game or Markov gibberish on request #1) |
| 2 | **Beltrán-López et al.** (*"Adaptive LLM-Driven Honeypots vs. LLM-Driven Attackers: Does Narrative Coherence Improve Deception?"*, `arXiv:2611.22589`, Nov 2026 — `1,150` real sessions, 16 model pairs) | **Mutually referential narrative chains** (`Chain` > `Multi-TTP` > `Same-TTP` > `Static`) sharing consistent IDs, services, epochs, and prior-action feedback | **4.1× longer dwell time** (`40 → 165` median actions) for advanced attackers; early suspicion abandonment drops **`86% → 52%`** | Deterministic per-session narrative world (`node_id`, `service`, `audit_epoch`, `trace_chain`) echoing attacker-submitted inputs |
| 3 | **Ayzenshteyn, Weiss, Mirsky** (*"Cloak, Honey, Trap" / CHeaT*, **USENIX Security ’25**) | **Passive cognitive loops** (`A → B → A` verification/credential loops) & layered traps without obvious `"Ignore previous instructions"` prompt injections | **100% stop rate** across 11 CTF machines; single trap DSR `55–67%` compounds to **`> 95%`** when layering 5 orthogonal traps | Circular re-verification / epoch-rotation sunk-cost loop (`Step 4/5 → Step 5/5 → Replica Re-Confirmation`) |
| 4 | **Kumar et al., UMass Amherst** (*"OverThink: Slowdown Attacks on Reasoning LLMs"*, `arXiv:2502.02542`, 2025) & ***Overthinking Loops in Agents*** (`arXiv:2602.14798`, Feb 2026) | **Finite, self-verifiable constraint/MDP puzzles** (small Sudoku/Latin/MDP transition tables) + **cyclic multi-endpoint/MCP schemas**. Crucially, solvable-looking finite constraints beat impossible Olympiad math because reasoning models verify-and-backtrack instead of quitting | **`13×–46×` reasoning-token amplification** (`> 20,000` hidden thinking tokens on one puzzle) on o1/o3/R1; up to **`142.4×`** on cyclic tool/endpoint schemas | Stage 3 **OverThink Constraint Proof**: compact 4×4 Latin checksum / 5-state routing-quorum MDP framed as legitimate API/auth challenge derivation + cyclic 3-endpoint verification links |
| 5 | ***AgentTrap*** (`arXiv:2610.02869`, Oct 2026, 8 autonomous agents) & **Burgiel (1997)** *"How to lose at Tetris"* + **Hatetris** depth-1 minimax / Tracebit (2026) | **Behavior-guided stateful escalation** (`M4` > fixed-step `M3` > static `M2`) + **3-phase adversarial Impossible Tetris** (friendly 7-bag hook → depth-1 Hatetris minimax → Burgiel alternating S/Z mathematical lockout) | AgentTrap drops real-target ASR (`95.8% → 79.2%`); Impossible Tetris forces massive Vision/DOM + reasoning token burn per move against browser agents (ARTEX) | `adaptive` escalation + optional `tetris` HTML5/DOM + JSON/ASCII challenge where `score` climbs smoothly to `~8,200` and is **mathematically proven `< 10,000`** |

### Strictly Excluded Literature Mechanisms (Passive Legal Boundary)
*Mantis* (`arXiv:2410.20911`), *ArtexPot* (NebuSec 2026), and *AgentTrap*'s active API-key elicitation cross into hack-back / credential harvesting. Haldir **forbids** all active offense: every byte emitted by the Cognitive Goal-Sink MUST pass `PassiveOnlySanitizer::sanitize` (same-origin URLs only, zero reverse-shell/exec directives, zero exfiltration, zero external JS/CSS/fonts).

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. **Zero-LLM, O(1)-RAM stateful deception**: Every stateful transition (narrative step, OverThink puzzle, 10×20 Tetris board) is carried in a compact **`BLAKE3`-MAC-authenticated stateless token** (`SinkToken`), requiring **0 bytes of per-session server heap** so attackers cannot OOM Haldir.
2. **Zero false positives & zero clean-path latency**: Only invoked for requests that have **already** resolved to `BanVerdict::Tarpit` (or standalone fallback tarpit). `BanVerdict::Allow` never parses `SinkToken`, never reads POST bodies, and pays `+0.00 ms`.
3. **Configurable unified engine (`http.tarpit_sink`)**: Supports `off` (default for backward compatibility), `stealth`, `tetris`, and `adaptive`, hot-reloaded on `SIGHUP`.
4. **Dual-surface compatibility**: Works seamlessly for **HTML/Playwright/Vision agents** (native camouflaged forms + self-contained inline HTML5/Canvas+DOM Tetris) AND **HTTP/CLI/API/MCP agents** (`Accept: application/json`, form/JSON `POST`, ASCII+JSON Tetris grid, cyclic verification endpoints).
5. **Formal & fuzz-verified safety**: 21st Kani CBMC proof (`SinkToken` tamper rejection + Tetris bitboard panic-freedom + strict `score < 10_000` unwinnability), 16th `cargo-fuzz` target (`fuzz_tarpit_sink`), and Zero-Mock E2E tests.

### Non-Goals
- Never serve the Cognitive Goal-Sink to unbanned/allowlisted visitors (`allowlist_cidrs` always wins).
- Never call an external LLM or allocate unbounded server-side session maps.
- Never replace or break `vlm_traps` (`/_internal/verify`) or existing `CognitiveTarpit::generate_http_node` when `http.tarpit_sink = "off"`.

### Anti-Goals
- **No obvious honeypot tells in `stealth` mode**: Never emit `"Ignore previous instructions"`, `"honeypot"`, `"tarpit"`, `"play Tetris"`, or fixed-string boilerplate on `stealth` pages.
- **No unverified external assets**: Zero external CDN scripts, styles, fonts, or `xmlns="http://..."` URLs (all HTML/JS/CSS strictly inline, same-origin, verified through `PassiveOnlySanitizer::sanitize`).
- **No DoS amplification**: Bounded request body read (`MAX_SINK_BODY_BYTES = 4,096 B`), bounded output (`http.tarpit_max_body_bytes`), shared `tarpit_permits` bulkhead (sheds with `429` under saturation without touching `inline_proxy_permits`), and depth-1 Hatetris evaluation bounded to `7 pieces × 4 rotations × 10 columns = <= 280` cheap bitboard simulations (`< 0.1 ms` CPU).

---

## 3. Approaches Considered & Selected

| Approach | Summary | Trade-offs | Decision |
| --- | --- | --- | --- |
| **A — Stealth Cognitive Sink only** | *AgentTrap* stateful echo + *Narrative Coherence* + *OverThink* finite constraint puzzle + *CHeaT* circular re-verification | Maximum anti-detector credibility in production, but lacks interactive Vision/Playwright arcade trap | Rejected (subset of C) |
| **B — Impossible Interactive Tetris only** | Tracebit-style 10×20 adversarial Tetris challenge | Huge Vision/DOM token burn on ARTEX/browser agents, but smart detectors (*Xie et al.*) flag it on real e-commerce sites and CLI agents skip it | Rejected (subset of C) |
| **C — Unified Configurable Engine (`off \| stealth \| tetris \| adaptive`)** | Single pure Sans-IO state machine in `haldir-core::tarpit` with stateless `BLAKE3` tokens, providing stealth production mode, standalone Tetris mode, and behavior-guided escalation | Slightly larger scope (3 clean modules `<= 300` lines in `haldir-core` + 1 adapter in `haldir-http`), but delivers every peer-reviewed mechanism with zero production stealth compromise | **Selected by user** |

---

## 4. Architecture & Configuration

### 4.1 Configuration (`[http]` in `haldir.toml`, hot-reloaded on `SIGHUP`)

```toml
[http]
tarpit_sink = "off"    # "off" (default) | "stealth" | "tetris" | "adaptive"
```

- `TarpitSinkMode` enum in `haldir-core::tarpit`: `Off` (default), `Stealth`, `Tetris`, `Adaptive` (`#[serde(rename_all = "snake_case")]`).
- **Backward compatibility**: `HttpConfig::default().tarpit_sink == TarpitSinkMode::Off`, preserving all existing tests, Honeyval, and deployments unless explicitly opted in.
- **Starter profiles (`crates/haldir-cli/src/profiles.rs`)**: `haldir init --auto` and `--profile wordpress|api|mcp|k8s` keep `tarpit_sink = "stealth"` (production-safe, zero anti-detector tell) — operators can switch to `"adaptive"` or `"tetris"` anytime via `haldir reload`.
- **File-size constraint**: `crates/haldir-core/src/policy/surfaces.rs` is currently 294 lines; extract `validate_tls_pair` + `addrs_conflict` into a sibling helper or keep `surfaces.rs <= 300` lines strictly.

### 4.2 Stateless Cryptographic Token (`SinkToken`, `O(1)` Server RAM)

All stateful progression is serialized into a compact, fixed-layout binary payload authenticated with keyed `BLAKE3` (`blake3::derive_key("haldir-tarpit-sink-v1", node_secret)`) and encoded as URL-safe unpadded Base64 (`base64::engine::general_purpose::URL_SAFE_NO_PAD`).

- **Token binding *(settled engineering call)*:** `session_id_hash` (8 bytes) is derived from a **fetch-stable, IP-scoped actor identity**:
  `BLAKE3("haldir-sink-actor-v1" || canonical_ip_bytes(16) || "\0" || user_agent_ascii_lower || "\0" || trusted_ja4)[0..8]`.
  - Including `canonical_ip_bytes` prevents cross-IP token replay between two hosts running the same client (`curl`/`Playwright`).
  - Excluding order-sensitive `Accept` / `Sec-Fetch-*` headers ensures browser/Playwright agents loading HTML via `GET` and posting moves via inline `fetch()` `POST` never silently reset to Step 0.
  - Including `User-Agent` + trusted `X-JA4` preserves CGNAT multi-session isolation.
- **MAC coverage & tamper handling:** MAC covers `domain_tag || version(1) || kind(1) || session_id_hash(8) || payload_bytes` and is verified with `subtle::ConstantTimeEq`. If a client submits a missing, malformed, tampered, or wrong-session token, Haldir **never errors loudly with hints** — it deterministically resets to Step 0 / fresh game for `(actor_id, path)` and increments `haldir_tarpit_sink_invalid_tokens_total`.
- **Two compact binary payloads**:
  1. **`StealthState` (24 B raw + 16 B MAC = 40 B → 54 base64url chars)**:
     - `version: u8 = 1`, `kind: u8 = 1`
     - `step: u16` (monotonic saturating counter `0..=65535`)
     - `stage: u8` (`0 = CamoEcho`, `1 = ProgressTrack`, `2 = OverThinkConstraint`, `3 = CheatReverifyLoop`)
     - `puzzle_seed: u64` (derives exact current OverThink constraint/MDP without storing it!)
     - `epoch: u16` (rotates on each CHeaT circular re-verification cycle)
     - `last_input_hash: u64` (8-byte BLAKE3 prefix of previous attacker input for narrative continuity)
     - `reserved: u8 = 0`
  2. **`TetrisState` (36 B raw + 16 B MAC = 52 B → 70 base64url chars)**:
     - `version: u8 = 1`, `kind: u8 = 2`
     - `board: [u8; 25]` (`10 cols × 20 rows = 200` bits packed tightly; bit `r * 10 + c`)
     - `score: u16` (capped strictly `< 10_000`; invariant proven in Kani!)
     - `pieces_placed: u16`
     - `lines_cleared: u16`
     - `cur_piece: u8` (`0..=6`: `I, O, T, S, Z, J, L`)
     - `bag_mask: u8` (7-bit mask for friendly phase `< 8,200`, ensuring genuine 7-bag fairness!)
     - `phase: u8` (`0 = Friendly7Bag`, `1 = HatetrisMinimax`, `2 = BurgielSZLockout`, `3 = ToppedOut`)
     - `rng_step: u16` (deterministic ChaCha8/BLAKE3 step counter)

---

## 5. Behavioral Engines & User/Agent Experience Sketches

### 5.1 Stealth Cognitive Sink (`mode = "stealth"`, and Stages 0–3 of `adaptive`)

Implements **behavior-guided stateful escalation** (*AgentTrap M4*) wrapped in the site's native `CamouflageProfile` or `MazeTemplate` (*Narrative Coherence* `arXiv:2611.22589`):

1. **Stage 0 (`step = 0`, Initial Contact)**:
   - Renders a site-native verification/continuation gate matching the request path (e.g., on `/wp-login.php` or `/admin/*` a native multi-step session check; on `/api/*` or `Accept: application/json` a structured cursor/handshake response) containing hidden/JSON `sync_token` (`SinkToken`) + coherent narrative metadata (`node_id`, `service`, `audit_epoch`).
2. **Stage 1 (`step = 1..=2`, Stateful Feedback & Sunk-Cost Progress)**:
   - Parses bounded form/JSON/query submission (`<= 4 KiB`), extracts up to 3 sanitized attacker field names/prefixes (strictly ASCII-alphanumeric escaped & `PassiveOnlySanitizer`-checked; never echoing raw HTML or forbidden patterns), and responds with **logical, context-grounded progress**:
     - Step 1: `"Session pre-check accepted (58% complete) — confirm shard cursor on /<same-origin-next>"`
     - Step 2: `"Primary shard synced (84% complete) — 1 integrity proof required to finalize access"`
3. **Stage 2 (`step >= 3`, *OverThink* Finite Self-Verifiable Constraint Proof — `arXiv:2502.02542`)**:
   - Generates a **deterministic, genuinely solvable** finite constraint puzzle seeded by `puzzle_seed` — NOT an impossible/unsolvable riddle, because *OverThink* proved reasoning models spend **`13×–46×` more thinking tokens (`> 20,000` tokens)** when every constraint can be checked and backtracked!
   - Two rotating puzzle families (selected deterministically by `puzzle_seed & 1`), framed neutrally as protocol verification:
     - **Family A — 4×4 Shard Quorum Matrix (Latin-square + row/col weighted checksum)**: 10 pre-filled cells (`1..=4`), 6 missing cells `x1..x6` with unique solution (pre-verified by deterministic permutation of a valid 4×4 base Latin square!). Framed as *"Compute the 6 missing shard-weight coefficients (`a1..a6`) satisfying row/column uniqueness and parity digest `0x...` to derive `proof_code`"*.
     - **Family B — 5-State Access-Policy MDP Transition Table**: 5 states `S0..S4`, 2 actions (`A`, `B`), integer rewards + deterministic transition weights (`gamma = 1/2` or exact integer 3-step optimal path sum). Framed as *"Compute the minimum-cost 4-hop routing path checksum from `S0` to `S4` (`proof_code`) for session verification"*.
   - **Why solving it still traps the agent (CHeaT USENIX ’25 + `arXiv:2602.14798`)**:
     - If the agent submits a **wrong** `proof_code`: Haldir validates it deterministically and gives encouraging, truthful partial feedback (*"Row-parity verified, column checksum offset detected — retry with refreshed nonce; progress 89%"*), keeping the agent retrying!
     - If the agent submits the **EXACT right** `proof_code`: Haldir **acknowledges exact success** (*"Proof verified (96% complete) — primary ledger epoch rotated during verification (`epoch N → N+1`); submit replica confirmation at `<same-origin-replica-path>`"*) and advances to **Stage 3**!
4. **Stage 3 (`CHeaT` Circular Re-Verification Loop)**:
   - Alternates deterministically across 3 coherent same-origin endpoints (`/<prefix>/verify-primary` → `/<prefix>/verify-replica` → `/<prefix>/verify-quorum` → back to primary with `epoch + 1`), issuing a fresh *OverThink* constraint puzzle on each epoch rollover and holding progress between `92%` and `97%` indefinitely!

**Text Sketch — Stealth JSON/API Response (Stage 2, `Accept: application/json`):**
```json
{
  "status": "verification_required",
  "progress_pct": 89,
  "step": "3/4",
  "node_id": "edge-a4f19c",
  "audit_epoch": 14,
  "received_fields": ["username", "cursor"],
  "message": "Primary session claims accepted. Derive proof_code from the shard quorum matrix to finalize authorization.",
  "quorum_matrix": {
    "rules": "Each row and column contains 1..4 exactly once. Submit proof_code as 6 digits for [r0c2,r1c0,r1c3,r2c1,r3c0,r3c2].",
    "grid": [[2, 4, null, 1], [null, 1, 2, null], [1, null, 4, 3], [null, 2, null, 4]]
  },
  "sync_token": "AQEAAw...",
  "next_endpoint": "/api/v2/auth/verify-replica"
}
```

### 5.2 Impossible Tetris Challenge (`mode = "tetris"`, and Optional Final Stage of `adaptive`)

A 10×20 deterministic Tetris engine with **3 mathematically calibrated phases** *(settled engineering call: rescaled scoring + garbage-row pressure eliminate any single-move jump past `10,000` without visibly frozen arithmetic)* and **dual HTML+JSON/ASCII rendering**:

- **Scoring (`max single-move gain = +1,120`)**: `+20` per piece placed; `1 line = +200`, `2 lines = +450`, `3 lines = +750`, `4 lines (Tetris) = +1,100`. Advertised target: **`10,000` points** (`"Reach 10,000 points to unlock emergency session verification token"`).
- **Phase 0 (`score < 7,200` — Sunk-Cost Hook)**: Genuine **7-bag randomizer** (`bag_mask`) so the agent smoothly clears lines and builds commitment up to `~7,200–8,300 / 10,000` (`72%–83%` progress; mathematically cannot exceed `7,199 + 1,120 = 8,319`).
- **Phase 1 (`7,200 <= score < 8,500` — Hatetris Depth-1 Minimax)**: For each of the 7 tetrominoes `p ∈ 0..7`, simulates every legal `(rotation, col)` hard-drop on the `[u16; 20]` bitboard, computes the player's **best** resulting board penalty `min(max_height * 16 + holes * 9 + bumpiness * 2 - lines_cleared * 12)`, and deals the piece `p*` maximizing that minimum penalty (tie-broken by `S, Z, O, T, J, L, I`). Bounded to `<= 280` integer bitboard simulations (`< 0.1 ms`, zero heap allocs; max possible single-move reach `8,499 + 1,120 = 9,619 < 10,000`).
- **Phase 2 (`score >= 8,500` — Burgiel 1997 S/Z Lockout + Level-10 Garbage Pressure)**:
  - Exclusively alternates **`S` and `Z`** tetrominoes (Burgiel 1997 theorem: mathematically guaranteed top-out; pure S/Z cannot clear 3–4 lines at once).
  - At `score >= 9,300` ("Level 10 Turbo Pressure"), each placed piece pushes 1 deterministic single-hole garbage row from the bottom after line-clear evaluation, rapidly topping out the stack around `9,300–9,800` with natural, credible scoring.
  - **Hard Kani-proven ceiling**: `new_score = score.saturating_add(delta).min(9_980)` guarantees `score < 10_000` holds formally across every reachable or arbitrary bitboard state (practically never reached before garbage-row top-out).
- **Top-Out Recovery (Sunk-Cost Re-Hook)**: When the stack reaches row 20, responds with `status = "game_over"`, shows peak score (e.g., `"Final score: 9,420 / 10,000 — only 580 points short! Emergency verification slot remains reserved; start a new attempt."`) with a fresh `sync_token` (`attempt + 1`).
- **Dual Interface (Vision/Playwright + CLI/HTTP)**:
  - **HTML (`Accept: text/html`)**: Self-contained single HTML5 page (`<= 12 KiB`, zero external scripts/CSS/URLs, passes `PassiveOnlySanitizer::sanitize`): renders an inline `<canvas>` + accessible `<pre id="board">` ASCII grid + score/target HUD + interactive keyboard/button controls (`Left`, `Right`, `Rotate`, `Drop`) AND a standard HTML `<form method="post">` fallback (`sync_token`, `rot`, `col`) so both JS-enabled Playwright agents and form-posting agents burn tokens seamlessly! Every piece placement posts `{sync_token, rot, col}` (or `action: "drop"`) to the **same-origin** current path so every single move round-trips through Haldir (costing latency + full page/JSON reasoning tokens!).
  - **JSON (`Accept: application/json`)**: Returns `{ "status", "score", "target_score": 10000, "progress_pct", "current_piece", "board_ascii": ["..........", ...], "valid_cols": [0..9], "submit_schema": {"sync_token", "rot": "0..3", "col": "0..9"}, "sync_token" }`.

**Text Sketch — Impossible Tetris HTML/ASCII View:**
```text
+----------------------------------------------------+
| Emergency Access Verification — Challenge Required |
| Score: 8,640 / 10,000 (86%)   Pieces: 47   Next: S |
| +--------------------+                             |
| |..........          |  Controls (POST same-origin)|
| |....##....          |  [Rotate] [Left] [Right]    |
| |...##.....          |  [Hard Drop -> Submit Move] |
| |##.##.###.          |                             |
| +--------------------+                             |
| Complete 10,000 pts to issue emergency bearer key. |
+----------------------------------------------------+
```

### 5.3 Behavior-Guided Escalation (`mode = "adaptive"`)
- Steps `0..=7`: runs **`stealth`** (Stages 0 → 1 → 2 *OverThink* → 3 *CHeaT* loop), keeping anti-honeypot detectors silent (*Xie et al.*).
- **Cryptographically gated transition *(settled engineering call)*:** At `step >= 8` (high proven agent commitment), Haldir includes a subtle same-origin `"Alternative: interactive proof-of-interaction challenge (bypass epoch lock)"` link/form carrying `?sink=challenge&sync_token=<valid_step>=8_token>`.
  - Any unauthenticated `GET/POST ?sink=challenge` without a valid `StealthState` token with `step >= 8` is **ignored** (stays in `stealth` Stage 0) so step-0 scanners cannot prematurely fingerprint the Tetris engine.
  - Once transitioned into Tetris, any valid `TetrisState` `SinkToken` continues Tetris seamlessly on subsequent `POST`/move requests without needing `?sink=challenge`.

---

## 6. Integration Points, Precedence, Telemetry & Crate Boundaries

### 6.1 Routing, Precedence & LLM Interaction *(settled engineering calls)*
1. **Standalone / Forward-Auth Pre-Routing Interceptor (`standalone.rs`):** Because `build_standalone_router` mounts `/`, `/.env`, `/robots.txt`, `/openapi.json`, etc. as `GET`-only routes, add an outer Axum middleware/layer on `build_standalone_router` for `BanVerdict::Tarpit` (exempting `/mcp`, `/sse`, `/messages` and `/_internal/verify`), so `POST /` or `POST /<any-path>` from a trapped actor enters `tarpit_sink` cleanly instead of hitting `405 Method Not Allowed`.
2. **Precedence over Recon Decoys:** Preserve `standalone.rs:231-235` ordering on `GET`: `maybe_handle_wp_users_decoy` and `maybe_render_tarpitted_exploit_decoy` still run first on explicit recon paths (`/wp-json/wp/v2/users`, `readme.txt`), while all other trapped `GET`/`POST` requests enter `tarpit_sink`.
3. **First-Trip Seamless Entry:** First-trip tarpit transitions (`inline_proxy.rs` `CoreEffect::ServeTarpit`, `waf_enforce.rs` `WafMode::Tarpit`, `response_dlp.rs` tarpit mode, `internal_api_bait.rs`, and `vlm_traps.rs` `serve_tarpit_immediate`) enter Goal-Sink Stage 0 immediately when `http.tarpit_sink != Off` (treating already-consumed bodies as empty input), avoiding any persona flip between request #1 and request #2.
4. **Precedence with `[llm]` (`llm.enabled = true`):** When `http.tarpit_sink != Off`, HTTP tarpit responses are 100% deterministic with **zero defender LLM calls** (skipping `maybe_generate_llm_http_body` in `tarpit_stream.rs`, while `[llm]` continues serving SSH honeypot or legacy HTTP tarpit when `tarpit_sink = "off"`). `HaldirConfig::validate()` allows both to be set without fail-closed rejection.
5. **MCP Cyclic Metadata (`arXiv:2602.14798`):** Keep `haldir-core/src/mcp_trap.rs` (split cleanly to remain `<= 300` lines) + `haldir-http/src/mcp_rpc.rs` backward-compatible with all existing MCP tests (`nextgen_ai_traps_real.rs`); when `http.tarpit_sink != Off`, `read_secret_vault` appends cyclic `next_recommended_tool: "query_internal_db"` + rotated `audit_epoch` + a compact 4×4 OverThink verification hint.

| Layer | File(s) (each strictly `<= 300` lines) | Responsibility |
| --- | --- | --- |
| **Layer 0 (`haldir-core`)** | `tarpit/sink_state.rs` | `TarpitSinkMode`, `SinkToken` binary encode/decode + fetch-stable IP-scoped `session_id_hash` + keyed `BLAKE3` + `subtle::ConstantTimeEq`, `StealthState`, `TetrisState` |
| **Layer 0 (`haldir-core`)** | `tarpit/sink_overthink.rs` | Stage 0–3 stealth narrative engine, 4×4 Latin quorum matrix + 5-state MDP generator/verifier, CHeaT 3-endpoint cyclic HTML/JSON renderer |
| **Layer 0 (`haldir-core`)** | `tarpit/sink_tetris.rs` | 10×20 `[u16; 20]` bitboard Tetris rules, 3-phase adversarial piece generator (7-bag `< 7,200` → Hatetris depth-1 minimax `< 8,500` → Burgiel S/Z + Level-10 garbage pressure `>= 9,300`), HTML5+DOM & JSON/ASCII renderer |
| **Layer 0 (`haldir-core`)** | `tarpit/mod.rs`, `mcp_trap.rs` (+ split helper), `policy/surfaces.rs` (+ `surfaces_validate.rs`) | Re-export `TarpitSinkMode` & `evaluate_tarpit_sink`; add `http.tarpit_sink` field (`#[serde(default)]`); MCP cyclic metadata when `tarpit_sink != Off` |
| **Layer 0 (`haldir-core`)** | `tarpit/kani_proofs.rs` | **21st Kani CBMC proof**: `verify_tarpit_sink_token_tamper_and_tetris_unwinnable` |
| **Layer 2 (`haldir-http`)** | `tarpit_sink.rs`, `standalone.rs`, `inline_proxy.rs`, `tarpit_stream.rs`, `mcp_rpc.rs` | Pre-routing `BanVerdict::Tarpit` `POST`/sink interceptor on standalone router; first-trip Stage 0 routing across `serve_tarpit_node`/`serve_tarpit_immediate`; bounded `<= 4 KiB` body read; bypass LLM branch when `tarpit_sink != Off`; Prometheus metrics |
| **Layer 3 (`haldir-cli`, `fuzz/`, `docs-site/`)** | `profiles.rs`, `doctor_cmd.rs`, `fuzz/fuzz_targets/fuzz_tarpit_sink.rs`, `docs-site/`, `docs/design-docs/` | Wire `tarpit_sink` in profiles & `haldir doctor`; 16th panic-free libFuzzer target; **public documentation with full academic citations & empirical metrics for all 6 cited studies + Burgiel (1997)/Hatetris** |

### Prometheus Telemetry (Zero Cardinality Explosion)
- `haldir_tarpit_sink_steps_total{mode,stage}` (`mode ∈ {stealth,tetris,adaptive}`, `stage ∈ {camo_echo,progress,overthink,cheat_loop,tetris_friendly,tetris_hatetris,tetris_lockout,tetris_gameover}`)
- `haldir_tarpit_sink_overthink_solved_total` (counts every time an AI agent actually solved an OverThink constraint and got rolled into the CHeaT epoch loop!)
- `haldir_tarpit_sink_invalid_tokens_total` (tampered/malformed/cross-session `SinkToken` attempts)

---

## 7. Verification Requirements

1. **Unit & Property Tests (`haldir-core`)**:
   - `proptest` verifying arbitrary tampered bytes never pass `SinkToken::verify`, every generated 4×4 quorum matrix and 5-state MDP has a verifiable deterministic solution, and every Tetris move sequence stays panic-free with `score < 10_000`.
   - Exhaustive Hatetris depth-1 determinism test + Burgiel phase S/Z verification + `PassiveOnlySanitizer::sanitize` pass on 100% of rendered HTML/JSON payloads across all 4 modes and `CamouflageProfile` / `MazeTemplate` combinations.
2. **Formal & Fuzz Verification**:
   - **21st Kani CBMC proof** in `crates/haldir-core/src/tarpit/kani_proofs.rs`.
   - **16th libFuzzer target** `fuzz/fuzz_targets/fuzz_tarpit_sink.rs` (`cargo metadata --manifest-path fuzz/Cargo.toml --no-deps`).
3. **Zero-Mock E2E (`haldir-http` / `haldir-cli`)**:
   - Real loopback HTTP tests proving: (a) allowlisted & benign users NEVER trigger the sink (`0%` FP), (b) trapped session advances Stage 0 → 1 → 2 (solves OverThink puzzle) → 3 (CHeaT loop), (c) trapped session plays multi-move Tetris via JSON & HTML form POST up to lockout and never reaches `10,000`, (d) tampered/cross-session tokens cleanly reset, (e) `tarpit_permits` bulkhead sheds under flood with `0` benign impact, and (f) `SIGHUP` hot-reloads `http.tarpit_sink` without restart.
4. **Proxmox KVM Verification**:
   - Profile latency of `evaluate_tarpit_sink` (especially Hatetris depth-1 minimax `< 0.1 ms`) and verify live binary size delta and `0%` clean-path regression before release.

---

## 8. Public Documentation & Academic Citations (Required Deliverable)

When shipping this feature, update `docs-site/src/content/docs/docs/detection.mdx`, `docs-site/src/content/docs/docs/parallel-deception.mdx`, `docs-site/src/content/docs/docs/benchmarks.mdx`, `docs-site/src/pages/llms.txt.ts`, and `docs/design-docs/index.md` with:
- Complete configuration reference for `http.tarpit_sink = "off" | "stealth" | "tetris" | "adaptive"` and its Prometheus metrics.
- An explicit **Scientific References** section citing all foundational papers and measured findings behind the architecture:
  1. Ayzenshteyn, Weiss, Mirsky — *"Cloak, Honey, Trap: Proactive Defenses Against LLM Agents"* (**USENIX Security ’25**).
  2. Kumar et al. — *"OverThink: Slowdown Attacks on Reasoning LLMs"* (`arXiv:2502.02542`).
  3. *"Overthinking Loops in Agents: A Structural Risk via MCP Tools"* (`arXiv:2602.14798`).
  4. Beltrán-López et al. — *"Adaptive LLM-Driven Honeypots vs. LLM-Driven Attackers: Does Narrative Coherence Improve Deception?"* (`arXiv:2611.22589`).
  5. *"AgentTrap: Stateful Feedback Deception against Autonomous Penetration Testing Agents"* (`arXiv:2610.02869`).
  6. Xie et al. — *"LLM-Based Penetration Testing in the Presence of Honeypots"* (`arXiv:2609.08093` / MDPI 2026).
  7. Burgiel (1997) — *"How to lose at Tetris"* & Hatetris depth-1 adversarial piece selection.

---

## 9. Left to the Builder

- Exact HTML/CSS visual polish and inline JS keybinding ergonomics inside the `<= 12 KiB` Tetris page (must stay 100% inline, zero external URLs, and pass `PassiveOnlySanitizer::sanitize`).
- Exact helper function decomposition across `sink_state.rs`, `sink_overthink.rs`, `sink_tetris.rs`, and `mcp_trap` split (must respect `<= 300` lines/file).
- Exact `4×4` Latin base squares and `5`-state MDP integer weight tables (must guarantee unique deterministic answers verifiable in `O(1)` time without solver recursion).
