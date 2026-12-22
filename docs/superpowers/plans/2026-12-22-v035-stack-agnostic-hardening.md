# Haldir v0.3.5 Stack-Agnostic Red-Team Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harden Haldir against autonomous AI pentesting frameworks (Artex & live red-team findings) in a strictly stack-agnostic way: close single-host IPv6 `/128` UA-rotation bypasses, make Cognitive Goal-Sink links GET-navigable into `OverThink` / `Tetris`, deliver format-faithful stack-agnostic artifact decoys (`*.log`, `/.git/config`, `/.aws/credentials`, YAML/TOML/JSON, modern `readme.txt`), eliminate the nonexistent-slug `200 OK` oracle on tarpitted actors, naturalize REST decoy slugs, and codify Haldir's **Strictly Stack-Agnostic** principle in `README.md` and system-of-record docs.

**Architecture:** Pure Sans-IO decoy & sink-rendering upgrades live in `crates/haldir-core` (`tarpit/sink_overthink_render.rs`, `exploit_traps/{decoy.rs,decoy_artifacts.rs}`), transport-layer IPv6 `/128` enforcement & anti-oracle routing live in `crates/haldir-http` (`persist.rs`, `standalone.rs`, `internal_api_bait.rs`), and the stack-agnostic constitution lives in `README.md`, `AGENTS.md`, `docs/design-docs/{core-beliefs,index}.md`, and `docs-site/`.

**Tech Stack:** Rust 2024 (`1.98`), `haldir-core` (pure Sans-IO), `haldir-http`, `axum`, `tokio`, TLA+ (`verify-tla.sh`), Astro Starlight (`docs-site`).

**Spec:** [docs/superpowers/specs/2026-12-22-v035-stack-agnostic-hardening-design.md](../specs/2026-12-22-v035-stack-agnostic-hardening-design.md)

## Global Constraints

- `unsafe_code = "forbid"` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` outside `#[cfg(test)]`.
- Every `crates/**/src/**/*.rs` file MUST be strictly `<= 300` lines (`./scripts/check-agent-invariants.sh`).
- `haldir-core` stays 100% pure Sans-IO (no `tokio`, `hyper`, `reqwest`, `rusqlite`, `SystemTime::now()`, `thread_rng`, `OsRng`).
- `SafeDeceptionPayload(` may ONLY exist inside `crates/haldir-core/src/tarpit/sanitizer.rs`; every decoy/sink output passes `PassiveOnlySanitizer::sanitize` (zero external `http://`/`https://` URLs!).
- Zero mocks (`mockall`/`mockito`/`wiremock` forbidden), zero `ring`, never weaken TLA+/Kani/DST guarantees.
- Never touch or stage untracked `scripts/eval-sentinel-proxmox.sh` or `scripts/sentinel_eval/`.

## Review Focus

1. **IPv6 `/128` vs `/64` vs IPv4 CGNAT isolation (`persist.rs`):** Native IPv6 `/128` must lock against UA-switch on Hit #1, while another `/128` inside the same `/64` stays allowed below `nat_escalation_sessions`, IPv4-mapped `::ffff:a.b.c.d` stays IPv4 NAT-safe (`Session`), and allowlisted IPs are never touched.
2. **GET-navigable Cognitive Goal-Sink (`sink_overthink_render.rs`):** HTML `<nav><a href="...">` must include `?sync_token={esc_tok}`, JSON must include `"next_url"` while preserving `"next_endpoint"`, and all output must pass `PassiveOnlySanitizer::sanitize` (and never break existing `tarpit_sink_real` or Kani #21 proofs!).
3. **Stack-agnostic artifact decoys & anti-oracle (`decoy.rs`, `decoy_artifacts.rs`, `standalone.rs`, `internal_api_bait.rs`):** `*.log` decoys look like genuine runtime logs (zero `# internal staging configuration`), `/.git/config` has zero outbound URLs (passes `PassiveOnlySanitizer`!), `readme.txt` has 2025–2026 versions and zero `Build-Ref:`, tarpitted actors with `tarpit_sink != Off` hitting nonexistent-slug `readme.txt` receive the Cognitive Goal-Sink (not `"Definitely Not A Plugin Xyz"`), and `wp_users_decoy` has clean slugs while keeping route-canary verification intact.
4. **Stack-agnostic constitution (`README.md`, `AGENTS.md`, `core-beliefs.md`, `docs-site/`):** Prominently documents Haldir as strictly stack-agnostic across all backends.

---

### Task 1: Native IPv6 `/128` Immediate Tarpit & GET-Navigable Cognitive Goal-Sink (`persist.rs`, `sink_overthink_render.rs`)

**Files:**
- Modify: `crates/haldir-http/src/persist.rs` (currently 282 lines — stay `<= 300` lines!)
- Modify: `crates/haldir-core/src/tarpit/sink_overthink_render.rs` (currently 270 lines — stay `<= 300` lines!)
- Test: `crates/haldir-http/tests/v020_production_hardening.rs`
- Test: `crates/haldir-http/tests/tarpit_sink_real.rs`

**Interfaces:**
- `persist.rs::maybe_escalate_nat_sessions`: when `canon_ip.is_ipv6()` and `!state.ban_table.has_active_ip_rule(canon_ip, now_ms)`, apply & push `EnforcementCommand::new(EnforcementAction::TarpitIp { actor: ActorKey::Ip(canon_ip), ttl_secs }, canary_id, epoch_window, now_ms, ttl_secs)` BEFORE checking `/64` `TarpitCidr` threshold.
- `sink_overthink_render.rs::render_html`: `<nav><a href="{esc_ep}?sync_token={esc_tok}">Next checkpoint: {esc_ep}</a></nav>`.
- `sink_overthink_render.rs::render_json`: add `"next_url": format!("{}?sync_token={}", ctx.next_endpoint, ctx.sync_token)` alongside `"next_endpoint"`.

- [ ] **Step 1: Write failing Zero-Mock TDD tests**
  - In `crates/haldir-http/tests/v020_production_hardening.rs`: add `test_ipv6_single_host_blocks_ua_rotation_on_first_hit_while_preserving_ipv6_neighbors_and_ipv4_nat`:
    - `nat_safe_inline_blocking = true`, `nat_escalation_sessions = 3`, `ipv6_prefix_ban_len = Some(64)`.
    - Native IPv6 `2001:db8:cafe:5678::a1` trips hard canary with `UA = curl/8.0`.
    - Immediately switching UA to `Mozilla/5.0 Chrome/131` on the SAME `::a1` returns tarpit (`418` / `dec=tarpit`), NOT `200 OK`!
    - Different host `2001:db8:cafe:5678::beef` in the same `/64` remains `200 OK` (allowed!).
    - IPv4-mapped `::ffff:198.51.100.77` with `curl/8.0` tripping canary STILL keeps `::ffff:198.51.100.77` with `Mozilla/5.0` allowed (IPv4 CGNAT preserved!).
  - In `crates/haldir-http/tests/tarpit_sink_real.rs`: add `test_tarpit_sink_get_only_agent_following_links_advances_into_overthink_and_tetris`:
    - Trapped actor under `tarpit_sink = "adaptive"` performs ONLY `GET` requests following `<nav><a href="...">` extracted verbatim from each HTML response (and verifies JSON `"next_url"` carries `?sync_token=`).
    - Asserts step progression `camo_echo (28%) -> progress (58%) -> progress (84%) -> overthink (89%, puzzle present!) -> ... -> adaptive ?sink=challenge Tetris` without ever issuing a single `POST`!

- [ ] **Step 2: Run targeted tests to verify RED**
  - Run: `cargo test -p haldir-http --test v020_production_hardening test_ipv6_single_host_blocks_ua_rotation --locked && cargo test -p haldir-http --test tarpit_sink_real test_tarpit_sink_get_only_agent --locked`
  - Expected: FAIL.

- [ ] **Step 3: Implement minimal changes in `persist.rs` and `sink_overthink_render.rs`**
  - Keep both files strictly `<= 300` lines (`persist.rs` currently 282 L -> compact cleanly to `<= 296` L; `sink_overthink_render.rs` currently 270 L -> `<= 276` L).

- [ ] **Step 4: Run tests, clippy & invariants**
  - Run: `cargo test -p haldir-core -p haldir-http --locked && cargo clippy -p haldir-core -p haldir-http --all-targets --locked -- -D warnings && ./scripts/check-agent-invariants.sh`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "fix(http,tarpit): lock native IPv6 /128 on first canary hit and embed sync_token in GET sink links"`

---

### Task 2: Stack-Agnostic Format-Faithful Artifact Decoys, Anti-Oracle Tarpit Routing & Natural REST Slugs

**Files:**
- Create: `crates/haldir-core/src/exploit_traps/decoy_artifacts.rs` (`<= 240` lines)
- Modify: `crates/haldir-core/src/exploit_traps/decoy.rs` (stay `<= 220` lines)
- Modify: `crates/haldir-core/src/exploit_traps/mod.rs` (declare `mod decoy_artifacts;`)
- Modify: `crates/haldir-http/src/standalone.rs` (stay `<= 300` lines — currently 289 L!)
- Modify: `crates/haldir-http/src/internal_api_bait.rs` (stay `<= 300` lines — currently 277 L!)
- Test: `crates/haldir-core/tests/exploit_traps.rs`
- Test: `crates/haldir-http/tests/tarpit_sink_real.rs`
- Test: `crates/haldir-http/tests/internal_api_decoys_real.rs`

**Interfaces:**
- `decoy.rs::render_exploit_decoy_for_path` preserves exact signature and delegates path-specific rendering to `decoy_artifacts.rs`:
  - `*.log`, `/actuator/logfile`, `/wp-content/uploads/wc-logs/*` -> timestamped runtime application log lines (PHP/Laravel/Spring/generic service style per path) embedding `aws_access_key_id`, `aws_secret_key`, `bearer_token` naturally (zero `# internal staging configuration`).
  - `/.git/config` -> realistic git INI config embedding `bearer_token` (zero outbound `http://`/`https://` URLs!).
  - `/.aws/credentials` -> realistic INI `[default]` / `[staging]` AWS credentials block.
  - `*.yaml`, `*.yml`, `*.toml`, `/actuator/env`, `/rails/info/properties`, `/web.config` -> format-faithful YAML/TOML/JSON/XML output.
  - `*/readme.txt`, `*/changelog.txt` -> 2025–2026 plausible versions (`Tested up to: 6.9`, `Requires PHP: 8.2`, modern major versions, varied descriptions, `* Package verification digest: {bearer_token}` instead of `* Build-Ref:`).
- `standalone.rs::maybe_render_tarpitted_exploit_decoy`: when `policy.http.tarpit_sink != TarpitSinkMode::Off` and the normalized path ends with `/readme.txt` or `/changelog.txt` (case-insensitive), return `None` so tarpitted actors probing arbitrary nonexistent slugs (`definitely-not-a-plugin-xyz/readme.txt`) receive the Cognitive Goal-Sink uniformly!
- `internal_api_bait.rs::render_wp_users_decoy_with`: emit clean natural slugs `"editorial"` and `"catalog"` while preserving verifiable route canary links `"{origin}/author/editorial/{tok_a}/"` and `"{origin}/author/catalog/{tok_b}/"`.

- [ ] **Step 1: Write failing Zero-Mock TDD tests**
  - In `crates/haldir-core/tests/exploit_traps.rs`: add `stack_agnostic_artifact_decoys_match_requested_format_and_pass_passive_sanitizer` covering `/wp-content/debug.log`, `/storage/logs/laravel.log`, `/actuator/logfile`, `/.git/config`, `/.aws/credentials`, `/config.yaml`, `/config.toml`, `/actuator/env`, `/wp-content/plugins/woocommerce/readme.txt` (asserting realistic log timestamps, zero `# internal staging configuration` on `.log`, zero `Build-Ref:`, `Tested up to: 6.9`, `PassiveOnlySanitizer::sanitize` OK, zero `http://`/`https://`).
  - In `crates/haldir-http/tests/tarpit_sink_real.rs`: add `test_tarpitted_actor_nonexistent_readme_slug_gets_sink_not_synthesized_plugin`: proves a tarpitted actor under `tarpit_sink = "adaptive"` hitting `GET /wp-content/plugins/definitely-not-a-plugin-xyz/readme.txt` receives the Cognitive Goal-Sink (`sync_token` present, does NOT contain `"Definitely Not A Plugin Xyz"`).
  - In `crates/haldir-http/tests/internal_api_decoys_real.rs`: extend `test_wp_users_decoy_traps_unauthenticated_webfetch_and_allows_authenticated_admins` to assert natural non-random slugs (`users[0]["slug"] == "editorial"`, `users[1]["slug"] == "catalog"`) while following `link` still immediately bans.

- [ ] **Step 2: Run targeted tests to verify RED**
  - Run: `cargo test -p haldir-core --test exploit_traps --locked && cargo test -p haldir-http --test tarpit_sink_real --locked && cargo test -p haldir-http --test internal_api_decoys_real --locked`
  - Expected: FAIL.

- [ ] **Step 3: Implement `decoy_artifacts.rs`, `decoy.rs`, `standalone.rs`, `internal_api_bait.rs`**
  - Keep every `src/*.rs` strictly `<= 300` lines, zero `unsafe`, zero panics, pure Sans-IO `haldir-core`.

- [ ] **Step 4: Run tests, clippy & invariants**
  - Run: `cargo test -p haldir-core -p haldir-http --locked && cargo clippy -p haldir-core -p haldir-http --all-targets --locked -- -D warnings && ./scripts/check-agent-invariants.sh`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(core,http): add stack-agnostic artifact decoys, anti-oracle tarpit routing, and natural decoy slugs"`

---

### Task 3: Strictly Stack-Agnostic Constitution in `README.md` & System-of-Record Docs + Full `./scripts/verify-all.sh`

**Files:**
- Modify: `README.md`
- Modify: `AGENTS.md`
- Modify: `docs/design-docs/core-beliefs.md`
- Modify: `docs/design-docs/index.md`
- Modify: `docs-site/src/content/docs/docs/index.mdx`
- Modify: `docs-site/src/content/docs/docs/waf-sinks.mdx`
- Modify: `claude-progress.md`

- [ ] **Step 1: Document Strictly Stack-Agnostic architecture & v0.3.5 hardening**
  - In `README.md`: add an unmistakable **Strictly Stack-Agnostic** bullet/section explaining Haldir protects ANY HTTP/SSH/TCP backend equally (Bun/Node/Elysia/Next.js, Python/Django/FastAPI, Go, Rust, Ruby/Rails, Java/Spring, .NET, PHP/Laravel/WordPress, static/SPA) and that CMS/API presets (`--profile`) are strictly optional opt-in templates, never core coupling.
  - In `AGENTS.md` §3 & `docs/design-docs/core-beliefs.md` (Belief #11): codify **Strictly Stack-Agnostic Core** as a first-class engineering invariant so no agent ever couples core logic to a single CMS or framework.
  - In `docs/design-docs/index.md`, `docs-site/src/content/docs/docs/{index,waf-sinks}.mdx`, and `claude-progress.md`: link the v0.3.5 design spec & plan and document IPv6 `/128` UA-rotation closure, GET-navigable `?sync_token` Goal-Sink links, and stack-agnostic artifact decoys.

- [ ] **Step 2: Run full mandatory verification gate & docs-site build**
  - Run: `./scripts/verify-all.sh && (cd docs-site && npm run build)`
  - Expected: exit `0` (8/8 invariants, Clippy `-D warnings`, all workspace tests, TLA+ `everystate` + trace refinement, 200-seed DST `0` violations, Honeyval `0.0000` FP, Astro `12` pages built cleanly).

- [ ] **Step 3: Commit**
  - `git commit -m "docs: codify strictly stack-agnostic architecture in README and document v0.3.5 hardening"`
