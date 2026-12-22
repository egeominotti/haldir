# Haldir v0.3.5 Stack-Agnostic Red-Team Hardening — Design Spec

**Date:** 2026-12-22
**Branch:** `feat/v035-stack-agnostic-hardening`
**Crate Scope:** `crates/haldir-core`, `crates/haldir-http`, `README.md`, `AGENTS.md`, `docs/design-docs/{core-beliefs,index}.md`, `docs-site/`, `claude-progress.md`
**Core Principle:** **Strictly Stack-Agnostic** — every defense improvement applies uniformly across all HTTP/SSH/TCP backends (Bun/Node/Elysia/Next.js, Python/Django/FastAPI, Go, Rust, Ruby/Rails, Java/Spring, PHP/Laravel/WordPress, static/SPA). CMS/API profiles remain strictly optional opt-in presets, never core coupling.

---

## 1. Live Red-Team & Artex Evidence (`v0.3.4` Production Tests)

Two real autonomous AI offensive tests against production `v0.3.4` (`dmluxurybrands.com` and `modernist-shop.com`, including an autonomous Artex agent that exhausted its token budget and reported Haldir's synthetic decoy as its sole confirmed finding) surfaced five concrete, high-impact improvements:

1. **IPv6 `/128` User-Agent Rotation Gap (`crates/haldir-http/src/persist.rs`):** Under `nat_safe_inline_blocking = true`, a confirmed hard-canary trip from a native IPv6 address (`2001:b07:...`) recorded only `ActorKey::Session { ip, fingerprint }`, letting the attacker rotate User-Agent (`curl/8.0` ↔ `Mozilla/5.0`) on the exact same `/128` host to read non-canary endpoints until `nat_escalation_sessions = 3` tripped. Because IPv6 `/128` addresses are single-host (never IPv4 CGNAT), locking the `/128` immediately on Hit #1 closes UA-rotation completely while keeping other `/128` hosts in the same `/64` untouched until the `/64` threshold is reached.
2. **GET-Link Token Drop in Cognitive Goal-Sink (`crates/haldir-core/src/tarpit/sink_overthink_render.rs`):** The HTML `<nav><a href="{esc_ep}">` link omitted `?sync_token={esc_tok}`, so when Artex followed `/api/v2/verify-session` via `GET`, `step_stealth_sink` reset it to step `0` (`camo_echo`) instead of advancing it into `progress -> overthink -> cheat_loop -> tetris`.
3. **Cross-Stack Artifact Format Fidelity (`crates/haldir-core/src/exploit_traps/decoy.rs`):** Application log paths (`*.log`, `/wp-content/debug.log`, `/storage/logs/laravel.log`, `/actuator/logfile`), git configs (`/.git/config`), AWS credential files (`/.aws/credentials`), and YAML/TOML configs all emitted identical `.env` text (`# internal staging configuration`), while `readme.txt` emitted dated `1.x–4.x` versions with an obvious `* Build-Ref: <token>` line.
4. **Nonexistent-Slug `200 OK` Oracle Under Active Tarpit (`crates/haldir-http/src/standalone.rs`):** Artex probed `GET /wp-content/plugins/definitely-not-a-plugin-xyz/readme.txt` and `.../definitely-not-a-theme-xyz/readme.txt` while already tarpitted; `maybe_render_tarpitted_exploit_decoy` synthesized `200 OK` plugin readmes for arbitrary nonexistent slugs while static `.css`/`.js` returned `404`.
5. **Natural Slugs in REST User Decoy (`crates/haldir-http/src/internal_api_bait.rs`) & Stack-Agnostic Documentation:** Both pentests flagged randomized slugs (`editorial-<tok>`) in `wp_users_decoy` (even while accepting the decoy accounts as real), and the repository `README.md` / `AGENTS.md` / `core-beliefs.md` should explicitly codify Haldir's strictly stack-agnostic design invariant.

---

## 2. Approaches Considered & Selected

| Area | Selected Approach | Rejected Alternative & Why |
| --- | --- | --- |
| IPv6 `/128` UA-switch closure | In `persist.rs::maybe_escalate_nat_sessions`, when `nat_safe_inline_blocking` enqueues a confirmed `TarpitIp(Session { ip })` for a **native IPv6** address (`canon_ip.is_ipv6()`), immediately also apply `TarpitIp(ActorKey::Ip(canon_ip))` (keeping IPv6 `/64` `TarpitCidr` escalation at `threshold` and IPv4 `Session` isolation unchanged) | Changing `resolve_request_context` to `ActorKey::Ip` for all IPv6 would break `haldir-sentinel` `TargetScope::Session` CGNAT/session separation and existing tests |
| GET-navigable sink links | Append `?sync_token={esc_tok}` to `<a href>` in `sink_overthink_render.rs` and emit `"next_url"` alongside `"next_endpoint"` in JSON | Removing `"next_endpoint"` or changing form POST would break existing JSON/HTML clients and tests |
| Stack-agnostic decoys & anti-oracle | Split format-faithful Sans-IO renderers in `crates/haldir-core/src/exploit_traps/` (`*.log`, `/.git/config`, `/.aws/credentials`, `*.yaml`/`*.yml`, `*.toml`, `web.config`, `/actuator/env`, modern `readme.txt`) AND suppress tarpitted `readme.txt`/`changelog.txt` synthesis when `tarpit_sink != Off` so banned actors uniformly receive the Cognitive Goal-Sink | Maintaining a hardcoded CMS plugin allowlist would violate stack-agnosticism and bloat core |

---

## 3. Detailed Specification

### 3.1 Native IPv6 `/128` Immediate Tarpit (`crates/haldir-http/src/persist.rs`)
- In `maybe_escalate_nat_sessions`:
  - Guard unchanged: `if !policy.nat_safe_inline_blocking || threshold == 0 || policy.shadow_mode { return; }`, allowlist check unchanged (`if policy.is_allowlisted(canon_ip) { return; }`).
  - When `canon_ip.is_ipv6()` (note: `canonical_ip` already unwraps `::ffff:a.b.c.d` to `IpAddr::V4`, so `canon_ip.is_ipv6()` is strictly native IPv6!) and `!state.ban_table.has_active_ip_rule(canon_ip, now_ms)`:
    - Immediately apply & push `EnforcementCommand::new(EnforcementAction::TarpitIp { actor: ActorKey::Ip(canon_ip), ttl_secs }, canary_id, epoch_window, now_ms, ttl_secs)` and log structured audit `ipv6_host_tarpit_applied`.
  - Continue with the existing `/64` `TarpitCidr` escalation check (`active_session_count_for_cidr >= threshold`), so multi-device `/64` isolation remains 100% intact below `threshold` while single-device `/128` UA rotation is closed on Hit #1!
  - Formal alignment: `TarpitIp` for a non-allowlisted confirmed canary trip in non-shadow mode is already strictly within `HaldirSafety.tla` (`InvAllowlistProtected`, `InvTarpitReachable`, `InvCanaryRevocationMonotonic`, never emits `DropIp`).

### 3.2 GET-Navigable Cognitive Goal-Sink (`crates/haldir-core/src/tarpit/sink_overthink_render.rs`)
- In `render_html`: change `<nav><a href="{esc_ep}">Next checkpoint: {esc_ep}</a></nav>` to `<nav><a href="{esc_ep}?sync_token={esc_tok}">Next checkpoint: {esc_ep}</a></nav>`.
- In `render_json`: keep `"next_endpoint": ctx.next_endpoint` unchanged AND add `"next_url": format!("{}?sync_token={}", ctx.next_endpoint, ctx.sync_token)`.
- `PassiveOnlySanitizer::sanitize` continues to validate 100% of rendered payloads; relative `?sync_token=...` paths pass cleanly with zero external URLs.

### 3.3 Stack-Agnostic Format-Faithful Artifact Decoys (`crates/haldir-core/src/exploit_traps/`)
- Keep `decoy.rs <= 300` lines by placing path-format templates into a focused sibling submodule `crates/haldir-core/src/exploit_traps/decoy_artifacts.rs` (`<= 240` lines).
- `render_exploit_decoy_for_path` selects strictly passive, format-faithful output by normalized path:
  1. **Application / Runtime Logs** (`*.log`, `/actuator/logfile`, `/wp-content/uploads/wc-logs/*`): timestamped `[2026-12-22 ... UTC]` multi-line stack/worker error log (`text/plain; charset=utf-8`) embedding `aws_access_key_id`, `aws_secret_key`, and `bearer_token` naturally inside an S3/object-storage or upstream API client error trace (matching PHP/Laravel/Spring/generic service log style per path, never bare `.env` headers).
  2. **Git Config** (`/.git/config`): realistic INI `[core]`, `[remote "origin"]`, `[branch "main"]` referencing a relative/localhost or placeholder deploy token (`bearer_token`, zero outbound `http://`/`https://` URLs so `PassiveOnlySanitizer` stays 100% satisfied!).
  3. **AWS Credentials** (`/.aws/credentials`): realistic INI `[default]` / `[staging]` block with `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token = {bearer_token}`.
  4. **YAML / TOML / JSON / XML Configs** (`*.yaml`, `*.yml`, `*.toml`, `/actuator/env`, `/rails/info/properties`, `/web.config`): matching YAML, TOML, JSON, or XML structure embedding the canary tokens cleanly.
  5. **`.env*` Files**: realistic dotenv (`APP_ENV=staging`, `DB_HOST=127.0.0.1`, `AWS_ACCESS_KEY_ID=...`, `AWS_SECRET_ACCESS_KEY=...`, `API_BEARER_TOKEN=...`).
  6. **Documentation / Changelog (`*/readme.txt`, `*/changelog.txt`)**: current-era 2025–2026 metadata (`Requires at least: 6.6`, `Tested up to: 6.9`, `Requires PHP: 8.2`), realistic modern version numbers (well-known slug baselines or `5.x–9.x` modern range, never 2019 `1.x–4.x` for major packages), varied slug-hashed descriptions, and subtle `* Package verification digest: {bearer_token}` instead of `* Build-Ref:`.
- Every single branch flows exclusively through `PassiveOnlySanitizer::sanitize` (zero external URLs, zero active payloads).

### 3.4 Anti-Oracle Uniform Tarpit Routing & Natural REST User Slugs (`crates/haldir-http/src/`)
- In `standalone.rs::maybe_render_tarpitted_exploit_decoy`: when `policy.http.tarpit_sink != TarpitSinkMode::Off`, return `None` for `/readme.txt` and `/changelog.txt` paths so already-tarpitted actors probing arbitrary nonexistent slugs (like `/wp-content/plugins/definitely-not-a-plugin-xyz/readme.txt`) receive the uniform Cognitive Goal-Sink instead of a synthesized `200 OK` plugin title!
- In `internal_api_bait.rs::render_wp_users_decoy_with`: set `"slug": "editorial"` and `"slug": "catalog"` (clean, non-random slugs) while keeping `"link": format!("{origin}/author/editorial/{tok_a}/")` and `"{origin}/author/catalog/{tok_b}/"` so following `link` still trips the verifiable route canary immediately.

### 3.5 Strictly Stack-Agnostic Constitution (`README.md`, `AGENTS.md`, `core-beliefs.md`, `docs-site/`)
- Add an explicit, prominent **Strictly Stack-Agnostic** section/belief to `README.md`, `AGENTS.md`, `docs/design-docs/core-beliefs.md`, and `docs-site/src/content/docs/docs/{index,waf-sinks}.mdx` documenting that Haldir protects any HTTP/SSH/TCP backend equally and that stack presets are strictly optional opt-in templates.

---

## 4. Constraints & Verification

- Every `crates/**/src/**/*.rs` file MUST stay `<= 300` lines (`./scripts/check-agent-invariants.sh`).
- `unsafe_code = "forbid"`, `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` outside `#[cfg(test)]`, pure Sans-IO `haldir-core`, single `SafeDeceptionPayload(` constructor, zero mocks, zero `ring`.
- Full `./scripts/verify-all.sh` (8/8 invariants, Clippy `-D warnings`, workspace tests, TLA+ `everystate` + trace refinement, 200-seed DST, Honeyval `0.0000` FP) + `(cd docs-site && npm run build)`.
