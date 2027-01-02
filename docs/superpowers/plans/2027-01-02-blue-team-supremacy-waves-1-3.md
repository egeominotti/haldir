# Haldir Blue-Team Supremacy (Waves 1–3) Implementation Plan

> **For agentic workers:** Executing inline (native) under `superpowers:executing-plans`, `superpowers:test-driven-development`, `AGENTS.md`, and `verification-before-completion`.

**Goal:** Close every verified defensive-layer delta between Haldir `v0.3.30` and the 277-repo / 3,779-Sigma-rule AI Blue Team ecosystem across three clean-architecture waves: (1) MITRE ATT&CK/ATLAS/D3FEND + Rich OCSF 1.1.0 + Native Defender MCP Server + STIX 2.1 + Sigma pack, (2) Web/Linux SigmaHQ parity + Inbound Threat-Intel EDL Sync + BLAKE3/ML-DSA-65 Signed Forensic Ledger, and (3) Opt-in Pure Sans-IO AI/LLM Prompt Injection & MCP Tool-Poisoning Guard (Linux + `@haldir/edge` WASM).

**Architecture:** All classifiers, parsers, formatters, STIX/MCP/ledger/AI-guard logic live as 100% pure Sans-IO modules in `haldir-core` (zero I/O, zero async, zero clocks/RNG, zero `unsafe`). Network/storage/CLI adapters live in `haldir-enforce`, `haldir-http`, `haldir-edge-core`, and `haldir-cli`. Every `crates/**/src/**/*.rs` file stays `<= 300` lines.

**Tech Stack:** Rust workspace (`haldir-core`, `haldir-enforce`, `haldir-http`, `haldir-edge-core`, `haldir-cli`), `blake3`, `fips204` (ML-DSA-65), `serde_json`, `ipnet`, `reqwest`, `axum`, `cargo-fuzz`, Bun (`packages/haldir-edge`).

**Spec:** `/Users/kernelvoid/.gemini/antigravity-cli/brain/5546543d-2b76-4905-8271-8179ff5cca89/blue_team_delta_report.md`

## Global Constraints

- Zero Mocks (`mockall`, `mockito`, `wiremock` forbidden). Use real SQLite WAL tempfiles, real loopback HTTP listeners, and real stdio pipes.
- Every `crates/**/src/**/*.rs` file `<= 300` lines.
- `unsafe_code = "forbid"` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` outside `#[cfg(test)]`.
- Zero `ring` dependency; NIST PQ crypto (`fips204` ML-DSA-65, `aws-lc-rs`) only.
- `SafeDeceptionPayload(` remains exclusively inside `crates/haldir-core/src/tarpit/sanitizer.rs`.
- `allowlist_cidrs` precedence is unconditional across Defender MCP writes, STIX 2.1 export, and inbound Threat-Intel EDL sync (Kani-proven).
- Every new untrusted parser/decoder gets a panic-free `fuzz/fuzz_targets/` binary.
- `./scripts/check-agent-invariants.sh`, `./scripts/verify-all.sh`, and Proxmox KVM E2E (`--purge`) must pass before completion.

## Review Focus

1. **Defender MCP write safety:** Read-only by default; `--allow-actions` must reject allowlisted targets, reject `ttl_secs == 0` or `> max_ban_ttl_secs`, reject malformed JSON-RPC > 256 KiB without panicking, and log every write to SQLite WAL.
2. **STIX 2.1 & Inbound EDL allowlist invariance:** Neither STIX 2.1 export nor inbound EDL sync may ever include or ban an IP/CIDR covered by `allowlist_cidrs`, including IPv4-mapped IPv6 (`::ffff:x.x.x.x`).
3. **OAST & Suspicious-UA zero-FP:** `OastCallbackProbe` must match strict DNS label boundaries (e.g. `foo.oast.pro` matches, `toast.pro` or `roast.live` does NOT); `SuspiciousUserAgent` must never flag browsers, `curl`, `python-requests`, `Googlebot`, or uptime probes.
4. **Tamper-evident ledger verification:** Modifying a single byte of any exported report/event/STIX file or swapping event order must cause `haldir verify-bundle` to fail closed with a typed error.
5. **AI Guard zero-FP on normal chat:** Ordinary English/Italian discussions *about* prompt injection, code reviews, or XML/Markdown must never false-positive; only structural role-token smuggling, Unicode tag/bidi smuggling (`U+E0000..U+E007F`), compound override+exfil patterns, or `<IMPORTANT>` MCP tool-poisoning payloads trigger.

---

### Task 1 (Wave 1A): Pure Sans-IO MITRE ATT&CK / ATLAS / D3FEND + Rich OCSF 1.1.0 + Report Matrix

**Files:**
- Create: `crates/haldir-core/src/mitre.rs`
- Modify: `crates/haldir-core/src/lib.rs`, `crates/haldir-core/src/correlator.rs`
- Modify: `crates/haldir-enforce/src/sinks/alerts_format.rs`
- Create: `crates/haldir-cli/src/report/mitre.rs`
- Modify: `crates/haldir-cli/src/report/mod.rs`, `crates/haldir-cli/src/report/render.rs`
- Test: `crates/haldir-core/tests/mitre_and_stix.rs`

**Interfaces:**
- Produces: `haldir_core::{MitreFramework, MitreRef, classify_audit_mitre, classify_action_mitre, classify_campaign_mitre}`, `CoordinatedCampaign::mitre_techniques`, `ForensicReport::mitre_coverage`.

- [ ] Write failing unit/integration tests for MITRE ATT&CK/ATLAS/D3FEND mapping, OCSF `attacks[]`/`observables[]`, and report MITRE matrix.
- [ ] Implement `mitre.rs`, wire into `correlator.rs`, upgrade `format_ocsf`, and add `report/mitre.rs`.
- [ ] Run `cargo test -p haldir-core -p haldir-enforce -p haldir-cli --locked` + `./scripts/check-agent-invariants.sh`.

### Task 2 (Wave 1B): Native Defender-Facing Blue-Team MCP Server (`haldir mcp`)

**Files:**
- Create: `crates/haldir-core/src/mcp_defender.rs`, `crates/haldir-core/src/mcp_defender_tools.rs`
- Create: `crates/haldir-cli/src/mcp_cmd/mod.rs`, `crates/haldir-cli/src/mcp_cmd/handlers.rs`, `crates/haldir-cli/src/mcp_cmd/actions.rs`
- Modify: `crates/haldir-cli/src/cli.rs`, `crates/haldir-cli/src/lib.rs`, `crates/haldir-cli/src/main.rs`
- Create: `fuzz/fuzz_targets/fuzz_mcp_defender.rs` (register in `fuzz/Cargo.toml`)
- Test: `crates/haldir-cli/tests/mcp_defender_real.rs`

**Interfaces:**
- Consumes: Task 1 MITRE classifier, Task 3 STIX exporter (or wired cleanly), `SqliteStore`, `HaldirConfig`, `correlate_audit_records`.
- Produces: `haldir mcp [--config PATH] [--allow-actions] [--max-ban-ttl-secs N]`, `haldir_core::mcp_defender::{McpAccessPolicy, McpJsonRpcRequest, McpJsonRpcResponse, McpToolDef, parse_mcp_request, defender_tool_catalog}`.

- [ ] Write failing Zero-Mock stdio tests in `crates/haldir-cli/tests/mcp_defender_real.rs`.
- [ ] Implement pure Sans-IO MCP protocol + CLI stdio server + fuzz target.
- [ ] Verify read-only default blocks writes, `--allow-actions` respects `allowlist_cidrs` & TTL cap, and `cargo check --manifest-path fuzz/Cargo.toml --bins` passes.

### Task 3 (Wave 1C): STIX 2.1 Bundle Export + Official SigmaHQ Rule Pack

**Files:**
- Create: `crates/haldir-core/src/stix.rs`
- Create: `crates/haldir-http/src/stix_feed.rs`
- Modify: `crates/haldir-http/src/lib.rs`, `crates/haldir-http/src/admin_ops.rs`, `crates/haldir-http/src/blocklist_feed.rs` (share `verify_feed_auth`)
- Modify: `crates/haldir-cli/src/cli_args.rs` (`ReportFormatArg::Stix2`), `crates/haldir-cli/src/report/mod.rs`
- Create: `deploy/sigma/haldir_{canary_trip,ai_agent_tarpit,zero_rule_waf,cross_ip_credential_replay,tetragon_kernel_rce,beacon_dom_canary,ai_guard_prompt_injection}.yml`
- Test: `crates/haldir-core/tests/mitre_and_stix.rs`, `crates/haldir-http/tests/stix_feed_real.rs`

**Interfaces:**
- Produces: `haldir_core::stix::{StixBundleInput, render_stix_bundle_json}`, `GET /_haldir/admin/stix-bundle.json`, `haldir report --format stix2`, `deploy/sigma/*.yml`.

- [ ] Write failing tests for STIX 2.1 deterministic IDs, MITRE `attack-pattern` relationships, allowlist exclusion, HTTP `200`/`304`/`401` endpoint, and Sigma YAML validation.
- [ ] Implement `stix.rs`, `stix_feed.rs`, CLI format, and `deploy/sigma/*.yml`.
- [ ] Verify all tests & invariants pass.

### Task 4 (Wave 2A): Web/Proxy/Linux SigmaHQ Zero-FP Detection Parity

**Files:**
- Create: `crates/haldir-core/src/exploit_traps/oast.rs`
- Modify: `crates/haldir-core/src/exploit_traps/{mod,patterns,scalar,simd}.rs`, `crates/haldir-core/src/decoys/mod.rs`
- Modify: `crates/haldir-core/src/waf/{mod,header_values}.rs` (`WafFindingKind::SuspiciousUserAgent`)
- Modify: `crates/haldir-cli/src/{tetragon_detect,tetragon_policy}.rs`, `deploy/tetragon/haldir-anti-rce-privesc.yaml`
- Test: `crates/haldir-core/tests/exploit_traps.rs`, `crates/haldir-core/tests/zero_rule_waf.rs`, `crates/haldir-cli/tests/tetragon_anti_rce_real.rs`

- [ ] Write failing tests for OAST domains (positive + zero-FP negative like `toast.pro`), F5 BIG-IP `/mgmt/tm/util/bash`, `SuspiciousUserAgent` (offensive toolkits & base64 C2 UA vs browsers/curl/Googlebot), and Tetragon Linux persistence writes (`/etc/ld.so.preload`, `/etc/sudoers`, `/etc/cron.d/`, `/etc/systemd/system/`).
- [ ] Implement cleanly keeping every file `<= 300` lines; verify `fuzz_exploit_traps` & `fuzz_waf` compile and pass.

### Task 5 (Wave 2B + 2C): Inbound Threat-Intel EDL Sync + BLAKE3/ML-DSA-65 Signed Forensic Ledger

**Files:**
- Create: `crates/haldir-core/src/policy/threat_intel.rs`, `crates/haldir-core/src/threat_intel.rs` (with Kani proof!)
- Modify: `crates/haldir-core/src/policy/enforce.rs`, `crates/haldir-core/src/policy/mod.rs`
- Create: `crates/haldir-enforce/src/threat_intel_sync.rs`
- Modify: `crates/haldir-enforce/src/lib.rs`, `crates/haldir-cli/src/runtime_background.rs`
- Create: `fuzz/fuzz_targets/fuzz_threat_intel_feed.rs`
- Create: `crates/haldir-core/src/ledger.rs`
- Create: `crates/haldir-cli/src/report/bundle.rs`
- Modify: `crates/haldir-cli/src/cli.rs` (`--bundle` on `Report` + `VerifyBundle` subcommand), `crates/haldir-cli/src/main.rs`
- Test: `crates/haldir-enforce/tests/threat_intel_sync_real.rs`, `crates/haldir-cli/tests/forensic_bundle_real.rs`

- [ ] Write failing Zero-Mock tests: real loopback EDL server feeding `ThreatIntelFeedSync` (ETag 304, allowlist immunity, stale removal, max_entries cap) AND signed forensic bundle export + tamper-detection failure test.
- [ ] Implement `threat_intel`, `threat_intel_sync`, `ledger`, `bundle`, and fuzz target.
- [ ] Verify all tests, Kani proof compiles, and invariants pass.

### Task 6 (Wave 3A): Opt-In Pure Sans-IO AI/LLM Prompt Injection & MCP Tool-Poisoning Guard

**Files:**
- Create: `crates/haldir-core/src/waf/ai_guard.rs`
- Modify: `crates/haldir-core/src/policy/waf.rs` (`AiGuardConfig`), `crates/haldir-core/src/waf/mod.rs`
- Modify: `crates/haldir-http/src/{inline_waf,auth_check}.rs` (or `waf_eval`), `crates/haldir-cli/src/check_cmd.rs`
- Modify: `crates/haldir-edge-core/src/{config,waf_eval,inspect}.rs`, `packages/haldir-edge/src/types.ts`
- Create: `fuzz/fuzz_targets/fuzz_ai_guard.rs`
- Test: `crates/haldir-core/tests/ai_guard.rs`, `crates/haldir-http/tests/ai_guard_real.rs`, `packages/haldir-edge/tests/`

- [ ] Write failing tests for Unicode tag/bidi smuggling, chat role-token smuggling, system-prompt exfiltration, MCP `<IMPORTANT>` tool poisoning, AND extensive zero-FP benign chat/code corpus.
- [ ] Implement `ai_guard.rs`, wire into `haldir-http`, `haldir-cli check`, `haldir-edge-core`, and `@haldir/edge` WASM (`scripts/build-wasm.sh` + `bun test`).
- [ ] Verify all tests, fuzz target, and invariants pass.

### Task 7: Final Whole-Branch Review, Full Verification Suite, Proxmox KVM E2E & Docs Sync

- [ ] Run `./scripts/verify-all.sh` (TLA+, Clippy, workspace tests, loom, DST, eval, invariants, test-ops, fuzz bins).
- [ ] Rebuild `@haldir/edge` WASM + run `bun test` in `packages/haldir-edge` & `packages/haldir-beacon`.
- [ ] Dispatch fresh review subagent to audit the full diff against the Review Focus & `haldir-security-audit`.
- [ ] Run ephemeral Proxmox KVM Linux 6.12 E2E verifying every new Wave 1–3 feature live on Linux, then `--purge` VM!
- [ ] Update `ARCHITECTURE.md`, `feature_list.json`, `claude-progress.md`, and `docs-site` if requested.
