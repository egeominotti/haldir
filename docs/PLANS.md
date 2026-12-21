# Execution Plans & Release Tracker — Haldir

Defines how Haldir manages multi-step plans, enforces formal-first changes, promotes review findings into mechanical checks, and tracks active `v0.2.18` and historical release milestones.

## 1. Plan Lifecycle

1. **Draft**: Scope the problem, verify ground-truth code paths (`verify-findings`), and record non-trivial designs under `docs/superpowers/specs/` or `docs/superpowers/plans/`.
2. **Active**: Decompose into bounded slices in [feature_list.json](../feature_list.json) with explicit runnable `verification` commands. Start every slice with `"passes": false`.
3. **Verified**: Execute the slice's verification commands + `./scripts/verify-all.sh`. Only flip `"passes": true` after fresh green execution output.
4. **Archived**: Record verified outcomes in [claude-progress.md](../claude-progress.md), update [docs/QUALITY_SCORE.md](QUALITY_SCORE.md) and [CHANGELOG.md](../CHANGELOG.md), and keep `docs/design-docs/index.md` synced.

## 2. Formal-First Change Playbook

Required for any change affecting containment FSM transitions, allowlist/XDP precedence, router permits/LLM budgets, tarpit reachability, or outbox semantics:

1. **Model first**: Update `formal/tla/HaldirSafety.tla`, `formal/tla/HaldirRouter.tla`, and/or `formal/tla/HaldirSafetyTrace.tla` and run `./scripts/verify-tla.sh` (TLC + real Rust trace refinement via `crates/haldir-sim/examples/export_tla_trace.rs`).
2. **Prove failing case first**: Add a failing Zero-Mock test, `proptest`, `haldir-sim` DST scenario, or `#[kani::proof]` harness.
3. **Implement minimally**: Stay within `<= 300` lines per `crates/**/src/**/*.rs`, obey the inward crate DAG in [ARCHITECTURE.md](../ARCHITECTURE.md), and keep secrets out of TOML/logs.
4. **Verify end-to-end**: Run `./scripts/verify-all.sh` and confirm 0 warnings / 0 errors.

## 3. Promoting Review Feedback Into Mechanical Checks

Whenever code review, red-team audits, or incident triage surfaces a repeatable failure class:

| Failure Class | Where to Promote the Mechanical Guard |
| --- | --- |
| Forbidden crate, `ring` leak, or mock dependency | `deny.toml` + `./scripts/check-agent-invariants.sh` |
| Parser crash, OOB slice, or DoS input | Panic-free fuzz target in `fuzz/fuzz_targets/` + Zero-Mock regression test |
| Concurrency deadlock, race, or lock-order bug | `crates/haldir-cli/tests/concurrency_stress.rs` + `ARCHITECTURE.md` lock-order contract |
| State-machine or allowlist bypass | `formal/tla/*.tla` invariant + `#[kani::proof]` + `haldir-sim` DST assertion |
| Structural repo/doc drift or oversized file | `./scripts/check-agent-invariants.sh` (e.g., 300-line cap, Harness check #8) |

## 4. Release Milestone Tracker (`v0.2.5` → `v0.2.18`)

| Milestone | Scope | Status | Evidence / Tracking |
| --- | --- | --- | --- |
| **`v0.2.18` — Peer-to-Peer Threat Federation ("Herd Immunity")** | Isolated `http.peer_listen_addr` (`/_haldir/ingest/peer-sync` + `/healthz` only), `enforce.{peer_urls,peer_secret_env,peer_timeout_ms}` (`PeerSyncEnforcer`), strict timestamp-bound `v2` HMAC (±300s), loop-free `status = 'delivered'` SQLite WAL persistence (survives restarts + `haldir unban`), receiver `allowlist_cidrs` precedence + `shadow_mode`, 18th Kani proof, `haldir doctor` `peers=` / `peer_bind` warning, Prometheus/TUI counters | Completed (`passes: true`) | `peer_federation.rs`, `peer_federation_e2e.rs`, `verify-all.sh` |
| **`v0.2.17` — Zero-Dictionary Structural Webshell & Probe Traps** | Zero-alloc structural W^X / path-stutter / `.php.{suspected,bak,…}` / `.env.*` / `.sql*` / `0x<hex>.php` grammar (`structural.rs`), pure Sans-IO bounded `ScriptProbeGuard` (`waf.script_probe_threshold = 6`, `ScriptProbeFlood`, WP core/admin zero-FP exemptions, IPv6 `/64` prefix keying), inline upstream `404` `NotFoundProbeFlood`, WAF NAT escalation (`waf_enforce.rs`), 17th Kani proof, `fuzz_waf` + `haldir top` `Probe:` | Completed (`passes: true`) | `exploit_traps.rs`, `zero_rule_waf.rs`, `zero_rule_waf_real.rs`, `verify-all.sh` |
| **`v0.2.16` — IPv6 `/64` `TarpitCidr` Escalation, `doctor` Service Perms & Docs Sync** | `EnforcementAction::TarpitCidr` + IPv6 `/64` privacy-rotation NAT escalation (`BanTable` LPM, XDP `PASS_TO_TARPIT`, SQLite unban, boot rehydration), `HaldirSafety.tla` + 16th Kani proof, `haldir doctor` non-root `svc_perms` check, full docs/ledger/docs-site sync (`v0.2.7`→`v0.2.16`) | Completed (`passes: true`) | `zero_rule_waf.rs`, `cidr_and_xdp_real.rs`, `v020_production_hardening.rs`, `update_doctor_status_real.rs`, `verify-all.sh` |
| **`v0.2.14–v0.2.15` — Linux 6.12 XDP Verifier, Expired Outbox Re-Arming, Cold-Boot Retry & 14-Domain E2E** | Fixed Linux 6.12 `R8 !read_ok` eBPF verifier rejection (`haldir-ebpf`), fixed expired outbox `ON CONFLICT DO UPDATE` re-arming (`ops_outbox.rs`), added bounded `[2s, 8s, 20s, 30s]` `auto-camouflage` boot retry (`camouflage_probe.rs`), built 14-domain Proxmox KVM E2E/chaos suite (`scripts/e2e-proxmox.sh`, 15/15 PASS on Linux 6.12) | Completed (`passes: true`) | `sqlite_wal_real.rs`, `nextgen_ai_traps_real.rs`, Proxmox KVM VM `907` (15/15 PASS, purged) |
| **`v0.2.12–v0.2.13` — Anti-0-Day Response DLP, Tetragon Anti-RCE & `haldir sandbox` W^X** | Inline Response Exfiltration/DLP guard (`response_dlp.rs`, 13th fuzz target `fuzz_response_dlp`, `haldir check --response-body`), `haldir tetragon emit-rce-policy` (`In` matcher for Linux 6.12 + 5× less BPF RAM, 6/6 live `SIGKILL` kills, 0% FP), pure-Rust zero-`unsafe` Landlock W^X `haldir sandbox -- <CMD>` | Completed (`passes: true`) | `response_dlp_real.rs`, `tetragon_anti_rce_real.rs`, `sandbox_exec_real.rs`, live prod `enforce` 0% FP |
| **`v0.2.7–v0.2.11` — Restart Persistence V3, Zero-FP Rate Guard, NAT Escalation & `everystate` CI** | SQLite V3 `runtime_counters` + `PersistentMetrics` + pending/delivered rehydration, `is_clean_static_asset_request` rate-guard exemption + `X-Original-Method` check, `classifier.nat_escalation_sessions` + boot rehydration escalation, zero-FP WP/env recon traps, Rust `everystate` TLA+ (`-48%` CI critical path) | Completed (`passes: true`) | `update_doctor_status_real.rs`, `v020_production_hardening.rs`, `zero_rule_waf.rs`, `verify-tla.sh` |
| **`v0.2.6` — HTTP/2 + HTTP/3 + WebSocket + Extended WAF** | `hyper-util` auto HTTP/1.0-1.1/2 (`h2`/`h2c`), `quinn`+`h3` QUIC/HTTP/3 (`aws-lc-rs`, zero `ring`) + `Alt-Svc`, WebSocket (`101`) pass-through, Zero-Rule WAF XXE/SSTI/NoSQLi + `multipart/form-data` | Completed (`passes: true`) | `protocols_llm_reload_real.rs`, `zero_rule_waf.rs`, `zero-ring` verified |
| **`v0.2.6` — PostgreSQL Decoy, 12 Fuzz Targets & HTTP LLM** | PostgreSQL wire v3 decoy (`haldir-decoy`), 4 decoy fuzz targets (12 total in CI), `DeceptionLlm::simulate_http` + SQLite V2 `llm_call_events` + real `defender_llm_calls` in `haldir report` | Completed (`passes: true`) | `decoy_services_real.rs`, `protocols_llm_reload_real.rs`, `report_forensics.rs` |
| **`v0.2.6` — XDP Telemetry, Multi-NIC & CIDR/Prefix Bans** | TLA+ & 15th Kani proof, `PerCpuArray<XdpStats, 1>` -> `haldir_xdp_packets_total`, `ebpf_interfaces` multi-NIC, `DropCidr` + `ipv6_prefix_ban_len` across `BanTable`/XDP/firewalls/sinks/CLI | Completed (`passes: true`) | `xdp_abi.rs`, `cidr_and_xdp_real.rs`, `day2_ops.rs` |
| **`v0.2.6` — Zero-Downtime TLS/Subsystem Reload & Day-2 CLI** | Live TCP+QUIC TLS cert rotation + `SshReloadHandle`/`DecoyReloadHandle`/`TetragonReloadHandle`, `haldir update`/`doctor`/`status`/`reload`, WAF in `haldir check`, 6 new Prometheus alerts | Completed (`passes: true`) | `protocols_llm_reload_real.rs`, `update_doctor_status_real.rs`, `concurrency_stress.rs` |
| **Part A — Rust Supply Chain & Binary Hardening** | `deny.toml`, `cargo-deny`/`cargo-audit` CI, CycloneDX 1.5 SBOM + attestation, Full RELRO/PIE & Static PIE, pre-Tokio Linux Landlock `ABI::V5` (root `/` guard), `PRAGMA temp_store = MEMORY`, 8-target `fuzz/` | Completed | Verified on Linux 6.12 KVM (`haldir_landlock_enforced=1`, `readelf` Full RELRO/PIE) |
| **Part B — Opt-In Zero-Rule Syntactic & Behavioral WAF** | `haldir-core::waf` SQLi/XSS/Shell lexers, bounded POST inspection, `exclude_paths` traversal (`..` + `%5c`) guard, 7-header allowlist, `&`-padding defense, `AdaptiveRateGuard`, `haldir-http` integration, `fuzz_waf` | Completed | `zero_rule_waf.rs`, `zero_rule_waf_real.rs`, 9/9 live KVM evasion suite + 0.00% FP |
| **Part C1/C2 — Parallel Deception Layer (VFS, Host Plant, Internal APIs, Correlator)** | Fake Ubuntu 24.04 VFS + SSH lateral movement, `haldir canary plant` + `deploy/tetragon/haldir-kernel-deception.yaml`, `/admin/api/users` & `/internal/config` decoys, `haldir-core::correlator` + `haldir report` & `haldir top` v0.2.5 | Completed | `parallel_deception.rs`, `internal_api_decoys_real.rs`, 2 live KVM cross-IP CRITICAL campaigns |
| **Wave D — Zero-Fingerprint Stealth Surface** | RFC 8288 `Link` + `X-Request-Id`, per-node stealth prefixes, 60s+path polymorphic tokens, neutral HTML/JSON-LD, opt-in JSON `_trace`, strict 2-cred SSH auth + non-canary pubkey rejection, Envoy stealth fix | Completed | `zero_fingerprint_real.rs`, `auth_policy.rs`, 0 leaks across 10 live surfaces on KVM |
| **Wave E0/E1 — Harness Engineering** | `ARCHITECTURE.md`, routerized `AGENTS.md`/`CLAUDE.md`, `docs/` system-of-record suite, `scripts/init.sh`, `feature_list.json` (12/12), `claude-progress.md`, Invariant #8 | Completed | `./scripts/init.sh`, `./scripts/check-agent-invariants.sh` (8/8 PASS) |
| **Wave E2 — Network Decoy Services (`haldir-decoy`)** | Opt-in `[decoy_services]` Redis RESP, MySQL v10 (dynamic scramble/conn_id + ResultSet), and Elasticsearch 8.13.2 (per-node UUID) TCP decoy listeners wired into `haldir-cli` runtime | Completed (`passes: true`) | `decoy_services_real.rs` (6/6), `decoy_wiring`, live KVM cross-IP AKIA replay campaign |
| **Docs Site, Audit & Proxmox KVM `v0.2.5` E2E Verification** | Updated `docs-site/` (11 pages), `README.md`, `CHANGELOG.md`; closed all 10 independent audit findings; passed 7/7 live adversarial hacking stages on Linux 6.12 KVM (`VM 906`, purged cleanly) | Completed (`passes: true`) | `./scripts/verify-all.sh`, `docs-site` build, `proxmox-e2e-012` verified |
