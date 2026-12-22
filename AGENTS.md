# AGENTS.md — Haldir Harness Router & Engineering Constitution

Authoritative operating router for autonomous AI coding agents working in Haldir.
This file is a **router, not an encyclopedia** — read the linked system-of-record documents before acting.
When instructions conflict with convenience or speed, **safety invariants win**.

## 1. Session Startup Workflow

Before designing or editing code, execute this exact sequence:

1. Orient: run `pwd` and `git status --short` (do not assume clean state or prior memory).
2. Read the architecture map: [ARCHITECTURE.md](ARCHITECTURE.md).
3. Read current quality and handoff state: [docs/QUALITY_SCORE.md](docs/QUALITY_SCORE.md) and [claude-progress.md](claude-progress.md).
4. Inspect scope and work queue: [feature_list.json](feature_list.json) and [docs/PLANS.md](docs/PLANS.md).
5. Verify a green baseline before adding scope: run `./scripts/init.sh`.

## 2. System-of-Record Routing Map

| Topic | Source of Truth |
| --- | --- |
| Crate ownership, strict layer DAG & cross-cutting interfaces | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Core architectural beliefs & Harness principles | [docs/design-docs/core-beliefs.md](docs/design-docs/core-beliefs.md) |
| Design docs, TLA+ models & Kani formal index | [docs/design-docs/index.md](docs/design-docs/index.md) |
| Subsystem specs & acceptance criteria | [docs/product-specs/index.md](docs/product-specs/index.md) |
| Security boundaries, stealth, WAF, PQ crypto & Landlock | [docs/SECURITY.md](docs/SECURITY.md) |
| Golden journeys, runtime signals & reliability gates | [docs/RELIABILITY.md](docs/RELIABILITY.md) |
| Quality grades & Proxmox KVM verified benchmarks | [docs/QUALITY_SCORE.md](docs/QUALITY_SCORE.md) |
| Execution plans, release tracker & feedback promotion | [docs/PLANS.md](docs/PLANS.md) |
| Verifiable capability checklist (`passes` boolean ledger) | [feature_list.json](feature_list.json) |
| Repository-local session progress & handoff log | [claude-progress.md](claude-progress.md) |

### Project-Local Skills (load before non-trivial work)

- [.agents/skills/haldir-formal-change/SKILL.md](.agents/skills/haldir-formal-change/SKILL.md) — TLA+, Kani, and `haldir-sim` DST workflow.
- [.agents/skills/haldir-zero-mock-testing/SKILL.md](.agents/skills/haldir-zero-mock-testing/SKILL.md) — Zero-Mock real SQLite WAL & loopback I/O testing.
- [.agents/skills/haldir-security-audit/SKILL.md](.agents/skills/haldir-security-audit/SKILL.md) — Passive boundary, PQ crypto, proxy spoofing, and allowlist audit.
- [.agents/skills/haldir-proxmox-profiling/SKILL.md](.agents/skills/haldir-proxmox-profiling/SKILL.md) — Ephemeral Proxmox KVM BEFORE/AFTER profiling (`perf`, `callgrind`, `heaptrack`).
- [.agents/skills/haldir-rust-hardening/SKILL.md](.agents/skills/haldir-rust-hardening/SKILL.md) — Supply chain (`cargo-deny`/`cargo-audit`/SBOM), 8-target `fuzz/`, Full RELRO/PIE, Landlock, and lock hierarchy.

## 3. Principle #1: Critical-Infrastructure Standard

- **Zero panics**: `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` outside `#[cfg(test)]` across every userspace crate (`lib.rs` and `crates/haldir-cli/src/main.rs`). Return typed errors (`thiserror`).
- **Bounded resources**: Permits, connections, body sizes, VFS quotas, and LLM budgets stay strictly capped (`inline_proxy_permits`, `max_connections_per_ip`, `tarpit_permits`, `ssh_tarpit_permits`, `max_concurrent_llm_tier{1,2}`, `max_session_tokens_tier{1,2}`, `tarpit_max_body_bytes`).
- **Fail-open inline, fail-closed startup**: Runtime inline/forward-auth faults or timeouts fail open for non-blocked actors; startup partial binds, invalid TOML, or missing secrets fail closed immediately.
- **Strictly passive legal boundary**: Traps only waste attacker time and emit passive telemetry — never hack back, never issue commands targeting attacker hosts, and never emit outbound exfiltration URLs.
- **Strictly stack-agnostic core**: Haldir protects any HTTP/SSH/TCP backend equally (Bun/Node/Elysia/Next.js, Python/Django/FastAPI, Go, Rust, Ruby/Rails, Java/Spring, .NET, PHP/Laravel/WordPress, static/SPA). Never couple core logic to a single CMS or framework; stack presets (`--profile`) are strictly optional opt-in templates.

## 4. Hard Prohibitions (Mechanically Enforced)

Run `./scripts/check-agent-invariants.sh` after every code edit. Never bypass these 8 checks:

1. **Zero Mocks**: `mockall`, `mockito`, and `wiremock` are forbidden in any `Cargo.toml`. Use real SQLite WAL tempfiles, real loopback sockets, and `haldir-sim`.
2. **300-Line File Cap**: Every `crates/**/src/**/*.rs` file must be `<= 300` lines. Split modules cleanly before exceeding 300 lines.
3. **Inward Clean-Architecture DAG**: `haldir-core` is 100% pure Sans-IO (no `tokio`, `hyper`, `reqwest`, `rusqlite`, `SystemTime::now()`, `thread_rng`, `OsRng`); zero sibling coupling (`haldir-http <-> haldir-ssh`); `haldir-cli` is the sole composition root. See [ARCHITECTURE.md](ARCHITECTURE.md).
4. **Zero `unsafe` in Userspace**: Root `Cargo.toml` sets `unsafe_code = "forbid"`. Only `haldir-ebpf` and `haldir-ebpf-common` (`feature = "user"` `aya::Pod` with explicit `// SAFETY:`) may use `unsafe`.
5. **Single Passive Sanitizer Constructor**: `SafeDeceptionPayload(` may ONLY exist inside `crates/haldir-core/src/tarpit/sanitizer.rs` via `PassiveOnlySanitizer::sanitize`.
6. **NIST Post-Quantum Crypto**: Use `aws-lc-rs` (`X25519MLKEM768`), `russh` (`mlkem768x25519`/`sntrup761`), and `fips204` (`ML-DSA-65`). Never enable `ring` in any `Cargo.toml`.
7. **Never Weaken Formal Guarantees**: Never delete, ignore, or relax TLA+ invariants/liveness, `#[kani::proof]` harnesses, or `haldir-sim` DST assertions to make a red check pass.
8. **Harness System-of-Record Integrity**: Keep required root/docs/scripts Harness files present, `scripts/init.sh` executable, and `feature_list.json` schema-valid.

## 5. Formal-First Change Playbook

For any change touching containment transitions, allowlist/XDP precedence, router budgets, tarpit reachability, or outbox delivery:

1. **Model first**: Update `formal/tla/HaldirSafety.tla`, `formal/tla/HaldirRouter.tla`, and `formal/tla/HaldirSafetyTrace.tla` as needed; run `./scripts/verify-tla.sh`.
2. **Prove failing case first**: Add a failing Zero-Mock test, `proptest`, `haldir-sim` DST scenario, or `#[kani::proof]`.
3. **Implement minimally**: Respect `<= 300` lines/file, the inward DAG, and secret hygiene (`*_env`, `{VAR}_FILE`, `0600` keyfiles; zero secrets in TOML/logs).
4. **Verify end-to-end**: Run `./scripts/verify-all.sh` and confirm 0 errors before completion.

## 6. Working Contract, Profiling & Definition of Done

- **One bounded slice at a time**: Scope each task cleanly; leave the tree green and ready for handoff.
- **Evidence over confidence**: Never flip `"passes": true` in [feature_list.json](feature_list.json) without fresh runnable verification output from the current code.
- **Promote repeated feedback**: Whenever review catches a recurring defect class, promote it into a test, lint, or `./scripts/check-agent-invariants.sh` check (see [docs/PLANS.md](docs/PLANS.md)).
- **Profile-first on Proxmox KVM**: Never optimize blind, never estimate speedups from reading code, and never profile Rust on macOS or live prod. Run `bash scripts/profile-proxmox.sh --label before --keep-vm`, optimize proven hotspots only, re-measure with `--label after --reuse-vm`, diff with `--compare`, and always destroy the ephemeral VM with `--purge`.
- **Operational conventions**: Separate data-plane `http.check_listen_addr` (`127.0.0.1:9091`) from control-plane `http.admin_listen_addr` (`127.0.0.1:9090`); use conventional commits; remember this repo uses **Git SHA-256 object format** (never assume 40-char SHA-1 hashes; use `actions/checkout@v7` in GitHub Actions); update matching docs + [claude-progress.md](claude-progress.md) before handoff.
- **Mandatory completion gate**:

```bash
./scripts/verify-all.sh
```
