# AGENTS.md — Haldir Engineering Constitution

Authoritative operating rules for autonomous AI coding agents working in this repository.
When instructions conflict with convenience or speed, **safety invariants win**.

## 1. Principle #1: Critical-Infrastructure Standard

Haldir sits on production perimeters. Every change must satisfy:

- **Zero panics**: `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` are denied outside `#[cfg(test)]` across every userspace crate (`lib.rs` and `haldir-cli/src/main.rs`). Return typed errors (`thiserror`).
- **Bounded resources**: Memory, file descriptors, concurrency permits, body sizes, VFS inodes/bytes, and LLM token budgets MUST stay explicitly bounded (`inline_proxy_permits`, `tarpit_permits`, `ssh_tarpit_permits`, `max_concurrent_llm_tier{1,2}`, `max_session_tokens_tier{1,2}`, `tarpit_max_body_bytes`).
- **Fail-open inline, fail-closed startup**: Inline/forward-auth runtime faults or timeouts (`inline_decision_timeout_ms`) fail open to upstream/allow for non-blocked actors. Startup partial binds, invalid configs, or missing required secrets fail closed immediately.
- **Strictly passive legal boundary**: Deception traps may only waste attacker time and collect passive telemetry. Never hack back, never instruct commands targeting attacker hosts, and never emit outbound exfiltration URLs.

## 2. Hard Prohibitions (Mechanically Enforced)

Run `./scripts/check-agent-invariants.sh` after every code edit. Never bypass these rules:

1. **Zero Mocks**: `mockall`, `mockito`, and `wiremock` are forbidden in any `Cargo.toml`. Test against real SQLite WAL tempfiles, real loopback HTTP/TCP/gRPC/SSH listeners, and deterministic fault-injected `haldir-sim` worlds.
2. **300-Line File Cap**: Every `crates/**/src/**/*.rs` file must be `<= 300` lines. Split modules cleanly before exceeding 300 lines.
3. **Clean Architecture Inward DAG**:
   - `haldir-core` is 100% pure Sans-IO: no `tokio`, `hyper`, `reqwest`, `rusqlite`, network/filesystem I/O, `SystemTime::now()`, `thread_rng`, or `OsRng`.
   - No sibling adapter coupling: `haldir-http` MUST NOT depend on `haldir-ssh` or vice versa.
   - `haldir-cli` is the sole composition root wiring all userspace crates into one binary (`haldir`).
4. **Zero `unsafe` in Userspace**: Root `Cargo.toml` sets `[workspace.lints.rust] unsafe_code = "forbid"`. Only `haldir-ebpf` (kernel XDP verifier context) and `haldir-ebpf-common`'s gated `aya::Pod` impls (`feature = "user"`, `deny(unsafe_code)` with explicit `#[allow(unsafe_code)]` + `// SAFETY:`) may use `unsafe`.
5. **Single Passive Sanitizer Constructor**: `SafeDeceptionPayload` wraps a private `String` and may ONLY be constructed inside `crates/haldir-core/src/tarpit/sanitizer.rs` via `PassiveOnlySanitizer::sanitize`. Never add alternate constructors, `Deserialize`, or bypass helpers.
6. **NIST Post-Quantum Crypto**: Use `aws-lc-rs` (TLS 1.3 `X25519MLKEM768` / `tonic` `tls-aws-lc`), `russh` (`kex-sntrup` / `mlkem768x25519`), and `fips204` (`ML-DSA-65`). Never enable a `ring` feature in any `Cargo.toml`.
7. **Never Weaken Formal Guarantees**: Never delete, skip, ignore, or relax TLA+ invariants/liveness properties, `#[kani::proof]` harnesses, or `haldir-sim` DST assertions to turn a red check green.

## 3. Crate Ownership & Dependency DAG

| Crate | Role | Allowed Workspace Deps |
| --- | --- | --- |
| `haldir-core` | Pure Sans-IO state machine, canaries, classifier, canonicalizer, PROXY v2, router budget, VFS, `PassiveOnlySanitizer` | *(none)* |
| `haldir-ebpf-common` | `#![no_std]` XDP ABI (`BlockEntry`, `Ipv6Key`, `evaluate_xdp_lookup`) + Kani proof | *(none)* |
| `haldir-ebpf` | Linux `aya-ebpf` XDP program (`exclude`d from root workspace) | `haldir-ebpf-common` |
| `haldir-storage` | Real SQLite WAL store, canary registry, transactional outbox | `haldir-core` |
| `haldir-llm` | OpenAI-compatible multi-tier client + circuit breakers + sanitizer gate | `haldir-core` |
| `haldir-enforce` | `ArcSwap` ban table, `nftables`/`pf`, optional Aya XDP sync, `ML-DSA-65` + HMAC webhooks | `haldir-core`, `haldir-ebpf-common`, `haldir-storage` |
| `haldir-tetragon` | Cilium Tetragon JSON log & gRPC event ingestion (`protox` pure-Rust build) | `haldir-core`, `haldir-enforce`, `haldir-storage` |
| `haldir-http` | Dual-mode HTTP/inline proxy, `/_haldir/check`, MCP traps, streaming tarpit | `haldir-core`, `haldir-enforce`, `haldir-llm`, `haldir-storage` |
| `haldir-ssh` | Stateful `russh` SSH honeypot, VFS shell, slow tarpit | `haldir-core`, `haldir-enforce`, `haldir-llm`, `haldir-storage` |
| `haldir-sim` | Deterministic simulation testing (DST) & Honeyval adversarial benchmark | `haldir-core`, `haldir-enforce`, `haldir-storage` |
| `haldir-cli` | Sole composition root (`haldir` binary: `init`, `run`, `validate-config`, `canary`, `sim`, `eval`) | all 8 userspace crates above |

## 4. Formal-First Change Playbook

For any change touching state transitions, allowlist/XDP precedence, router permits/budgets, tarpit reachability, or outbox semantics:

1. **Model first**: Update `formal/tla/HaldirSafety.tla` or `formal/tla/HaldirRouter.tla` and verify with `./scripts/verify-tla.sh`.
2. **Prove failing case first**: Add a failing Zero-Mock test, `proptest`, DST scenario in `haldir-sim`, or `#[kani::proof]` harness.
3. **Implement minimally**: Keep every `src/**/*.rs` file `<= 300` lines, preserve the inward DAG, and keep secrets out of TOML/logs (`*_env`, `{VAR}_FILE`, mode-0600 key files).
4. **Verify end-to-end**: Run `./scripts/verify-all.sh` and confirm 0 errors before committing.

## 5. Repository Conventions

- **Git object format**: **SHA-256** (`git rev-parse --show-object-format` outputs `sha256`). Never assume 40-char SHA-1 hashes in scripts or hooks.
- **Commits**: Conventional commits (`feat(...)`, `fix(...)`, `chore(...)`, `docs(...)`). Keep commits scoped and clean.
- **Secrets**: Never store secret literals in TOML, tests, or commits. Use `*_env`, `{VAR}_FILE`, or `haldir init` mode-0600 files.
- **Admin listener**: Keep `/_haldir/check`, `/_haldir/ingest/canary-trip`, and `/metrics` bound to loopback or private management interfaces only.

## 6. Project-Local Skills

Read the relevant skill before non-trivial work:

- `.agents/skills/haldir-formal-change/SKILL.md` — TLA+, Kani, and DST change workflow.
- `.agents/skills/haldir-zero-mock-testing/SKILL.md` — Zero-mock real-I/O testing patterns.
- `.agents/skills/haldir-security-audit/SKILL.md` — Passive-boundary, PQ-crypto, proxy spoofing, and allowlist audit checklist.

## 7. Mandatory Gate

Before claiming completion on any change, run:

```bash
./scripts/verify-all.sh
```
