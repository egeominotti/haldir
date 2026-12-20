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
| `haldir-ebpf` | Linux `aya-ebpf` XDP program (`exclude`d from root workspace); modern BTF `.maps` (`#[btf_map(pin_by_name)]`) + native kernel CIDR `LpmTrie` allowlists (`ALLOWLIST_V4`/`ALLOWLIST_V6`, automatic BTF via `crates/haldir-ebpf/.cargo/config.toml`) | `haldir-ebpf-common` |
| `haldir-storage` | Real SQLite WAL store, canary registry, transactional outbox | `haldir-core` |
| `haldir-llm` | OpenAI-compatible multi-tier client + circuit breakers + sanitizer gate | `haldir-core` |
| `haldir-enforce` | Per-map CoW `ArcSwap` `BanTable` (`DEFAULT_MAX_BAN_ENTRIES`, single-writer lock), `nftables`/`pf`, Linux `aya` `LpmTrie` XDP sync, `ML-DSA-65` + HMAC webhooks, and plug-and-play sinks (`CloudflareListEnforcer`, `CrowdSecLapiEnforcer`, `AlertSinkEnforcer` for Slack/Discord/OCSF v1.1) | `haldir-core`, `haldir-ebpf-common`, `haldir-storage` |
| `haldir-tetragon` | Cilium Tetragon JSON log & gRPC event ingestion (`protox` pure-Rust build) | `haldir-core`, `haldir-enforce`, `haldir-storage` |
| `haldir-http` | Dual-mode HTTP/inline proxy, native PQ-TLS 1.3 (`tokio-rustls` + `aws-lc-rs` `X25519MLKEM768` via `tls_cert_path`/`tls_key_path`), separated data-plane `check_listen_addr` (`:9091` `/_haldir/check*`) vs control-plane `admin_listen_addr` (`:9090` `/metrics`, `/_haldir/ingest/canary-trip`), hidden-instruction HTML canary comments, `/%00/` `400` guard, NAT-safe method-invariant `ActorKey::Session`, MCP traps, VLM SVG traps, streaming tarpit | `haldir-core`, `haldir-enforce`, `haldir-llm`, `haldir-storage` |
| `haldir-ssh` | PQ `russh` honeypot, VFS shell with bounded Tier-0 Unix pipelines (`|`, up to 4 stages: `head`/`tail`/`grep`/`wc`/`cat`), pre-auth connection cap, slow tarpit | `haldir-core`, `haldir-enforce`, `haldir-llm`, `haldir-storage` |
| `haldir-sim` | Deterministic simulation testing (DST), Honeyval adversarial benchmark, and real-code TLA+ trace exporter (`examples/export_tla_trace.rs`) | `haldir-core`, `haldir-enforce`, `haldir-storage` |
| `haldir-cli` | Sole composition root (`haldir` binary: `init --profile default|wordpress|api|mcp|k8s`, `run`, `validate-config`, `canary`, `sim`, `eval`, `top [--demo|--once]`), periodic SQLite retention pruner, bounded shutdown deadline | 8 direct workspace deps above (`haldir-ebpf-common` is transitive via `haldir-enforce`; `haldir-ebpf` is excluded) |

## 4. Formal-First Change Playbook

For any change touching state transitions, allowlist/XDP precedence, router permits/budgets, tarpit reachability, or outbox semantics:

1. **Model first**: Update `formal/tla/HaldirSafety.tla`, `formal/tla/HaldirRouter.tla`, and `formal/tla/HaldirSafetyTrace.tla` (as needed) and verify with `./scripts/verify-tla.sh` (which runs TLC model checks plus code-to-model trace refinement via `crates/haldir-sim/examples/export_tla_trace.rs`).
2. **Prove failing case first**: Add a failing Zero-Mock test, `proptest`, DST scenario in `haldir-sim`, or `#[kani::proof]` harness.
3. **Implement minimally**: Keep every `src/**/*.rs` file `<= 300` lines, preserve the inward DAG, and keep secrets out of TOML/logs (`*_env`, `{VAR}_FILE`, mode-0600 key files).
4. **Verify end-to-end**: Run `./scripts/verify-all.sh` and confirm 0 errors before committing.

## 5. Repository Conventions

- **Git object format**: **SHA-256** (`git rev-parse --show-object-format` outputs `sha256`). Never assume 40-char SHA-1 hashes in scripts or hooks, and use `actions/checkout@v7` (`v6.0.3+`) in GitHub Actions workflows.
- **Commits**: Conventional commits (`feat(...)`, `fix(...)`, `chore(...)`, `docs(...)`). Keep commits scoped and clean.
- **Secrets**: Never store secret literals in TOML, tests, or commits. Use `*_env`, `{VAR}_FILE`, or `haldir init` mode-0600 files.
- **Listener separation**: Bind data-plane `check_listen_addr` (`127.0.0.1:9091`) for reverse-proxy `/_haldir/check*` separately from control-plane `admin_listen_addr` (`127.0.0.1:9090`) for `/metrics` and `/_haldir/ingest/canary-trip`; keep both on loopback or private management interfaces only.
- **Releases**: Target Linux x64/arm64 (glibc & musl for servers, containers, and ARM64 edge/IoT) with `SHA256SUMS` and Sigstore provenance (`--verify-attestation`).

## 6. Project-Local Skills

Read the relevant skill before non-trivial work:

- `.agents/skills/haldir-formal-change/SKILL.md` — TLA+, Kani, and DST change workflow.
- `.agents/skills/haldir-zero-mock-testing/SKILL.md` — Zero-mock real-I/O testing patterns.
- `.agents/skills/haldir-security-audit/SKILL.md` — Passive-boundary, PQ-crypto, proxy spoofing, and allowlist audit checklist.
- `.agents/skills/haldir-proxmox-profiling/SKILL.md` — Ephemeral Proxmox KVM profiling sandbox (`perf` vPMU, `callgrind`, `heaptrack`, micro-harness, live HTTP load) for verified BEFORE/AFTER function-level optimization.

## 7. Profile-First Optimization Rule

Never optimize blind, never estimate speedups from reading code, and never run Rust CPU/allocation profiling on macOS or live production servers:

1. Measure a **BEFORE** baseline inside an ephemeral Proxmox KVM VM (`--cpu host --balloon 0`, ASLR off, core-pinned) via `bash scripts/profile-proxmox.sh --label before --keep-vm`.
2. Optimize strictly proven hotspots without altering business logic, security invariants, or formal guarantees.
3. Re-measure **AFTER** identically (`bash scripts/profile-proxmox.sh --label after --reuse-vm`), diff with `--compare`, and verify the ephemeral Proxmox VM is destroyed (`--purge`).

## 8. Mandatory Gate

Before claiming completion on any change, run:

```bash
./scripts/verify-all.sh
```
