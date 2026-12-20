---
name: haldir-formal-change
description: Use when changing Haldir containment state transitions, allowlist or XDP precedence, fail-open inline routing, bulkhead/LLM budgets, or transactional outbox delivery semantics.
---

# Haldir Formal-First Change Workflow

Follow this order whenever a change alters safety or liveness behavior.

## 1. Update TLA+ Spec First

- **Safety, containment, allowlist, XDP, fail-open, canary revocation, passive alphabet**: edit `formal/tla/HaldirSafety.tla` (and `HaldirSafety.cfg` if adding constants/properties).
- **Bulkheads, LLM concurrency/token budgets, scanner zero-spend, outbox liveness**: edit `formal/tla/HaldirRouter.tla` (and `HaldirRouter.cfg`).
- **Code-to-model trace refinement**: `formal/tla/HaldirSafetyTrace.{tla,cfg}` refines real Rust execution traces exported by `crates/haldir-sim/examples/export_tla_trace.rs`. Whenever modifying `haldir-core::classifier::evaluate`, `HaldirSafety.tla`, or XDP precedence, run `./scripts/verify-tla.sh` to verify BOTH model state space AND real Rust execution trace refinement (update `export_tla_trace.rs` if new states/transitions are added).
- **Kernel BTF `LpmTrie` allowlist precedence**: keep `ALLOWLIST_V4`/`ALLOWLIST_V6` checked strictly before `BLOCKLIST_V4`/`BLOCKLIST_V6` in `crates/haldir-ebpf/src/main.rs` (built with automatic BTF via `crates/haldir-ebpf/.cargo/config.toml`).
- Run TLC before writing Rust code:
  ```bash
  ./scripts/verify-tla.sh
  ```
- Never weaken, remove, or bypass an existing invariant (`Inv*`, `Prop*`, `Liveness*`).

## 2. Check & Extend Kani Proofs

All Kani harnesses live alongside pure code:
- `crates/haldir-core/src/canary/kani_proofs.rs`
- `crates/haldir-core/src/canonical.rs`
- `crates/haldir-core/src/classifier/kani_proofs.rs`
- `crates/haldir-core/src/proxy_v2.rs`
- `crates/haldir-core/src/router/kani_proofs.rs`
- `crates/haldir-core/src/tarpit/kani_proofs.rs`
- `crates/haldir-core/src/vfs/kani_proofs.rs`
- `crates/haldir-ebpf-common/src/lib.rs`

If `cargo-kani` is installed locally, run:
```bash
cargo kani -p haldir-core
cargo kani -p haldir-ebpf-common
```
Otherwise rely on the `formal-kani` CI job and note the local skip explicitly.

## 3. Add Failing DST / Property Test Before Implementing

- For multi-step concurrency, crash/restart, outbox retry, or fail-open regressions, add a deterministic scenario in `crates/haldir-sim/` and run:
  ```bash
  cargo run --release -p haldir-cli -- sim --seeds 200 --ticks 1000
  ```
- For pure parsers, canonicalizers, or XDP lookup invariants, add a `proptest` case in the owning crate.

## 4. Implement & Verify

1. Implement the minimal fix keeping `haldir-core` pure Sans-IO and every `crates/**/src/**/*.rs` file `<= 300` lines.
2. Run `./scripts/verify-all.sh` and confirm TLA+, Clippy, tests, DST, and `haldir eval` all pass.
