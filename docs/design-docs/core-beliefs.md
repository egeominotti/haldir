# Core Engineering Beliefs — Haldir

These beliefs synthesize **OpenAI Harness Engineering** discipline with **Haldir's Critical-Infrastructure Constitution**. When a design trade-off arises, apply these principles in order.

## 1. Repository Is the System of Record

- Anything that exists only in chat history, tribal memory, or external tickets is invisible to the next agent and fragile in production.
- Architecture boundaries live in [ARCHITECTURE.md](../../ARCHITECTURE.md), security guarantees live in [docs/SECURITY.md](../SECURITY.md), verifiable capability status lives in [feature_list.json](../../feature_list.json), and cross-session continuity lives in [claude-progress.md](../../claude-progress.md).

## 2. `AGENTS.md` Is a Router, Not an Encyclopedia

- Keep [AGENTS.md](../../AGENTS.md) short, high-signal, and scannable so agents load only the documents and skills needed for the current task.
- Deep specifications, threat models, runbooks, and benchmarks belong in `docs/` and `.agents/skills/`, never duplicated inline inside `AGENTS.md`.

## 3. Critical-Infrastructure Safety Beats Convenience

- **Fail-open inline, fail-closed startup**: An inline proxy or forward-auth runtime error must never blackhole legitimate users; a misconfigured node, partial port bind, invalid TOML, or missing secret must refuse to start (and `SIGHUP` reloads must fail closed to the last valid config).
- **Zero panics, zero userspace `unsafe`**: Production binaries compile with `unsafe_code = "forbid"` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`. Every fallible path returns a typed `thiserror` error.
- **Explicit resource bounds**: Every permit pool, per-IP connection table, request body buffer, VFS tree, outbox queue, and LLM token budget has a hard, validated cap. LLM budgets settle actual provider-reported `usage` tokens (`total_tokens`, `prompt_tokens + completion_tokens`, or `input_tokens + output_tokens`), falling back to a fixed estimate only when an endpoint omits `usage`.

## 4. Strictly Passive Legal Boundary

- Haldir wastes attacker time and captures high-fidelity passive telemetry. It never hacks back, never executes active probes against attacker infrastructure, and never emits outbound exfiltration URLs.
- Compile-time enforcement beats convention: `SafeDeceptionPayload(String)` has a single constructor inside `crates/haldir-core/src/tarpit/sanitizer.rs` (`PassiveOnlySanitizer::sanitize`), verified mechanically by `./scripts/check-agent-invariants.sh`.

## 5. Zero-Fingerprint Stealth

- A honeypot or deception layer that advertises itself via custom headers, static prefixes, fixed HTML comments, or accept-all SSH authentication is trivial for red teams and autonomous AI agents to fingerprint and bypass.
- Every outward-facing bait surface must blend into normal production traffic: an RFC 8288 `Link`, an `X-Request-Id` that is unrelated to it, per-node stealth prefixes, 60-second + path-scoped polymorphic tokens, neutral HTML/JSON-LD, and strict 2-credential SSH auth. What Haldir makes up comes from one invented company per node (`Company`); what a real program says is said in its exact format. A sentence that stands on every node is a fingerprint, and `suspect_real.rs` looks for such sentences.

## 6. Verification Evidence Over Confidence

- Never claim a bug is fixed, a benchmark improved, or a feature works based on code reading alone.
- Never flip `"passes": true` in [feature_list.json](../../feature_list.json) without fresh runnable verification output from the current working tree.
- Formal models (`formal/tla/*.tla`), `#[kani::proof]` harnesses, and `haldir-sim` DST assertions are safety proofs, not obstacles — never weaken them to turn CI green.

## 7. Zero-Mock Real-I/O Testing

- Mocks hide SQLite WAL locking bugs, HTTP smuggling edge cases, TLS/SSH wire framing errors, and Linux Landlock/symlink races.
- Test against real SQLite WAL tempfiles, real loopback TCP/HTTP/gRPC/SSH listeners, and deterministic fault-injected `haldir-sim` worlds.

## 8. One Bounded Task at a Time & Clean Handoffs

- Work one bounded, verifiable slice at a time. Keep every Rust module `<= 300` lines.
- Cleanup is part of shipping: remove dead code, update docs and [claude-progress.md](../../claude-progress.md), and leave the repository passing `./scripts/check-agent-invariants.sh` and `./scripts/verify-all.sh`.

## 9. Promote Repeated Feedback Into Mechanical Rules

- If human review or red-team testing catches a defect class more than once, do not rely on prose warnings alone: encode the fix as a Zero-Mock regression test, a fuzz target in `fuzz/fuzz_targets/`, a Clippy/Cargo policy in `deny.toml`, or an automated check in `./scripts/check-agent-invariants.sh`.

## 10. Profile-First on Isolated Linux KVM

- Never optimize blind, never guess speedups from source inspection, and never benchmark Rust latency/allocations on macOS or live production hosts.
- Always measure BEFORE and AFTER identically inside an ephemeral Proxmox KVM VM (`--cpu host --balloon 0`, ASLR off, core-pinned) via `scripts/profile-proxmox.sh` and always `--purge` when finished.

## 11. Strictly Stack-Agnostic Core

- Haldir protects **any** HTTP, SSH, or TCP backend equally: Bun/Node/Elysia/Next.js, Python/Django/FastAPI, Go, Rust, Ruby/Rails, Java/Spring, .NET, PHP/Laravel/WordPress, and static/SPA origins.
- Never couple core detection, decoy rendering, Cognitive Goal-Sinks, or enforcement state transitions to a single CMS or framework. Stack presets (`--profile wordpress|api|mcp|k8s`) and CMS-specific path shapes are strictly optional opt-in templates or format-faithful passive decoys, never assumptions about the protected origin.
