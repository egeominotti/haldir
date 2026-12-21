# Design Documents & Formal Verification Index

Central registry of Haldir's architectural design documents, formal verification artifacts, fuzzing boundaries, and project-local engineering skills.

## 1. Core Engineering & Harness Documents

| Document | Purpose | Status |
| --- | --- | --- |
| [core-beliefs.md](core-beliefs.md) | Merged Harness Engineering & Critical-Infrastructure engineering principles | Active |
| [ARCHITECTURE.md](../../ARCHITECTURE.md) | Crate ownership, strict inward DAG, cross-cutting interfaces, hot spots | Active |
| [docs/SECURITY.md](../SECURITY.md) | Threat model, passive boundary, stealth, zero-rule WAF, PQ crypto, Landlock, supply chain | Active |
| [docs/RELIABILITY.md](../RELIABILITY.md) | Standard verification paths, runtime telemetry signals, golden journeys | Active |
| [docs/QUALITY_SCORE.md](../QUALITY_SCORE.md) | Per-domain/per-layer grades & verified Proxmox KVM benchmark baselines | Active |
| [docs/PLANS.md](../PLANS.md) | Plan lifecycle, Formal-First Playbook, mechanical rule promotion, `v0.2.5`→`v0.3.0` tracker | Active |
| [docs/product-specs/index.md](../product-specs/index.md) | Subsystem product specs and acceptance criteria | Active |

## 2. Historical Architecture Specs & Plans (`docs/superpowers/`)

| Document | Scope | Status |
| --- | --- | --- |
| [2026-12-19-haldir-design.md](../superpowers/specs/2026-12-19-haldir-design.md) | Foundational Haldir architecture: Sans-IO core, dual-mode HTTP, SSH VFS, SQLite WAL outbox, eBPF XDP, PQ crypto | Shipped (`v0.1.0`+) |
| [2026-12-20-nextgen-ai-traps-v023-design.md](../superpowers/specs/2026-12-20-nextgen-ai-traps-v023-design.md) | SourceMap/JSON-LD canaries, OpenAPI/GraphQL introspection decoys, stateful MCP traps, Auto-Camouflage maze | Shipped (`v0.2.3`) |
| [2026-12-20-nextgen-ai-traps-v023.md](../superpowers/plans/2026-12-20-nextgen-ai-traps-v023.md) | Implementation plan for the `v0.2.3` next-gen AI traps wave | Completed (`v0.2.3`) |
| [2026-12-21-zero-dictionary-webshell-and-probe-traps-design.md](../superpowers/specs/2026-12-21-zero-dictionary-webshell-and-probe-traps-design.md) | Zero-dictionary structural W^X/stutter/backup/hex webshell grammar + `ScriptProbeGuard` + inline 404 probe guard | Shipped (`v0.2.17`) |
| [2026-12-21-peer-to-peer-federation-design.md](../superpowers/specs/2026-12-21-peer-to-peer-federation-design.md) | Peer-to-Peer Threat Federation ("Herd Immunity"): isolated `peer_listen_addr`, strict `v2` HMAC, loop-free `status='delivered'` SQLite WAL sync, receiver allowlist precedence | Shipped (`v0.2.18`) |
| [2026-12-21-peer-pq-tls-mtls-design.md](../superpowers/specs/2026-12-21-peer-pq-tls-mtls-design.md) | Self-contained PQ-TLS 1.3 (`X25519MLKEM768`) + mandatory mTLS peer federation, fail-closed public `http://` guard, and `haldir peer init-tls`/`issue-cert` Ed25519 PKI | Shipped (`v0.2.19`) |
| [2026-12-21-edge-ai-behavioral-sidecar-design.md](../superpowers/specs/2026-12-21-edge-ai-behavioral-sidecar-design.md) | Haldir Sentinel Edge AI behavioral micro-sidecar (`< 500 KiB` musl PIE, `ML-DSA-65` `.hmdl` v1, Landlock `ABI::V5`, `SO_PEERCRED`, zero-latency Unix socket bridge, amended `<= 64 KiB` `haldir` delta) | Verified (`v0.3.0`) |
| [2026-12-21-haldir-sentinel-edge-ai.md](../superpowers/plans/2026-12-21-haldir-sentinel-edge-ai.md) | Implementation plan for Haldir Sentinel (`haldir-sentinel-proto`, `haldir-sentinel`, `haldir-sentinel-train`) | Completed (`v0.3.0`) |

## 3. Formal TLA+ Specifications (`formal/tla/`)

Verified via `./scripts/verify-tla.sh` (Rust-native `everystate v0.4.13` with SHA-256 verification; fallback to pinned `tla2tools.jar` TLC):

| Specification | Config | What It Proves |
| --- | --- | --- |
| [HaldirSafety.tla](../../formal/tla/HaldirSafety.tla) | [HaldirSafety.cfg](../../formal/tla/HaldirSafety.cfg) | Containment FSM safety, strict allowlist precedence over block/XDP drops, outbox delivery & monotonicity invariants |
| [HaldirRouter.tla](../../formal/tla/HaldirRouter.tla) | [HaldirRouter.cfg](../../formal/tla/HaldirRouter.cfg) | Bounded concurrency permits, LLM Tier-1/Tier-2 token & concurrency bulkheads, fail-open inline liveness |
| [HaldirSafetyTrace.tla](../../formal/tla/HaldirSafetyTrace.tla) | [HaldirSafetyTrace.cfg](../../formal/tla/HaldirSafetyTrace.cfg) | Code-to-model trace refinement verifying real Rust traces exported by `crates/haldir-sim/examples/export_tla_trace.rs` refine `HaldirSafety.tla` |

## 4. Kani CBMC Bounded Proofs (20 Harnesses)

Verified in CI (`formal-kani` job) and locally via `cargo kani -p haldir-core && cargo kani -p haldir-ebpf-common`:

| Module | Proofs | Invariants Verified |
| --- | --- | --- |
| `crates/haldir-core/src/canary/kani_proofs.rs` | 2 | Stateless canary verification & constant-time matching bounds |
| `crates/haldir-core/src/canonical/kani_proofs.rs` | 1 | Path canonicalizer traversal & null-byte safety |
| `crates/haldir-core/src/classifier/kani_proofs.rs` | 2 | Classifier allowlist precedence, containment monotonicity, & IPv6 `/64` `TarpitCidr`/`DropCidr` NAT-safety |
| `crates/haldir-core/src/classifier/peer.rs` | 1 | Peer-sync allowlist/action safety & public plaintext `http://` guard |
| `crates/haldir-core/src/classifier/peer_mesh.rs` | 1 | Peer revocation & anti-entropy convergence safety |
| `crates/haldir-core/src/proxy_v2.rs` | 1 | PROXY protocol v2 binary header parser bounds (zero panic/OOB) |
| `crates/haldir-core/src/router/kani_proofs.rs` | 1 | Router bulkhead permit & token budget bounds |
| `crates/haldir-core/src/sentinel/kani_proofs.rs` | 1 | Sentinel verdict allowlist precedence, shadow-default, & never-`DropIp`/`DropCidr` safety |
| `crates/haldir-core/src/tarpit/kani_proofs.rs` | 3 | `PassiveOnlySanitizer` & tarpit bounded output invariants |
| `crates/haldir-core/src/vfs/kani_proofs.rs` | 1 | SSH decoy VFS inode/byte quota & path confinement |
| `crates/haldir-core/src/waf/kani_proofs.rs` | 4 | Zero-Rule WAF bounded decoding, traversal exclusion, `AdaptiveRateGuard`, `ScriptProbeGuard` bounds/dedup, and panic-freedom |
| `crates/haldir-ebpf-common/src/lib.rs` | 2 | XDP `evaluate_xdp_lookup` & `evaluate_xdp_lookup_with_cidr` allowlist & tarpit precedence |

## 5. Coverage-Guided Fuzz Targets (`fuzz/fuzz_targets/`, 15 Targets)

`fuzz_canonical.rs`, `fuzz_proxy_v2.rs`, `fuzz_sanitizer.rs`, `fuzz_camouflage.rs`, `fuzz_exploit_traps.rs`, `fuzz_vfs_shell.rs`, `fuzz_tetragon_json.rs`, `fuzz_waf.rs`, `fuzz_decoy_redis.rs`, `fuzz_decoy_mysql.rs`, `fuzz_decoy_elastic.rs`, `fuzz_decoy_postgres.rs`, `fuzz_response_dlp.rs`, `fuzz_hmdl_parser.rs`, and `fuzz_sentinel_wire.rs`.

## 6. Project-Local Engineering Skills (`.agents/skills/`)

- [haldir-formal-change](../../.agents/skills/haldir-formal-change/SKILL.md)
- [haldir-zero-mock-testing](../../.agents/skills/haldir-zero-mock-testing/SKILL.md)
- [haldir-security-audit](../../.agents/skills/haldir-security-audit/SKILL.md)
- [haldir-proxmox-profiling](../../.agents/skills/haldir-proxmox-profiling/SKILL.md)
- [haldir-rust-hardening](../../.agents/skills/haldir-rust-hardening/SKILL.md)
