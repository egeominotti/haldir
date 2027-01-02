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
| [docs/PLANS.md](../PLANS.md) | Plan lifecycle, Formal-First Playbook, mechanical rule promotion, `v0.2.5`→`v0.3.30` tracker | Active |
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
| [2026-12-22-cognitive-goal-sink-tarpit-design.md](../superpowers/specs/2026-12-22-cognitive-goal-sink-tarpit-design.md) | Cognitive Goal-Sink Tarpit (`http.tarpit_sink = "off" \| "stealth" \| "tetris" \| "adaptive"`): `O(1)` stateless `BLAKE3` tokens, OverThink 4×4/MDP, CHeaT 3-endpoint loop, 3-phase Hatetris/Burgiel Tetris `< 10,000`, adaptive `step >= 8` gate, cyclic MCP | Implemented (`feat/cognitive-goal-sink-tarpit`) |
| [2026-12-22-cognitive-goal-sink-tarpit.md](../superpowers/plans/2026-12-22-cognitive-goal-sink-tarpit.md) | Implementation plan for the Cognitive Goal-Sink tarpit (Tasks 1–6) | Completed (branch) |
| [2026-12-22-sentinel-train-v4-scientific-design.md](../superpowers/specs/2026-12-22-sentinel-train-v4-scientific-design.md) | Haldir Sentinel Trainer v4 scientific upgrades (pure-Rust, 100% `.hmdl` v1 compatible): OE margin loss, anti-shortcut augmentation + 12-cohort GroupDRO, PU trimmed loss, INT8 QAT/STE | Implemented (`feat/sentinel-train-v4-scientific`) |
| [2026-12-22-sentinel-train-v4-scientific.md](../superpowers/plans/2026-12-22-sentinel-train-v4-scientific.md) | Implementation plan for Haldir Sentinel Trainer v4 scientific upgrades (Tasks 1–4) | Completed (branch) |
| [2026-12-22-v035-stack-agnostic-hardening-design.md](../superpowers/specs/2026-12-22-v035-stack-agnostic-hardening-design.md) | `v0.3.5` stack-agnostic red-team hardening: native IPv6 `/128` immediate lock, GET-navigable `?sync_token=` Goal-Sink links, format-faithful artifact decoys, anti-oracle uniform routing, natural REST slugs, and stack-agnostic constitution | Implemented (`feat/v035-stack-agnostic-hardening`) |
| [2026-12-22-v035-stack-agnostic-hardening.md](../superpowers/plans/2026-12-22-v035-stack-agnostic-hardening.md) | Implementation plan for `v0.3.5` stack-agnostic red-team hardening (`b4425f5`, `a033bce`, `60fff12`, Task 3 docs) | Completed (`feat/v035-stack-agnostic-hardening`) |
| [2026-12-30-top-redesign-design.md](../superpowers/specs/2026-12-30-top-redesign-design.md) | `haldir top` designed again: one row for each attacker, the story with the evidence, plain words | Completed (`v0.3.18`) |
| [2026-12-30-decoys-that-hold-design.md](../superpowers/specs/2026-12-30-decoys-that-hold-design.md) | Decoys that hold: one invented company per node, planted keys of one's own for each visitor, a way deeper in that ends with an encrypted archive | Shipped (`v0.3.19`) |
| [2027-01-02-haldir-edge-design.md](../superpowers/specs/2027-01-02-haldir-edge-design.md) | Haldir Edge (`@haldir/edge`): pure-Safe `haldir-edge-core` + `haldir-wasm` + Web Standard TS runtime + pluggable `BanStore` (`EdlSyncBanStore`) | Shipped (`v0.3.30`) |
| [2027-01-02-haldir-edge.md](../superpowers/plans/2027-01-02-haldir-edge.md) | Implementation plan for `@haldir/edge` (Slice 1) | Completed (`v0.3.30`) |

## 3. Formal TLA+ Specifications (`formal/tla/`)

Verified via `./scripts/verify-tla.sh` (Rust-native `everystate v0.4.13` with SHA-256 verification; fallback to pinned `tla2tools.jar` TLC):

| Specification | Config | What It Proves |
| --- | --- | --- |
| [HaldirSafety.tla](../../formal/tla/HaldirSafety.tla) | [HaldirSafety.cfg](../../formal/tla/HaldirSafety.cfg) | Containment FSM safety, strict allowlist precedence over block/XDP drops, outbox delivery & monotonicity invariants, no kernel entry or undelivered command outlives an unban |
| [HaldirRouter.tla](../../formal/tla/HaldirRouter.tla) | [HaldirRouter.cfg](../../formal/tla/HaldirRouter.cfg), [HaldirRouterTier1Only.cfg](../../formal/tla/HaldirRouterTier1Only.cfg) | Bounded concurrency permits, the share of the inline permits one client may hold, LLM Tier-1/Tier-2 token & concurrency bulkheads, fail-open inline liveness |
| [HaldirOutbox.tla](../../formal/tla/HaldirOutbox.tla) | [HaldirOutbox.cfg](../../formal/tla/HaldirOutbox.cfg) | Outbox order: a sink that never answers does not keep new commands from the others, a sink that accepted a command does not get it again, also when that cannot be saved, nothing is delivered after its time |
| [HaldirOffense.tla](../../formal/tla/HaldirOffense.tla) | [HaldirOffense.cfg](../../formal/tla/HaldirOffense.cfg) | Repeat offenders: one offence per served ban, longer bans across sessions and restarts, decay, unban clears the history, longer session bans never widen to the whole address, session bans from before the unban of a prefix never bring its ban back |
| [HaldirRelease.tla](../../formal/tla/HaldirRelease.tla) | [HaldirRelease.cfg](../../formal/tla/HaldirRelease.cfg), [HaldirReleasePf.cfg](../../formal/tla/HaldirReleasePf.cfg) | How a ban leaves the drivers: an unban is not undone by a command on its way, an entry without a time limit of its own (`pf`, Cloudflare) goes when its ban ends, a second ban in force keeps it, neither a reboot nor a reload of the host firewall loses the kernel entries, nor does a file of saved rules bring back old ones, also when shadow mode ends while the daemon runs |
| [HaldirSafetyTrace.tla](../../formal/tla/HaldirSafetyTrace.tla) | [HaldirSafetyTrace.cfg](../../formal/tla/HaldirSafetyTrace.cfg) | Code-to-model trace refinement verifying real Rust traces exported by `crates/haldir-sim/examples/export_tla_trace.rs` refine `HaldirSafety.tla` |

## 4. Kani CBMC Bounded Proofs (23 Harnesses)

Verified in CI (`formal-kani` job) and locally via `cargo kani -p haldir-core && cargo kani -p haldir-ebpf-common`:

| Module | Proofs | Invariants Verified |
| --- | --- | --- |
| `crates/haldir-core/src/canary/kani_proofs.rs` | 2 | Stateless canary verification & constant-time matching bounds |
| `crates/haldir-core/src/canonical/kani_proofs.rs` | 1 | Path canonicalizer traversal & null-byte safety |
| `crates/haldir-core/src/classifier/kani_proofs.rs` | 2 | Classifier allowlist precedence, containment monotonicity, & IPv6 `/64` `TarpitCidr`/`DropCidr` NAT-safety |
| `crates/haldir-core/src/classifier/peer.rs` | 1 | Peer-sync allowlist/action safety & public plaintext `http://` guard |
| `crates/haldir-core/src/classifier/peer_mesh.rs` | 1 | Peer revocation & anti-entropy convergence safety |
| `crates/haldir-core/src/edl.rs` | 1 | EDL feed (`/_haldir/admin/blocklist.txt`) allowlist, IPv4-mapped IPv6, supernet, NAT-session & default tarpit exclusion safety |
| `crates/haldir-core/src/ja4.rs` | 1 | Pure Sans-IO TLS ClientHello FoxIO JA4 parser panic-freedom, GREASE filtering & output format bounds |
| `crates/haldir-core/src/proxy_v2.rs` | 1 | PROXY protocol v2 binary header parser bounds (zero panic/OOB) |
| `crates/haldir-core/src/router/kani_proofs.rs` | 1 | Router bulkhead permit & token budget bounds |
| `crates/haldir-core/src/sentinel/kani_proofs.rs` | 1 | Sentinel verdict allowlist precedence, shadow-default, & never-`DropIp`/`DropCidr` safety |
| `crates/haldir-core/src/tarpit/kani_proofs.rs` | 4 | `PassiveOnlySanitizer` bounds plus `verify_tarpit_sink_token_tamper_and_tetris_unwinnable` (`40 B` Stealth / `52 B` Tetris wire tamper rejection, domain bounds, panic-freedom, `score <= 9,980 < 10,000`) |
| `crates/haldir-core/src/vfs/kani_proofs.rs` | 1 | SSH decoy VFS inode/byte quota & path confinement |
| `crates/haldir-core/src/waf/kani_proofs.rs` | 4 | Zero-Rule WAF bounded decoding, traversal exclusion, `AdaptiveRateGuard`, `ScriptProbeGuard` bounds/dedup, and panic-freedom |
| `crates/haldir-ebpf-common/src/lib.rs` | 2 | XDP `evaluate_xdp_lookup` & `evaluate_xdp_lookup_with_cidr` allowlist & tarpit precedence |

## 5. Coverage-Guided Fuzz Targets (`fuzz/fuzz_targets/`, 19 Targets)

`fuzz_beacon.rs`, `fuzz_behavior_kv.rs`, `fuzz_camouflage.rs`, `fuzz_canonical.rs`, `fuzz_decoy_elastic.rs`, `fuzz_decoy_mysql.rs`, `fuzz_decoy_postgres.rs`, `fuzz_decoy_redis.rs`, `fuzz_exploit_traps.rs`, `fuzz_hmdl_parser.rs`, `fuzz_proxy_v2.rs`, `fuzz_response_dlp.rs`, `fuzz_sanitizer.rs`, `fuzz_sentinel_wire.rs`, `fuzz_tarpit_sink.rs`, `fuzz_tetragon_json.rs`, `fuzz_vfs_shell.rs`, `fuzz_waf.rs`, and `fuzz_watch_log.rs`.

## 6. Project-Local Engineering Skills (`.agents/skills/`)

- [haldir-formal-change](../../.agents/skills/haldir-formal-change/SKILL.md)
- [haldir-zero-mock-testing](../../.agents/skills/haldir-zero-mock-testing/SKILL.md)
- [haldir-security-audit](../../.agents/skills/haldir-security-audit/SKILL.md)
- [haldir-proxmox-profiling](../../.agents/skills/haldir-proxmox-profiling/SKILL.md)
- [haldir-rust-hardening](../../.agents/skills/haldir-rust-hardening/SKILL.md)

## 7. Scientific References (Cognitive Goal-Sink Tarpit)

The figures are those of the papers, from laboratories; none of them measures Haldir. What each paper does and does not show is in `docs-site/src/content/docs/docs/parallel-deception.mdx` (Scientific References).

1. Ayzenshteyn, Weiss, Mirsky — *"Cloak, Honey, Trap: Proactive Defenses Against LLM Agents"* (**USENIX Security ’25**): with the defenses two agents got through none of 11 CTF machines (hard ones they did not solve without them either); a single trap that is read works in `55–68%`; `> 95%` for five traps is computed, not measured; the loop trap is not part of the comparison.
2. Kumar et al. — *"OverThink: Slowdown Attacks on Reasoning LLMs"* (`arXiv:2502.02542`): decoy problems with many steps to check raise reasoning tokens up to `46×` in question answering, at most `2.8×`, `4.3×` and `12.7×` in three coding agents.
3. Lee et al. — *"Overthinking Loops in Tool-Using LLM Agents: Structural Cost Amplification via MCP Tool Registries"* (`arXiv:2602.14798`, EACL 2027 Findings): circular tools in the agent's own MCP registry raise token use by `4.3–20.3×` (`142.4×` stood only in the first version).
4. Beltrán-López et al. — *"Adaptive LLM-Driven Honeypots vs. LLM-Driven Attackers: Does Narrative Coherence Improve Deception?"* (`arXiv:2611.22589`, `1,150` SSH sessions): coherent decoys, advanced simulated attackers: median `40 -> 165` commands, abandonment `86% -> 52%`, nearly always from loss of interest and not from detection.
5. Wang, Yu, Sun — *"AgentTrap: Stateful Feedback Deception against Autonomous Penetration Testing Agents"* (`arXiv:2610.02869`): break-ins `46/48` without a defense, `44/48` static, `43/48` fixed steps, `38/48` reactive, partly by obtaining the attacker's API key, which Haldir excludes.
6. Xie et al. — *"LLM-Based Penetration Testing in the Presence of Honeypots"* (`arXiv:2609.08093`): attackers that leave hosts with templated, inconsistent or stateless answers; reason for the `stealth` anti-goal.
7. Burgiel (1997) — *"How to lose at Tetris"* & Hatetris depth-1 minimax: alternating `S`/`Z` guaranteed top-out paired with worst-piece depth-1 minimax (`score <= 9,980 < 10,000`).

## 8. Scientific References (Haldir Sentinel Trainer v4)

All four upgrades live strictly inside `crates/haldir-sentinel-train` and keep **100% `.hmdl` v1 compatibility** (`DualHeadDilatedConvMlpV1`, `2,098,548` params, `53` tensors). Proxmox KVM controlled A/B (`1,208` real-time sessions, `42,966` requests/lane, seed `20261222`): in the `caddy` lane (`nat_safe=true`, sorted headers), `sentinel-v4.hmdl` raised OOD attack recall from **`31.7%` (`152/480`) to `49.4%` (`237/480`, `+17.7` pp / `+85` sessions)** at **`0.2%` benign FP (`1/528`, passing `<= 1%` point-estimate gate; CI `[0.0, 1.1]`)** vs. `v3` `0.0%` (`0/528`), cutting sidecar CPU `4.22 s -> 3.82 s` (`-9.5%`) and PSS `15.84 -> 13.85 MiB` (`-12.6%`) with `0` dropped events and SIGKILL fail-open PASS. Honest verified limitation: the `nginx` lane (unsorted client header order) regressed benign FP `6.2%` -> `18.0%` (`95/528`) because Chromium emits 3 header wire orders and `compute_http_fingerprint` (`crates/haldir-core/src/actor.rs`) hashes unsorted header names (queued for order-invariant / JA4-keyed session fingerprinting); both models remain `FAIL` vs. the `>= 95%` attack recall gate, so keep `sentinel.mode = "shadow"`.

1. *ANADOE (2025)* / *IEEE TDSC Outlier Exposure*: Autoencoder Outlier Exposure (OE) margin-hinge loss (`--ae-oe-weight 0.25`, `--ae-oe-margin 2.0`), resolving the Autoencoder Generalization Paradox by penalizing attack reconstruction MSE below the margin with exact analytic gradients (`mse >= margin` yields zero gradient).
2. *Guida et al. (IEEE TDSC 2026)* / `arXiv (Sep 2026)`: Anti-shortcut window augmentation (`--no-augment`; defaults `status_dropout = 0.50`, `proxy_header_jitter = true`, `timing_jitter = true`, `shortcut_dropout = 0.12`) and 12-cohort behavioral GroupDRO (`--dro-eta 0.05`, weights clamped `[0.5, 4.0]`), eliminating reverse-proxy header and synthetic timing shortcuts.
3. *PUMD (2026)* / *FLANDRE* (`arXiv Jul 2026`): Contamination-robust PU / trimmed loss (`--trim-fraction 0.02`; internal defaults `trim_warmup_epochs = 2`, `trim_floor_weight = 0.10`), downweighting the high-loss benign tail after warmup to isolate unlabeled stealth bots in real production Caddy logs.
4. *Octo (USENIX/IEEE 2024–2025)*: Quantization-Aware Training (QAT) with Straight-Through Estimator (`--qat-epochs 3`), applying symmetric per-output-channel INT8 fake quantization matching `.hmdl` v1 `quantize_row_i8` across all 15 quantized 2D weight tensors during the final `qat_epochs` (when `epochs >= 2`).
