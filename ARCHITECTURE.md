# ARCHITECTURE.md — Haldir System-of-Record Architecture Map

Authoritative map of Haldir's crate boundaries, strict inward dependency layers, cross-cutting security/runtime interfaces, and current hot spots.

## 1. Strict Directional Layer Model

Dependencies flow strictly inward — lower layers never import upper layers, and sibling surface adapters never depend on each other:

```text
Layer 0 — Pure Sans-IO Core & Kernel ABI (zero I/O, zero async, zero clocks/RNG)
  ├── haldir-core          (FSM, canaries, stealth, zero-rule WAF, SIMD traps, correlator, VFS, sanitizer)
  └── haldir-ebpf-common   (#![no_std] XDP ABI structs + evaluate_xdp_lookup + Kani proof)
          │
          ▼
Layer 1 — Persistence, LLM & Enforcement Adapters
  ├── haldir-storage       (real SQLite WAL single-writer store, canary registry, transactional outbox)
  ├── haldir-llm           (OpenAI-compatible Tier-1/Tier-2 client, circuit breakers, sanitizer gate)
  ├── haldir-enforce       (lock-free ArcSwap BanTable, nftables/pf, aya XDP sync, PQ webhooks, CF/CrowdSec/OCSF sinks)
  └── haldir-ebpf          (excluded Linux aya-ebpf XDP ELF: LpmTrie allowlist + LruHashMap blocklist)
          │
          ▼
Layer 2 — Protocol & Telemetry Surface Adapters (ZERO sibling coupling)
  ├── haldir-http          (standalone/inline/forward_auth proxy, PQ-TLS 1.3, stealth bait, WAF, MCP/VLM/API decoys)
  ├── haldir-ssh           (PQ russh honeypot, strict 2-cred auth, Ubuntu VFS shell, lateral movement, slow tarpit)
  ├── haldir-tetragon      (Cilium Tetragon JSONL + Unix/TCP gRPC kprobe/LSM ingestion)
  └── haldir-decoy         (opt-in Redis RESP, MySQL v10, Elasticsearch HTTP network decoy listeners)
          │
          ▼
Layer 3 — Verification, Fuzzing & Sole Composition Root
  ├── haldir-sim           (Zero-Mock deterministic simulation, Honeyval eval, TLA+ trace exporter, profiling harness)
  ├── fuzz/                (excluded cargo-fuzz crate: 8 libfuzzer-sys parser/deception targets)
  └── haldir-cli           (sole binary composition root: CLI, Landlock sandbox, flat SIEM telemetry, SIGHUP, TUI, reports)
```

## 2. Domain & Crate Map

| Crate / Workspace | Layer | Responsibility | Allowed Workspace Dependencies |
| --- | --- | --- | --- |
| `crates/haldir-core` | 0 | Pure Sans-IO state machine (`classifier`), `CanaryEngine` + polymorphic stealth helpers (`canary/stealth.rs`), `PassiveOnlySanitizer` + `SafeDeceptionPayload`, SIMD exploit traps (`exploit_traps`), opt-in zero-rule syntactic/behavioral WAF (`waf`), multi-layer kill-chain correlator (`correlator.rs`), canonicalizer, PROXY protocol v2, router budget, Ubuntu VFS (`vfs`), and config policies (`policy`) | *(none)* |
| `crates/haldir-ebpf-common` | 0 | `#![no_std]` XDP map ABI (`BlockEntry`, `Ipv6Key`, `evaluate_xdp_lookup`) shared by kernel eBPF and userspace + `#[kani::proof]` harness | *(none)* |
| `crates/haldir-ebpf` | 1 | Linux `aya-ebpf` XDP program (`exclude`d from root workspace); BTF `.maps`, `LpmTrie` CIDR allowlists (`ALLOWLIST_V4`/`ALLOWLIST_V6`), `LruHashMap` blocklists, 2-tag QinQ VLAN parser | `haldir-ebpf-common` |
| `crates/haldir-storage` | 1 | Dedicated writer-thread SQLite WAL store (`PRAGMA journal_mode = WAL`, `temp_store = MEMORY`, `0600` symlink-safe files), canary store, durable transactional outbox with per-row poison-pill dead-lettering | `haldir-core` |
| `crates/haldir-llm` | 1 | Bounded OpenAI-compatible multi-tier deception LLM client with circuit breakers, scrubbed API keys, and mandatory `PassiveOnlySanitizer` output gating | `haldir-core` |
| `crates/haldir-enforce` | 1 | Lock-free `ArcSwap<BanSnapshot>` `BanTable` (`DEFAULT_MAX_BAN_ENTRIES`, per-IP unban tombstones, `O(N)` `apply_batch`), `nftables`/`pf`, Linux `aya` XDP loader & map reconciler, `ML-DSA-65` + HMAC-SHA256 webhooks, `CloudflareListEnforcer`, `CrowdSecLapiEnforcer`, `AlertSinkEnforcer` (Slack/Discord/OCSF v1.1) | `haldir-core`, `haldir-ebpf-common`, `haldir-storage` |
| `crates/haldir-http` | 2 | Dual-mode HTTP/inline/forward-auth proxy, native PQ-TLS 1.3 (`tokio-rustls` + `aws-lc-rs` `X25519MLKEM768`), separated `:9091` check vs `:9090` admin listeners, `admin_security_guard` (`421`/`403`/`415`/v2 HMAC), zero-fingerprint stealth bait, opt-in zero-rule WAF, fake internal APIs (`/admin/api/users`, `/internal/config`), SourceMap/OpenAPI/GraphQL/MCP/VLM traps, Auto-Camouflage streaming tarpit | `haldir-core`, `haldir-enforce`, `haldir-llm`, `haldir-storage` |
| `crates/haldir-ssh` | 2 | Post-quantum `russh` honeypot (`mlkem768x25519`/`sntrup761`), strict 2-cred constant-time `SshAuthPolicy` + non-canary pubkey rejection, realistic Ubuntu 24.04 VFS shell with bounded 4-stage pipelines (`MAX_SHELL_OUTPUT_BYTES = 64 KiB`), lateral-movement auditing (`lateral.rs`), pre-auth connection cap, slow tarpit | `haldir-core`, `haldir-enforce`, `haldir-llm`, `haldir-storage` |
| `crates/haldir-tetragon` | 2 | Cilium Tetragon JSONL log + Unix/TCP gRPC (`protox` pure-Rust) ingestion for `kprobe`/`process_lsm` host canary and credential-harvest telemetry | `haldir-core`, `haldir-enforce`, `haldir-storage` |
| `crates/haldir-decoy` | 2 | Opt-in `[decoy_services]` network deception listeners (Redis RESP, MySQL v10 handshake/ResultSet, Elasticsearch HTTP) wired behind `DecoyServicesConfig` and `KillChainLayer::DecoyService` | `haldir-core`, `haldir-enforce`, `haldir-storage` |
| `crates/haldir-sim` | 3 | Zero-Mock deterministic simulation testing (`haldir sim`), Honeyval adversarial benchmark (`haldir eval`), Rust-to-TLA+ trace exporter (`examples/export_tla_trace.rs`), and Proxmox profiling micro-harness (`examples/profile_harness.rs`) | `haldir-core`, `haldir-enforce`, `haldir-storage` |
| `fuzz/` | 3 | Excluded `cargo-fuzz` workspace with 8 panic-free `libfuzzer-sys` targets (`fuzz_camouflage`, `fuzz_canonical`, `fuzz_exploit_traps`, `fuzz_proxy_v2`, `fuzz_sanitizer`, `fuzz_tetragon_json`, `fuzz_vfs_shell`, `fuzz_waf`) | `haldir-core`, `haldir-tetragon` |
| `crates/haldir-cli` | 3 | Sole composition root (`haldir` binary): `init`, `run`, `validate-config`, `canary` (`generate`/`revoke`/`list`/`plant`), `sim`, `eval`, `top`, `report`, `bans`, `unban`, `check`, `test-alert`, `emit-bait`, `emit-wp-plugin`; pre-Tokio Linux Landlock sandbox (`sandbox.rs`), flat SIEM `RotatingAuditWriter`, `SIGHUP` hot-reload, retention pruner, bounded 5s shutdown | All userspace crates (`haldir-ebpf-common` transitive via `haldir-enforce`; `haldir-ebpf` excluded) |

## 3. Hard Dependency & Structural Rules

Mechanically verified by `./scripts/check-agent-invariants.sh`:

- **Inward DAG only**: `haldir-core` has zero workspace dependencies and zero async/IO/wall-clock/OS-RNG calls.
- **Zero sibling adapter coupling**: `haldir-http`, `haldir-ssh`, `haldir-tetragon`, and `haldir-decoy` never depend on one another; cross-layer correlation happens via `haldir-core::correlator`, `BanTable`, and `SqliteStore`.
- **Single composition root**: Only `crates/haldir-cli` wires listeners, storage, enforcers, `SIGHUP` reload, and shutdown together.
- **Zero `ring` / Zero Mocks**: `deny.toml` and `./scripts/check-agent-invariants.sh` forbid `ring`, `mockall`, `mockito`, and `wiremock`.
- **300-line file cap**: Every `crates/**/src/**/*.rs` source file stays `<= 300` lines.
- **Zero `unsafe` in userspace**: Workspace `unsafe_code = "forbid"` plus `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` outside `#[cfg(test)]`.

## 4. Cross-Cutting Interfaces

| Interface | Location(s) | Contract & Invariant |
| --- | --- | --- |
| **Flat SIEM NDJSON Logging** | `crates/haldir-cli/src/telemetry.rs`, `crates/haldir-cli/src/audit_writer.rs` | `tracing_subscriber` JSON layer with `flatten_event(true)`, `with_current_span(false)`, `with_span_list(false)`, `with_ansi(false)`; symlink-safe `0600` `RotatingAuditWriter` (`audit_max_bytes`, `audit_max_backups`, never splits JSON lines); zero event field named `target` (prevents duplicate top-level `"target"` key collision with tracing metadata; use `enforcement_target`); zero Rust `Debug` enum dumps (`Some(`, `Ip(`, `DropIp {`). |
| **Passive Deception Boundary** | `crates/haldir-core/src/tarpit/sanitizer.rs` | `SafeDeceptionPayload(String)` is constructible **only** via `PassiveOnlySanitizer::sanitize`. Rejects outbound URLs outside `allowed_origin`, protocol-relative/encoded smuggling, and active hack-back commands across raw and decoded views. |
| **Lock-Free Enforcement & Lock Hierarchy** | `crates/haldir-enforce/src/ban_table/mod.rs`, `crates/haldir-http/src/persist.rs`, `crates/haldir-http/src/admin_ops.rs`, `crates/haldir-ssh/src/persist.rs` | Hot-path reads use lock-free `ArcSwap<BanSnapshot>::load()`. Mutations serialize behind `BanTable::write_mu`. Strict acyclic lock order: **`actors` -> `BanTable::write_mu`** (never reverse). Zero `std::sync::MutexGuard` held across `.await`; poison recovery via `unwrap_or_else(PoisonError::into_inner)`. |
| **Zero-Fingerprint Stealth Surface** | `crates/haldir-core/src/canary/stealth.rs`, `crates/haldir-http/src/stealth_bait.rs`, `crates/haldir-ssh/src/auth_policy.rs` | Standard RFC 8288 `Link: <<stealth_path>>; rel="describedby"` (appended, never overwriting upstream `Link`), `X-Request-Id` (inserted only if absent), per-node stealth prefix (`STEALTH_BAIT_PREFIXES` or `http.bait_path_prefix`), 60s + path-scoped polymorphic BLAKE3 + stateless HMAC-SHA256 tokens, opt-in JSON `_trace` (`http.inject_json_canaries`), and strict 2-cred constant-time SSH auth rejecting unknown public keys by default. |
| **Process Confinement & Binary Hardening** | `crates/haldir-cli/src/sandbox.rs`, `crates/haldir-cli/src/main.rs`, `crates/haldir-storage/src/store/mod.rs`, `.github/workflows/release.yml` | Pure-Rust Linux Landlock `ABI::V5` applied in `main.rs` **while single-threaded before constructing the Tokio runtime** so all threads inherit confinement atomically (`haldir_landlock_enforced` gauge); SQLite enforces `PRAGMA temp_store = MEMORY` so temp files never require `/tmp` write access; release builds ship glibc Full RELRO/BIND_NOW/PIE and musl Static PIE with CycloneDX 1.5 SBOM + Sigstore provenance. |

## 5. Current Hot Spots & Active Work Areas

1. **HTTP Inline Hot Path (`crates/haldir-http/src/inline_proxy.rs`, `crates/haldir-core/src/exploit_traps/`, `crates/haldir-core/src/waf/`)**: Must stay zero-alloc on clean requests and strictly bounded on POST inspection (`waf.inspect_post_body_bytes <= 65536`) and fail-open timeouts.
2. **Parallel Deception Layer (`v0.2.5`)**: Fake Ubuntu OS VFS + lateral movement (`haldir-core`/`haldir-ssh`), `haldir canary plant` + `deploy/tetragon/haldir-kernel-deception.yaml`, Fake Internal APIs (`/admin/api/users`, `/internal/config`), and `haldir-core::correlator` are implemented; `haldir-decoy` TCP protocol listeners (Redis/MySQL/Elasticsearch) and Proxmox KVM E2E verification remain open in [feature_list.json](feature_list.json).
3. **Config & Reload Atomicity (`crates/haldir-http/src/reload.rs`, `crates/haldir-cli/src/reload.rs`)**: `SIGHUP` swaps `ArcSwap<HttpConfigSnapshot>`, updates `BanTable` allowlists (`Enforcer::replace_allowlist`), and fails closed on invalid TOML or missing secrets.

## 6. Architecture Change Checklist

Before modifying cross-crate interfaces or state transitions:

- [ ] Verify layer direction (no upward or sibling imports) and keep every `src/**/*.rs` file `<= 300` lines.
- [ ] For state-machine, allowlist/XDP, router-budget, or outbox changes, update `formal/tla/*.tla` first and run `./scripts/verify-tla.sh`.
- [ ] For any new untrusted parser/decoder, add a panic-free fuzz target under `fuzz/fuzz_targets/`.
- [ ] Verify lock ordering (`actors -> BanTable::write_mu`), zero `std::sync::Mutex` across `.await`, and flat SIEM log keys (no duplicate `"target"`).
- [ ] Run `./scripts/verify-all.sh` and update [ARCHITECTURE.md](ARCHITECTURE.md), [docs/QUALITY_SCORE.md](docs/QUALITY_SCORE.md), and [claude-progress.md](claude-progress.md) if boundaries or status changed.
