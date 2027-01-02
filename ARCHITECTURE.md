# ARCHITECTURE.md — Haldir System-of-Record Architecture Map

Authoritative map of Haldir's crate boundaries, strict inward dependency layers, cross-cutting security/runtime interfaces, and current hot spots.

## 1. Strict Directional Layer Model

Dependencies flow strictly inward — lower layers never import upper layers, and sibling surface adapters never depend on each other:

```text
Layer 0 — Pure Sans-IO Core & Kernel ABI (zero I/O, zero async, zero clocks/RNG)
  ├── haldir-core           (FSM, canaries, stealth, zero-rule WAF, SIMD traps, correlator, VFS, sanitizer)
  ├── haldir-ebpf-common    (#![no_std] XDP ABI structs + XdpStats + evaluate_xdp_lookup_with_cidr + Kani proofs)
  └── haldir-sentinel-proto (pure wire frames, DualHeadDilatedConvMlpV1 arch constants, .hmdl v1 format, BLAKE3 MAC)
          │
          ▼
Layer 1 — Persistence, LLM & Enforcement Adapters
  ├── haldir-storage        (real SQLite WAL single-writer store, canary registry, llm_call_events, transactional outbox)
  ├── haldir-llm            (OpenAI-compatible Tier-1/Tier-2 client, circuit breakers, sanitizer gate)
  ├── haldir-enforce        (lock-free ArcSwap BanTable + CIDR, nftables/pf, multi-NIC aya XDP + stats, PQ webhooks, PeerSyncEnforcer, sinks)
  └── haldir-ebpf           (excluded Linux aya-ebpf XDP ELF: LpmTrie allowlist + exact/CIDR blocklists + PerCpuArray stats)
          │
          ▼
Layer 2 — Protocol & Telemetry Surface Adapters (ZERO sibling coupling)
  ├── haldir-http           (HTTP/1.0-1.1/2/3 + WebSocket proxy, PQ-TLS 1.3 + live cert reload, WAF, LLM tarpit, decoys)
  ├── haldir-ssh            (PQ russh honeypot, strict 2-cred auth, live SIGHUP reload, Ubuntu VFS, lateral, slow tarpit)
  ├── haldir-tetragon       (Cilium Tetragon JSONL + Unix/TCP gRPC ingestion with live SIGHUP policy reload)
  ├── haldir-decoy          (opt-in Redis RESP, MySQL v10, PostgreSQL v3, Elasticsearch HTTP decoys + live SIGHUP reload)
  ├── haldir-edge-core      (pure-safe Edge orchestrator over haldir-core: allowlist, canaries, decoys, WAF, tarpit, DLP, KV)
  └── haldir-wasm           (excluded ~55-line wasm-bindgen leaf bridge for packages/haldir-edge `@haldir/edge`)
          │
          ▼
Layer 3 — Verification, Fuzzing, Edge AI Micro-Sidecar & Sole Composition Root
  ├── haldir-sim            (Zero-Mock deterministic simulation, Honeyval eval, TLA+ trace exporter, profiling harness)
  ├── haldir-sentinel       (standalone <500 KiB pure-safe Rust INT8 Edge AI Unix-socket sidecar, Landlock ABI::V5, SO_PEERCRED)
  ├── haldir-sentinel-train (offline pure-Rust trainer, Caddy & behavioral KV Action|Reaction extractor, INT8 calibrator, ML-DSA-65 signer)
  ├── fuzz/                 (excluded cargo-fuzz crate: 22 libfuzzer-sys parser/deception/decoy/DLP/sentinel/tarpit-sink/behavior-kv/mcp/threat-intel/ai-guard targets)
  └── haldir-cli            (sole binary composition root: CLI, Landlock sandbox, flat SIEM telemetry, SIGHUP, TUI, reports)
```

## 2. Domain & Crate Map

| Crate / Workspace | Layer | Responsibility | Allowed Workspace Dependencies |
| --- | --- | --- | --- |
| `crates/haldir-core` | 0 | Pure Sans-IO state machine (`classifier`), `CanaryEngine` + polymorphic stealth helpers (`canary/stealth.rs`), `PassiveOnlySanitizer` + `SafeDeceptionPayload`, SIMD exploit traps (`exploit_traps`, incl. OAST callbacks & F5 BIG-IP), opt-in zero-rule syntactic/behavioral WAF (`waf`, incl. suspicious UA & `[waf.ai_guard]` LLM/MCP prompt-injection/Unicode-smuggling guard), MITRE ATT&CK/ATLAS/D3FEND classifier (`mitre.rs`), STIX 2.1 bundle renderer (`stix.rs`), Blue-Team MCP protocol core (`mcp_defender*.rs`), inbound Threat-Intel EDL parser (`threat_intel.rs`), BLAKE3 hash-chained audit ledger (`ledger.rs`), multi-layer kill-chain correlator (`correlator.rs`), canonicalizer, PROXY protocol v2, router budget, Ubuntu VFS (`vfs`), and config policies (`policy`) | *(none)* |
| `crates/haldir-ebpf-common` | 0 | `#![no_std]` XDP map ABI (`BlockEntry`, `Ipv6Key`, `XdpStats`, `evaluate_xdp_lookup_with_cidr`) shared by kernel eBPF and userspace + 2 `#[kani::proof]` harnesses | *(none)* |
| `crates/haldir-sentinel-proto` | 0 | Pure Sans-IO fixed-size Unix socket frames (`112 B` event, `92 B` verdict, `16 B` heartbeat), `DualHeadDilatedConvMlpV1` architecture constants (`2,098,548` params, 53 tensors), `.hmdl` v1 envelope format, and constant-time keyed BLAKE3 verdict MAC (`blake3`, `subtle` only) | *(none)* |
| `crates/haldir-ebpf` | 1 | Linux `aya-ebpf` XDP program (`exclude`d from root workspace); BTF `.maps`, `LpmTrie` CIDR allowlists (`ALLOWLIST_V4`/`ALLOWLIST_V6`), exact `LruHashMap` + CIDR `LpmTrie` blocklists (`BLOCKLIST_CIDR_V4`/`V6`), `PerCpuArray<XdpStats, 1>`, 2-tag QinQ VLAN parser | `haldir-ebpf-common` |
| `crates/haldir-storage` | 1 | Dedicated writer-thread SQLite WAL store (`PRAGMA journal_mode = WAL`, `temp_store = MEMORY`, `0600` symlink-safe files), canary store, durable `llm_call_events` accounting, transactional outbox with per-row poison-pill dead-lettering | `haldir-core` |
| `crates/haldir-llm` | 1 | Bounded OpenAI-compatible multi-tier deception LLM client with circuit breakers, scrubbed API keys, and mandatory `PassiveOnlySanitizer` output gating | `haldir-core` |
| `crates/haldir-enforce` | 1 | Lock-free `ArcSwap<BanSnapshot>` `BanTable` (`DEFAULT_MAX_BAN_ENTRIES`, CIDR prefix bans + `TarpitCidr` + isolated `feed_rules` snapshot + tombstones, `O(N)` `apply_batch`), inbound Threat-Intel EDL sync (`threat_intel_sync.rs`), `nftables`/`pf`, multi-NIC Linux `aya` XDP loader/stats reader & map reconciler, `ML-DSA-65` + HMAC-SHA256 webhooks, `PeerSyncEnforcer` (HMAC-v2 mesh federation), `CloudflareListEnforcer`, `CrowdSecLapiEnforcer`, `AlertSinkEnforcer` (Slack/Discord/rich OCSF v1.1 with MITRE `attacks[]`, `observables[]`, `finding_info.analytic`, `d3fend`) | `haldir-core`, `haldir-ebpf-common`, `haldir-storage` |
| `crates/haldir-http` | 2 | Dual-mode HTTP/1.0, HTTP/1.1, HTTP/2 (`h2`/`h2c`), HTTP/3 (`h3`/QUIC over `aws-lc-rs`, zero `ring`), and WebSocket (`101`) inline/forward-auth proxy, multi-host virtual-host routing (`[[http.proxy.routes]]`) with health-checked round-robin pools, opt-in gzip compression, dynamic SNI `SniCertStore` + pure-Rust automatic ACME v2 HTTP-01 TLS (`[http.proxy.acme]`), native PQ-TLS 1.3 with zero-downtime `SIGHUP` cert rotation (`ArcSwap<Option<TlsAcceptor>>` + `quinn::Endpoint::set_server_config`), opt-in `@haldir/beacon` browser micro-sensor endpoints (`[http.beacon]`), authenticated STIX 2.1 (`/_haldir/admin/stix-bundle.json`) & EDL (`/_haldir/admin/blocklist.txt`) feeds, separated `:9091` TCP + optional Unix domain socket (`http.check_unix_socket`, `/run/haldir/check.sock`, mode `0660`, `(dev, ino)` guard) check listener vs `:9090` admin vs optional isolated `peer_listen_addr` (`POST /_haldir/ingest/peer-sync`), `admin_security_guard`, stealth bait, opt-in zero-rule WAF (SQLi/XSS/Shell/XXE/SSTI/NoSQLi + multipart + `ScriptProbeGuard` + Response DLP + `[waf.ai_guard]` AI/LLM/MCP firewall), optional `DeceptionLlm::simulate_http` tarpit, fake internal APIs, SourceMap/OpenAPI/GraphQL/MCP/VLM traps, Auto-Camouflage maze | `haldir-core`, `haldir-enforce`, `haldir-llm`, `haldir-storage` |
| `crates/haldir-ssh` | 2 | Post-quantum `russh` honeypot (`mlkem768x25519`/`sntrup761`) that offers what the OpenSSH version in its banner offers (`algorithms.rs`), strict 2-cred constant-time `SshAuthPolicy` + live `SshReloadHandle`, Ubuntu 24.04 VFS shell of a machine that follows from the node secret and the clock (`vfs/host.rs`), with bounded pipelines, command chains and output redirections (`MAX_SHELL_OUTPUT_BYTES = 64 KiB`), lateral-movement auditing (`lateral.rs`), pre-auth connection cap, slow tarpit | `haldir-core`, `haldir-enforce`, `haldir-llm`, `haldir-storage` |
| `crates/haldir-tetragon` | 2 | Cilium Tetragon JSONL log + Unix/TCP gRPC (`protox` pure-Rust) ingestion for `kprobe`/`process_lsm` host canary and credential-harvest telemetry with live `TetragonReloadHandle` | `haldir-core`, `haldir-enforce`, `haldir-storage` |
| `crates/haldir-decoy` | 2 | Opt-in `[decoy_services]` network deception listeners (Redis RESP, MySQL v10, PostgreSQL wire v3, Elasticsearch HTTP) wired behind `DecoyServicesConfig`, `DecoyReloadHandle`, and `KillChainLayer::DecoyService` | `haldir-core`, `haldir-enforce`, `haldir-storage` |
| `crates/haldir-edge-core` | 2 | Pure-safe (`unsafe_code = "forbid"`) Edge orchestration engine over `haldir-core` (allowlist, canaries, `wp_users_decoy`, `@haldir/beacon` ingest, exploit decoys, zero-rule WAF + bounded guards, adaptive tarpit sink, Response DLP, v1 behavioral KV) | `haldir-core` |
| `crates/haldir-wasm` | 2 | Excluded ~55-line `wasm-bindgen` leaf bridge compiling `haldir-edge-core` to `wasm32-unknown-unknown` (`scripts/build-wasm.sh`) for `packages/haldir-edge` (`@haldir/edge` zero-dep Web Standard TS runtime) and `packages/haldir-beacon` (`@haldir/beacon`) | `haldir-edge-core` |
| `crates/haldir-sim` | 3 | Zero-Mock deterministic simulation testing (`haldir sim`), Honeyval adversarial benchmark (`haldir eval`), Rust-to-TLA+ trace exporter (`examples/export_tla_trace.rs`), and Proxmox profiling micro-harness (`examples/profile_harness.rs`) | `haldir-core`, `haldir-enforce`, `haldir-storage` |
| `crates/haldir-sentinel` | 3 | Standalone `< 500 KiB` pure-safe Rust Edge AI micro-sidecar (`haldir-sentinel` binary, zero `clap`/`tokio`/`serde`): fail-closed `ML-DSA-65` + BLAKE3 `.hmdl` v1 loader, INT8 dilated-conv + MLP + benign-AE inference, Linux `SO_PEERCRED` Unix socket server (`0660`), pre-loop Landlock `ABI::V5` confinement | `haldir-sentinel-proto` |
| `crates/haldir-sentinel-train` | 3 | Standalone offline pure-Rust trainer (`haldir-sentinel-train` binary): `keygen`, zero-PII streaming Caddy JSON log extractor (`extract-caddy`), deterministic 4-class synthetic generator (`gen-sim`), multi-threaded AdamW/CE+AE trainer, INT8 per-channel quantizer & FPR calibrator, `ML-DSA-65` signer, and `verify-hmdl` | `haldir-sentinel-proto` |
| `fuzz/` | 3 | Excluded `cargo-fuzz` workspace with 22 panic-free `libfuzzer-sys` targets (`fuzz_ai_guard`, `fuzz_beacon`, `fuzz_behavior_kv`, `fuzz_camouflage`, `fuzz_canonical`, `fuzz_decoy_{elastic,mysql,postgres,redis}`, `fuzz_exploit_traps`, `fuzz_hmdl_parser`, `fuzz_mcp_defender`, `fuzz_proxy_v2`, `fuzz_response_dlp`, `fuzz_sanitizer`, `fuzz_sentinel_wire`, `fuzz_tarpit_sink`, `fuzz_tetragon_json`, `fuzz_threat_intel_feed`, `fuzz_vfs_shell`, `fuzz_waf`, `fuzz_watch_log`) | `haldir-core`, `haldir-decoy`, `haldir-sentinel-proto`, `haldir-tetragon` |
| `crates/haldir-cli` | 3 | Sole composition root (`haldir` binary): `init`, `run`, `watch`, `validate-config`, `canary` (`generate`/`revoke`/`list`/`plant`), `mcp` (read-only default + policy-gated `--allow-actions` Blue-Team MCP stdio server), `sim`, `eval`, `top`, `report` (Markdown/JSON/STIX 2.1 + MITRE ATT&CK/ATLAS/D3FEND matrix + `--bundle <DIR>` BLAKE3 + `ML-DSA-65` forensic bundle), `verify-bundle` (offline `--pubkey` verifier), `bans` (`list`/`unban`/`ban-cidr`/`dead-letters`/`requeue-dead-letters`), `unban`, `check` (with Zero-Rule WAF & `[waf.ai_guard]`), `update` (SHA-256 + `.prev` rollback + offline), `doctor`, `status`, `reload`, `test-alert`, `emit-bait` (incl. `beacon`), `emit-wp-plugin`; 7 official SigmaHQ detection rules (`deploy/sigma/`); pre-Tokio Linux Landlock sandbox (`sandbox.rs`), flat SIEM `RotatingAuditWriter`, `SIGHUP` hot-reload, retention pruner, bounded 5s shutdown | All userspace crates (`haldir-ebpf-common` transitive via `haldir-enforce`; `haldir-ebpf` excluded) |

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
| **Flat SIEM NDJSON Logging** | `crates/haldir-cli/src/telemetry.rs`, `crates/haldir-cli/src/audit_writer.rs` | `tracing_subscriber` JSON layer with `flatten_event(true)`, `with_current_span(false)`, `with_span_list(false)`, `with_ansi(false)`; symlink-safe `0600` `RotatingAuditWriter` (`audit_max_bytes`, `audit_max_backups`, never splits JSON lines); zero event field named `target` (prevents duplicate top-level `"target"` key collision with tracing metadata; use `enforcement_target`); zero Rust `Debug` enum dumps (`Some(`, `Ip(`, `DropIp {`). HTTP events log request paths only through `haldir_core::audit_safe_path`; observe-only `waf_detection` repeats go through the bounded `WafDetectionLog` (`crates/haldir-http/src/waf_log.rs`), and consumers add up `waf_count`. |
| **Passive Deception Boundary** | `crates/haldir-core/src/tarpit/sanitizer.rs` | `SafeDeceptionPayload(String)` is constructible **only** via `PassiveOnlySanitizer::sanitize`. Rejects outbound URLs outside `allowed_origin`, protocol-relative/encoded smuggling, and active hack-back commands across raw and decoded views. |
| **Lock-Free Enforcement & Lock Hierarchy** | `crates/haldir-enforce/src/ban_table/mod.rs`, `crates/haldir-http/src/persist.rs`, `crates/haldir-http/src/admin_ops.rs`, `crates/haldir-ssh/src/persist.rs` | Hot-path reads use lock-free `ArcSwap<BanSnapshot>::load()`. Mutations serialize behind `BanTable::write_mu`. Strict acyclic lock order: **`actors` -> `BanTable::write_mu`** (never reverse). The offence history lock in `ban_table/offenses.rs` is a leaf: it may be taken under `actors`, and nothing is locked while it is held. Zero `std::sync::MutexGuard` held across `.await`; poison recovery via `unwrap_or_else(PoisonError::into_inner)`. |
| **Zero-Fingerprint Stealth Surface** | `crates/haldir-core/src/canary/stealth.rs`, `crates/haldir-http/src/stealth_bait.rs`, `crates/haldir-ssh/src/auth_policy.rs` | Standard RFC 8288 `Link: <<stealth_path>>; rel="…"` (one of four relations per node; appended, never overwriting upstream `Link`), `X-Request-Id` (inserted only if absent), per-node stealth prefix (`STEALTH_BAIT_FOLDERS` + a hash, or `http.bait_path_prefix`), 60s + path-scoped polymorphic BLAKE3 + stateless HMAC-SHA256 tokens, opt-in JSON `_trace` (`http.inject_json_canaries`), and strict 2-cred constant-time SSH auth rejecting unknown public keys by default. |
| **Process Confinement & Binary Hardening** | `crates/haldir-cli/src/sandbox.rs`, `crates/haldir-cli/src/main.rs`, `crates/haldir-storage/src/store/mod.rs`, `.github/workflows/release.yml` | Pure-Rust Linux Landlock `ABI::V5` applied in `main.rs` **while single-threaded before constructing the Tokio runtime** so all threads inherit confinement atomically (`haldir_landlock_enforced` gauge; grants non-execute `rw_paths` for `http.check_unix_socket` parent directory and creates it at `0750` if absent); SQLite enforces `PRAGMA temp_store = MEMORY` so temp files never require `/tmp` write access; release builds ship two-stage PGO-optimized glibc Full RELRO/BIND_NOW/PIE and musl Static PIE with CycloneDX 1.5 SBOM + Sigstore provenance. |
| **Zero-Latency Edge AI Sidecar Bridge** | `crates/haldir-core/src/policy/sentinel.rs`, `crates/haldir-sentinel-proto`, `crates/haldir-sentinel`, `crates/haldir-http`, `crates/haldir-cli` | Opt-in (`sentinel.enabled = false`, `mode = "shadow"` default). `haldir` streams fixed `112 B` zero-PII behavioral event frames over a bounded non-blocking channel (`queue_capacity = 2048`) to the standalone `haldir-sentinel` Unix domain socket (`/run/haldir/sentinel.sock`); zero blocking or model weights on the HTTP `/_haldir/check` hot path (`haldir-cli` carries zero Cargo dependency on `haldir-sentinel` or `haldir-sentinel-train`). Verdicts return as keyed BLAKE3-MAC-authenticated `92 B` frames, honoring `allowlist_cidrs` unconditionally and never emitting `DropIp`/`DropCidr`. |

## 5. Current Hot Spots & Active Work Areas

1. **HTTP Inline Hot Path (`crates/haldir-http/src/{inline_proxy,http3,ws_proxy,conn}.rs`, `crates/haldir-core/src/exploit_traps/`, `crates/haldir-core/src/waf/`)**: Serves HTTP/1.0, HTTP/1.1, HTTP/2 (`h2`/`h2c`), HTTP/3 (`h3`/QUIC), and WebSocket (`101`) while staying zero-alloc on clean requests and strictly bounded on POST/multipart inspection (`waf.inspect_post_body_bytes <= 65536`) and fail-open timeouts.
2. **Parallel Deception Layer**: Fake Ubuntu OS VFS + lateral movement (`haldir-core`/`haldir-ssh`), `haldir canary plant` + `deploy/tetragon/haldir-kernel-deception.yaml`, Fake Internal APIs (`/admin/api/users`, `/internal/config`), `haldir-decoy` TCP listeners (Redis, MySQL, PostgreSQL v3, Elasticsearch) with 4 dedicated fuzz targets, HTTP/SSH `DeceptionLlm` wiring with durable `llm_call_events` accounting, and `haldir-core::correlator`.
3. **Config & Reload Atomicity (`crates/haldir-http/src/reload.rs`, `crates/haldir-cli/src/reload.rs`)**: `SIGHUP` atomically swaps `ArcSwap<HttpConfigSnapshot>`, TCP `TlsAcceptor` + QUIC `ServerConfig`, `SshReloadHandle`, `DecoyReloadHandle`, `TetragonReloadHandle`, and `BanTable` allowlists (`Enforcer::replace_allowlist`), failing closed on invalid TOML, invalid PEM certs, or missing secrets.
4. **Places of the Inline Proxy (`crates/haldir-http/src/{places,lobby,begin,waiting_room,queue,slots,visits,rules,held,crowd}.rs`)**: Who gets a connection and a permit, who waits, and who makes way when there are more than there is room for. All decisions are taken under one short lock on `places::Table`, without `.await`. Memory is counted from the moment a request is read (`begin.rs`), and in the kernel as well (`buffers.rs`, `sending.rs`, `closing.rs`). The rules, and those that were tried and withdrawn, are in [docs/RELIABILITY.md](docs/RELIABILITY.md) and [claude-progress.md](claude-progress.md). Compare any change with the last release on a full site without an attack (`tests/busy_site_real.rs`) as well as under one.

## 6. Architecture Change Checklist

Before modifying cross-crate interfaces or state transitions:

- [ ] Verify layer direction (no upward or sibling imports) and keep every `src/**/*.rs` file `<= 300` lines.
- [ ] For state-machine, allowlist/XDP, router-budget, or outbox changes, update `formal/tla/*.tla` first and run `./scripts/verify-tla.sh`.
- [ ] For any new untrusted parser/decoder, add a panic-free fuzz target under `fuzz/fuzz_targets/`.
- [ ] Verify lock ordering (`actors -> BanTable::write_mu`), zero `std::sync::Mutex` across `.await`, and flat SIEM log keys (no duplicate `"target"`).
- [ ] Run `./scripts/verify-all.sh` and update [ARCHITECTURE.md](ARCHITECTURE.md), [docs/QUALITY_SCORE.md](docs/QUALITY_SCORE.md), and [claude-progress.md](claude-progress.md) if boundaries or status changed.
