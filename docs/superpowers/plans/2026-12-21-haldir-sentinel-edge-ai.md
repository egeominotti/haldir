# Haldir Sentinel — Edge AI Behavioral Micro-Sidecar Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and verify **Haldir Sentinel** (`v0.3.0`): a standalone pure-safe Rust behavioral Edge AI micro-sidecar (`< 500 KiB` Linux musl binary), a post-quantum `ML-DSA-65`-signed quantized INT8 `.hmdl` v1 model format (`~2.10M` parameters), an offline pure-Rust trainer/calibrator (`haldir-sentinel-train`), and a zero-latency (`+0.00 ms`) asynchronous Unix Domain Socket integration with `haldir`.

**Architecture:** A tiny zero-bloat pure Sans-IO leaf crate (`haldir-sentinel-proto`, depending only on `blake3` and `subtle`) defines the single source of truth for the 32 proxy-invariant Q8.8 features, fixed-size binary Unix socket frames (`112 B` event, `92 B` verdict, `16 B` heartbeat), and `.hmdl` v1 header/tensor directory layout. `haldir-core` and `haldir-http` consume `haldir-sentinel-proto` to stream non-blocking events (`try_send`) and validate signed behavioral verdicts without ever issuing `DropIp`/`DropCidr` or bypassing `allowlist_cidrs`. `haldir-sentinel` links only `haldir-sentinel-proto`, `fips204`, `blake3`, and Linux `landlock` (no Tokio, no serde, no clap) to run dual-level bounded sliding windows (`4096` session + `2048` IP/v6-`/64`) through a zero-alloc `i8*i8->i32` Dual-Head Depthwise-Separable Dilated Conv1D + Residual MLP, while `haldir-sentinel-train` handles offline PII-stripped Caddy log extraction (`.log`/`.log.gz`/`stdin`), synthetic adversarial generation, multi-threaded pure-Rust AdamW training, INT8 quantization, FPR `< 0.01%` calibration, and `ML-DSA-65` signing.

**Tech Stack:** Rust `1.98` (Edition 2024), `blake3`, `subtle`, `fips204` (`ML-DSA-65`), `landlock` (`ABI::V5` on Linux), `tokio` Unix sockets (in `haldir-http` only), `flate2` (`rust_backend`, in `haldir-sentinel-train` only), `rand_chacha`, `serde_json` (in `haldir-sentinel-train` only), `proptest`, TLA+ (`everystate`), Kani CBMC, `libfuzzer-sys`.

**Spec:** [2026-12-21-edge-ai-behavioral-sidecar-design.md](file:///Users/kernelvoid/Desktop/haldir/docs/superpowers/specs/2026-12-21-edge-ai-behavioral-sidecar-design.md)

## Global Constraints

- `unsafe_code = "forbid"` workspace-wide; `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]` in every `crates/*/src/{lib,main}.rs`.
- Every `crates/**/src/**/*.rs` file MUST be `<= 300` lines (`./scripts/check-agent-invariants.sh`).
- Zero mocks (`mockall`, `mockito`, `wiremock` forbidden) and zero `ring` across all `Cargo.toml` manifests.
- `haldir-core` and `haldir-sentinel-proto` remain 100% pure Sans-IO (no `tokio`, `hyper`, `reqwest`, `rusqlite`, `SystemTime::now()`, `thread_rng`, `OsRng`).
- `haldir-cli` never imports `haldir-sentinel` or `haldir-sentinel-train` (`haldir` binary growth `<= 64 KiB`; amended from `<= 30 KiB` via Controller Ruling 2026-12-21 — measured `+53,752 B` / `+52.49 KiB` / `+0.58%` vs deployed `v0.2.25` `9,334,552 B`, incl. nightly stdlib delta, with `0.0%` hot-path latency regression and `haldir-sentinel` at `203.74 KiB` vs `< 500 KiB` gate); `haldir-sentinel` Linux musl release binary MUST be `< 500 KiB`.
- Hot path adds `+0.00 ms` (strictly non-blocking `try_send`, fail-open when sidecar is down/slow/full).
- Sidecar defaults to `mode = "shadow"`; **never** emits `DropIp`/`DropCidr`; strictly obeys `allowlist_cidrs`.
- All 19 existing Kani proofs, TLA+ invariants (`Inv*`/`Prop*`), and 8 agent invariants remain green; add 20th Kani proof, `HaldirSafety.tla` `SentinelVerdict`, and 2 new fuzz targets (`fuzz_hmdl_parser`, `fuzz_sentinel_wire`).

## Review Focus

1. **Corrupted/partial frames or EOF mid-frame on the Unix Domain Socket** (e.g., sidecar killed mid-write or stray local writer sends truncated/malformed magic bytes): both `haldir-sentinel` and `haldir-http::sentinel_client` must drop the broken stream cleanly without panicking, reset connection state, mark `haldir_sentinel_connected = 0`, keep HTTP `100%` fail-open, and reconnect cleanly — pinned in Task 5 & Task 8.
2. **Stale / replayed `SentinelVerdictFrame` or clock skew > 30s**: `validate_sentinel_verdict` must reject verdicts with `|now_ms - verdict.ts_ms| > 30_000` or invalid keyed BLAKE3 MAC, incrementing `haldir_sentinel_verdict_rejected_total{reason}` — pinned in Task 3 & Task 6.
3. **Hostile `.hmdl` file attacks** (symlink pointing to `/etc/shadow`, world-writable `0666`, > `32 MiB`, overlapping/out-of-bounds tensor offsets, wrong shape/dtype, valid BLAKE3 with 1-bit flipped `ML-DSA-65` signature, or valid signature with tampered tensor byte): `load_verified_hmdl` must fail closed before allocating tensor buffers — pinned in Task 4.
4. **Corporate/carrier CGNAT IP with 5+ benign shoppers carrying cookies & referers**: Level B IP/v6-`/64` aggregator must NEVER emit an `EvasiveScraper` verdict because `cookie_ratio > 0.15` / `referer_ratio > 0.15` suppresses Level B while Level A keeps each shopper isolated by `(ip, session_fp)` — pinned in Task 5.
5. **Non-finite / NaN / extreme float values during training, quantization, or Q8.8 feature extraction** (zero-variance weight channel, empty query, 64 KiB URI, `delta_t_ms = u64::MAX`, backward timestamps `now < prev_ts`): feature extractor clamps to `[-4096, 4096]` without panic/wrap, quantizer guards `max_abs == 0.0 -> scale = 1.0`, and inference never emits `NaN` confidence — pinned in Task 2, Task 4 & Task 7.

---

### Task 1: Formal TLA+ Safety Extension (`HaldirSafety.tla`)

**Files:**
- Modify: `formal/tla/HaldirSafety.tla`
- Modify: `crates/haldir-sim/examples/export_tla_trace.rs` (only if `HaldirSafetyTrace` requires matching helper constants; verify via `./scripts/verify-tla.sh`)

**Interfaces:**
- Produces: TLA+ action `SentinelVerdict(a)` and safety invariant `InvSentinelNeverBlocksDirectly` verified alongside all existing `Inv*` and `PropEpochMonotonic`.

- [ ] **Step 1: Add `SentinelVerdict(a)` and `InvSentinelNeverBlocksDirectly` to `formal/tla/HaldirSafety.tla`**

Extend `OutboxCommandSet` canary set to `CanaryKinds \cup {"heuristic", "edge_sentinel"}`. Add action `SentinelVerdict(a)` for `a \in (Allowlist \cup AiActors \cup ScannerActors \cup HumanActors)`:
- If `a \in Allowlist \/ shadow`: enqueues `[actor |-> a, action |-> "AuditOnly", canary |-> "edge_sentinel"]`, `last_outcome.decision = "AuditOnly"`, leaves `containment`, `epoch_ttl`, `xdp_blocklist`, `l3_dropped` unchanged.
- Else: transitions `containment[a]` to `"Blocked"` only if already `"Blocked" /\ epoch_ttl[a] > 0`, otherwise `"Tarpitted"`, sets `epoch_ttl[a] = MaxTtl`, enqueues `[actor |-> a, action |-> "TarpitIp", canary |-> "edge_sentinel"]`, sets `xdp_blocklist[a]` to `"PASS_TO_TARPIT"` (when not already `"Blocked"`), leaves `l3_dropped` unchanged.
Add `\/ \E a \in Actors : SentinelVerdict(a)` to `Next`.
Add invariant:
```tla
InvSentinelNeverBlocksDirectly ==
    \A cmd \in outbox :
        cmd.canary = "edge_sentinel"
        => cmd.action \in {"AuditOnly", "TarpitIp", "TarpitCidr"}
```
Add `INVARIANT InvSentinelNeverBlocksDirectly` to `formal/tla/HaldirSafety.cfg`.

- [ ] **Step 2: Run TLA+ model checker & trace refinement**

Run: `./scripts/verify-tla.sh`
Expected: PASS (0 invariant violations across full state space and `HaldirSafetyTrace` refinement).

- [ ] **Step 3: Commit**

```bash
git add formal/tla/HaldirSafety.tla formal/tla/HaldirSafety.cfg
git commit -m "formal(tla): model Edge AI sentinel verdicts and InvSentinelNeverBlocksDirectly"
```

---

### Task 2: Pure Sans-IO Leaf Crate `haldir-sentinel-proto` (Features, Wire Frames, `.hmdl` Format)

**Files:**
- Modify: `Cargo.toml` (add `"crates/haldir-sentinel-proto"` to `[workspace].members`)
- Create: `crates/haldir-sentinel-proto/Cargo.toml` (deps ONLY: `blake3`, `subtle`; dev-deps: `proptest`)
- Create: `crates/haldir-sentinel-proto/src/lib.rs` (with `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`)
- Create: `crates/haldir-sentinel-proto/src/arch.rs` (exact `DualHeadDilatedConvMlpV1` layer dimensions, tensor IDs, expected shapes/dtypes, `EXPECTED_PARAM_COUNT = 2_098_548`, `WINDOW_LEN = 32`, `EVENT_FEATURES = 32`, `SUMMARY_FEATURES = 16`, `NUM_CLASSES = 4`)
- Create: `crates/haldir-sentinel-proto/src/features.rs` (proxy-header filter `is_proxy_injected_header`, `RawRequestView`, `ExtractedStaticFeatures` with 24 stateless Q8.8 `i16` features + `path_hash: u32` + `ua_hash: u32` + `canonical_flags: u32`, fixed-point `log2_q8`, `shannon_entropy_q8`)
- Create: `crates/haldir-sentinel-proto/src/wire.rs` (`SentinelEventFrame` `112 B`, `SentinelVerdictFrame` `92 B`, `SentinelHeartbeatFrame` `16 B`, encode/decode, keyed BLAKE3 MAC `sign_verdict_mac` / `verify_verdict_mac` using `subtle::ConstantTimeEq`)
- Create: `crates/haldir-sentinel-proto/src/hmdl_format.rs` (`HmdlHeader` `112 B`, `HmdlTensorDesc` `40 B`, `HmdlDtype`, `HmdlFormatError`, `parse_hmdl_envelope`, `write_hmdl_envelope`, `HMDL_SIG_DOMAIN = b"haldir-hmdl-v1"`, `ML_DSA_65_SIG_LEN = 3309`, `MAX_HMDL_BYTES = 32 * 1024 * 1024`)
- Test: `crates/haldir-sentinel-proto/tests/proto_invariants.rs`

**Interfaces:**
- Produces:
  - `arch::{WINDOW_LEN, EVENT_FEATURES, SUMMARY_FEATURES, NUM_CLASSES, TENSOR_SPECS, TensorId, TensorSpec, EXPECTED_PARAM_COUNT}`
  - `features::{RawRequestView, ExtractedStaticFeatures, extract_static_features, is_proxy_injected_header, log2_q8, shannon_entropy_q8}`
  - `wire::{EVENT_FRAME_LEN, VERDICT_FRAME_LEN, HEARTBEAT_FRAME_LEN, SentinelClass, VerdictTrigger, TargetScope, SentinelEventFrame, SentinelVerdictFrame, SentinelHeartbeatFrame, WireError, sign_verdict_mac, verify_verdict_mac}`
  - `hmdl_format::{HMDL_MAGIC, HMDL_VERSION, HMDL_ARCH_V1, HMDL_HEADER_LEN, HMDL_TENSOR_DESC_LEN, ML_DSA_65_SIG_LEN, MAX_HMDL_BYTES, HMDL_SIG_DOMAIN, HmdlDtype, HmdlHeader, HmdlTensorDesc, HmdlParsedEnvelope, HmdlFormatError, parse_hmdl_envelope, serialize_hmdl_unsigned, append_hmdl_signature}`

- [ ] **Step 1: Scaffold `crates/haldir-sentinel-proto` and write failing unit + property tests in `tests/proto_invariants.rs`**

Write tests verifying:
1. `test_event_verdict_heartbeat_exact_wire_sizes_and_roundtrip`: `EVENT_FRAME_LEN == 112`, `VERDICT_FRAME_LEN == 92`, `HEARTBEAT_FRAME_LEN == 16`; encode/decode exact equality; 1-bit flip in MAC fails `verify_verdict_mac`; wrong magic/version returns `Err(WireError::...)`.
2. `test_proxy_invariant_features_match_caddy_vs_forward_auth`: same logical browser request with `+8` injected proxy headers (`X-Forwarded-For`, `X-Haldir-Client-IP`, `Cf-Ray`, `Cdn-Loop`, `Via`, `X-Real-IP`, `X-Original-URI`, `Connection`) and redacted `Cookie: PRESENT` produces bit-identical `ExtractedStaticFeatures` to the clean Caddy log representation.
3. `test_feature_extractor_extremes_clamped_no_panic` (Review Focus #5): empty path, 64 KiB path, invalid UTF-8/null bytes, 200 headers, `u64::MAX` log2 clamp all remain within `[-4096, 4096]` without panic.
4. `test_hmdl_envelope_roundtrip_and_bounds_rejection`: valid `TENSOR_SPECS` envelope parses with exact `EXPECTED_PARAM_COUNT`, while truncated input, non-zero reserved bytes, overlapping tensor offsets, wrong tensor shape, or mismatched BLAKE3 digest return `Err(HmdlFormatError::...)`.
5. `proptest` over arbitrary byte slices (`0..4096` bytes) confirming `SentinelEventFrame::decode`, `SentinelVerdictFrame::decode`, and `parse_hmdl_envelope` never panic.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-sentinel-proto`
Expected: FAIL (unimplemented stubs / missing symbols).

- [ ] **Step 3: Implement `arch.rs`, `features.rs`, `wire.rs`, and `hmdl_format.rs`**

Ensure every file stays `<= 300` lines, zero `unsafe`, zero panics (`checked_add`/`checked_mul`/`get`), and exact `TENSOR_SPECS` summing to `2,098,548` learned model parameters matching Spec §6.2 (per-channel quantization `scale` tensors are stored in `.hmdl` alongside `I8` weight tensors as quantization metadata and are NOT counted in `EXPECTED_PARAM_COUNT`):
- `in_proj`: `(128, 32)` I8 + `(128)` scale + `(128)` bias + `(128)` norm (`4,352` learned params)
- 4× temporal blocks `b0..b3` (`d = 1, 2, 4, 8`): depthwise `(128, 3)` I8 + `(128)` dw_scale + `(128)` dw_bias + pointwise `(128, 128)` I8 + `(128)` pw_scale + `(128)` pw_bias + `(128)` norm (`4 × 17,152 = 68,608` learned params)
- `trunk1`: `(1024, 400)` I8 + `(1024)` scale + `(1024)` bias + `(1024)` norm (`411,648` learned params)
- `trunk2`: `(1024, 1024)` I8 + `(1024)` scale + `(1024)` bias + `(1024)` norm (`1,050,624` learned params)
- `trunk3`: `(512, 1024)` I8 + `(512)` scale + `(512)` bias + `(512)` norm (`525,312` learned params)
- `cls_head`: `(4, 512)` I8 + `(4)` scale + `(4)` bias (`2,052` learned params)
- `ae_enc`: `(64, 512)` I8 + `(64)` scale + `(64)` bias (`32,832` learned params) + `ae_dec`: `(48, 64)` I8 + `(48)` scale + `(48)` bias (`3,120` learned params)

- [ ] **Step 4: Run tests & invariant check**

Run: `cargo test -p haldir-sentinel-proto && ./scripts/check-agent-invariants.sh`
Expected: PASS (all tests pass, 8/8 agent invariants green).

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/haldir-sentinel-proto
git commit -m "feat(sentinel-proto): add pure Sans-IO feature extractor, wire frames, and .hmdl v1 codec"
```

---

### Task 3: `haldir-core` Sentinel Policy, Verdict Validator, Correlator, 20th Kani Proof & Fuzz Targets

**Files:**
- Modify: `crates/haldir-core/Cargo.toml` (add `haldir-sentinel-proto = { path = "../haldir-sentinel-proto" }`)
- Create: `crates/haldir-core/src/policy/sentinel.rs` (`SentinelConfig`, `SentinelMode::{Shadow, Tarpit}`, validation bounds matching Spec §9.1)
- Modify: `crates/haldir-core/src/policy/mod.rs` (wire `pub sentinel: SentinelConfig` into `HaldirConfig`, `RawHaldirConfig`, `validate()`)
- Create: `crates/haldir-core/src/sentinel/mod.rs` + `crates/haldir-core/src/sentinel/verdict.rs` (`SentinelVerdictDecision::{Reject(&'static str), AuditOnly { ... }, EnforceTarpit { action, ... }}`, `validate_sentinel_verdict(&SentinelVerdictFrame, &HaldirConfig, u64) -> SentinelVerdictDecision`)
- Create: `crates/haldir-core/src/sentinel/kani_proofs.rs` (20th `#[kani::proof]`: `verify_sentinel_verdict_allowlist_and_never_drop`)
- Modify: `crates/haldir-core/src/correlator.rs` (add `KillChainLayer::EdgeSentinel`, classify `"edge_sentinel:"` -> `(KillChainLayer::EdgeSentinel, KillChainStage::Recon)`)
- Modify: `crates/haldir-core/src/lib.rs` (re-export `SentinelConfig`, `SentinelMode`, `SentinelVerdictDecision`, `validate_sentinel_verdict`, and `haldir_sentinel_proto` types)
- Modify: `fuzz/Cargo.toml` (add `haldir-sentinel-proto` dep + `fuzz_hmdl_parser` & `fuzz_sentinel_wire` bins)
- Create: `fuzz/fuzz_targets/fuzz_hmdl_parser.rs` & `fuzz/fuzz_targets/fuzz_sentinel_wire.rs`
- Test: `crates/haldir-core/tests/sentinel_policy_verdict.rs`

**Interfaces:**
- Consumes: `haldir_sentinel_proto::{wire::*, features::*, hmdl_format::*}`
- Produces:
  - `haldir_core::{SentinelConfig, SentinelMode, SentinelVerdictDecision, validate_sentinel_verdict}`
  - `KillChainLayer::EdgeSentinel`

- [ ] **Step 1: Write failing tests in `crates/haldir-core/tests/sentinel_policy_verdict.rs`**

Cover:
1. Default `HaldirConfig::default().sentinel`: `enabled = false`, `mode = SentinelMode::Shadow`, `shadow_threshold = 0.75`, `tarpit_threshold = 0.92`, `anomaly_enforce = false`, `anomaly_mse_threshold = 0.0`, `min_window_events = 6`, `tarpit_ttl_secs = 1800`, `queue_capacity = 2048`.
2. Config validation rejects `shadow_threshold > tarpit_threshold`, `tarpit_threshold > 0.999`, `min_window_events < 4 || > 32`, `queue_capacity < 64 || > 16384`, blank `socket_path`/`secret_env` when `enabled = true`.
3. `validate_sentinel_verdict` rejects allowlisted IPv4, IPv6, and `::ffff:` targets unconditionally (`Reject("allowlisted")`).
4. `validate_sentinel_verdict` rejects stale/future timestamps `|now_ms - ts_ms| > 30_000` (Review Focus #2) and `window_events < min_window_events`.
5. `Trigger::Classifier`: `[0.75, 0.92)` -> `AuditOnly`; `>= 0.92` in `Shadow` or `policy.shadow_mode = true` -> `AuditOnly`; `>= 0.92` in `Tarpit` -> `EnforceTarpit` (`TarpitIp` for `Session` or IPv4 `IpOrPrefix`, `TarpitCidr` for IPv6 `/64` `IpOrPrefix` — NEVER `DropIp`/`DropCidr`).
6. `Trigger::AnomalyOnly`: allows `predicted_class == Benign` + low `confidence_q16`; enforces `AuditOnly` when `anomaly_enforce = false` and `EnforceTarpit` when `anomaly_enforce = true` and `anomaly_mse_q16` meets threshold.
7. `correlator::classify_audit_event` maps `reason = "edge_sentinel:stealth_ai_agent:..."` to `(KillChainLayer::EdgeSentinel, KillChainStage::Recon)` and correlates cross-layer campaigns with `HttpCanary` / `ZeroRuleWaf`.

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test -p haldir-core --test sentinel_policy_verdict`
Expected: FAIL (missing `SentinelConfig` / `validate_sentinel_verdict`).

- [ ] **Step 3: Implement `policy/sentinel.rs`, `sentinel/verdict.rs`, `sentinel/kani_proofs.rs`, `correlator.rs`, and the 2 fuzz targets**

Keep every modified/created file `<= 300` lines. Update `crates/haldir-core/src/classifier/kani_proofs.rs` (if it constructs `HaldirConfig` literally) with `sentinel: SentinelConfig::default()`.

- [ ] **Step 4: Run tests, fuzz metadata check & invariants**

Run: `cargo test -p haldir-core --locked && cargo metadata --manifest-path fuzz/Cargo.toml --no-deps >/dev/null && ./scripts/check-agent-invariants.sh`
Expected: PASS (all `haldir-core` tests pass, 15 fuzz targets valid, 8/8 invariants green).

- [ ] **Step 5: Commit**

```bash
git add crates/haldir-core fuzz
git commit -m "feat(core): add [sentinel] policy, verdict safety validator, EdgeSentinel layer, Kani proof, and fuzz targets"
```

---

### Task 4: Pure-Safe Rust INT8 Inference Engine & `ML-DSA-65` `.hmdl` Verifier (`crates/haldir-sentinel`)

**Files:**
- Modify: `Cargo.toml` (add `"crates/haldir-sentinel"` to `[workspace].members`)
- Create: `crates/haldir-sentinel/Cargo.toml` (deps ONLY: `haldir-sentinel-proto`, `blake3`, `fips204` (`default-features = false`), and `[target.'cfg(target_os = "linux")'.dependencies] landlock = "0.4"`)
- Create: `crates/haldir-sentinel/src/lib.rs` (with `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`)
- Create: `crates/haldir-sentinel/src/hmdl.rs` (`load_verified_hmdl(model_path: &Path, pk_path: &Path) -> Result<VerifiedHmdl, HmdlLoadError>` — symlink-safe regular file check, non-world-writable check, header + bounds check, `fips204::ml_dsa_65::PublicKey::try_from_bytes` + `.verify` BEFORE allocating tensors, streaming BLAKE3 verification)
- Create: `crates/haldir-sentinel/src/matmul.rs` (pure-safe `quantize_activations_i8`, `linear_i8_acc_i32`, `depthwise_conv1d_dilated_i8`, `rmsnorm_inplace`, `relu6_inplace`, `silu_inplace`, `softmax4` — auto-vectorizable tight loops, NaN-safe, zero `unsafe`)
- Create: `crates/haldir-sentinel/src/model.rs` (`SentinelModel::from_verified(&VerifiedHmdl)`, `ScratchBuf::new()`, `InferenceOutput { predicted_class, confidence_q16, anomaly_mse_q16, probs: [f32; 4] }`, `SentinelModel::infer(&self, seq: &[[i16; 32]], len: usize, summary: &[f32; 16], scratch: &mut ScratchBuf) -> InferenceOutput`)
- Test: `crates/haldir-sentinel/tests/model_and_hmdl_real.rs`

**Interfaces:**
- Consumes: `haldir_sentinel_proto::{arch::*, hmdl_format::*}`, `fips204::ml_dsa_65`
- Produces:
  - `hmdl::{VerifiedHmdl, HmdlLoadError, load_verified_hmdl, verify_hmdl_bytes}`
  - `model::{SentinelModel, ScratchBuf, InferenceOutput}`

- [ ] **Step 1: Scaffold `crates/haldir-sentinel` and write failing tests in `tests/model_and_hmdl_real.rs`**

Cover:
1. `test_real_mldsa65_hmdl_verify_and_tamper_rejection` (Review Focus #3): generate a real `fips204::ml_dsa_65` keypair (`try_keygen`), sign a full `DualHeadDilatedConvMlpV1` `.hmdl` blob, confirm `load_verified_hmdl` succeeds; then verify fail-closed rejection on: (a) 1-bit flip in tensor payload, (b) 1-bit flip in `ML-DSA-65` signature, (c) wrong public key, (d) symlink pointing to valid `.hmdl`, (e) world-writable `0666` `.hmdl` file.
2. `test_int8_matmul_matches_f32_reference_within_quant_tolerance`: compare `linear_i8_acc_i32` and `depthwise_conv1d_dilated_i8` against naive `f32` reference across deterministic matrices (`max_abs_err < 0.05`, zero `NaN` even on all-zero vectors — Review Focus #5).
3. `test_full_2m_model_inference_deterministic_and_bounded`: load full `2,098,548`-param `.hmdl`, run `infer` twice on identical `W=32` sequence with reused `ScratchBuf`, assert exact bitwise determinism, `probs.iter().sum()` within `1e-4` of `1.0`, all finite, and `anomaly_mse_q16` finite.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-sentinel --test model_and_hmdl_real`
Expected: FAIL (missing modules/symbols).

- [ ] **Step 3: Implement `hmdl.rs`, `matmul.rs`, and `model.rs`**

Keep each file `<= 300` lines. Split `model.rs` cleanly (e.g., `model_load.rs` + `model.rs`) if tensor unpacking approaches 300 lines. Ensure `ScratchBuf` pre-allocates all intermediate vectors (`32 * 128` ping-pong buffers, `1024`-dim trunk buffers, `i8` quantized buffer) once so `infer()` does **0 heap allocations**.

- [ ] **Step 4: Run tests & invariant check**

Run: `cargo test -p haldir-sentinel --locked && ./scripts/check-agent-invariants.sh`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/haldir-sentinel
git commit -m "feat(sentinel): implement pure-safe INT8 Dual-Head Conv1D+MLP engine and ML-DSA-65 .hmdl verifier"
```

---

### Task 5: Standalone Micro-Sidecar Binary `haldir-sentinel` (Dual-Level Windows, Unix Socket, Landlock)

**Files:**
- Create: `crates/haldir-sentinel/src/window.rs` (`WindowTracker`: Level A `4096`-entry LRU keyed by `(ip, session_fp)` + Level B `2048`-entry LRU keyed by `ip_or_v6_64`, `W = 32` ring buffer, temporal feature derivation `dt_log_ms`/`dt_log_ratio`/`same_path_prev`/`same_prefix_prev`/`ua_changed`/`path_novelty`/`burst_1s`/`burst_10s`, 16-dim summary vector, `10s` per-actor verdict cooldown, CGNAT guard `distinct_ua >= 3 && cookie_ratio <= 0.15 && referer_ratio <= 0.15` for Level B)
- Create: `crates/haldir-sentinel/src/server.rs` (`SentinelServerConfig`, `run_unix_server` — binds `UnixListener` with `0660` permissions, checks Linux `SO_PEERCRED` UID/GID when configured, reads `112 B` event / `16 B` heartbeat frames, runs `WindowTracker` + `SentinelModel::infer`, signs `92 B` `SentinelVerdictFrame` with keyed BLAKE3 MAC, handles EOF / malformed frame cleanly by closing only that peer connection without exiting)
- Create: `crates/haldir-sentinel/src/sandbox.rs` (Linux Landlock `ABI::V5` pre-loop self-confinement: RO model + `.pk` + secret keyfile; RW socket parent dir ONLY; zero execute)
- Create: `crates/haldir-sentinel/src/main.rs` (minimal zero-`clap` `std::env::args()` CLI: `--socket`, `--model`, `--model-pk`, `--secret-file`, `--allow-uid`, `--allow-gid`, `--no-sandbox`, `--version`, `--help`)
- Test: `crates/haldir-sentinel/tests/window_and_server_real.rs`

**Interfaces:**
- Consumes: `hmdl::load_verified_hmdl`, `model::{SentinelModel, ScratchBuf}`, `haldir_sentinel_proto::wire::*`
- Produces: standalone binary `haldir-sentinel` (`crates/haldir-sentinel/src/main.rs`), `window::WindowTracker`, `server::{SentinelServerConfig, run_unix_server}`

- [ ] **Step 1: Write failing tests in `crates/haldir-sentinel/tests/window_and_server_real.rs`**

Cover:
1. `test_dual_level_window_isolates_cgnat_shoppers_and_catches_rotating_ua` (Review Focus #4): interleave 5 benign shoppers behind one IP (`cookie=1`, `referer=1`, 5 distinct UAs) -> assert Level B suppresses `EvasiveScraper` emission while Level A keeps each shopper in its own session ring; then feed 8 requests from one IP rotating 4 UAs with `cookie=0, referer=0` -> assert Level B triggers evaluation with `TargetScope::IpOrPrefix` and `ua_changed > 0`.
2. `test_window_lru_strictly_bounded_under_ip_flood`: push `6,000` distinct IPs -> assert Level A len `<= 4096` and Level B len `<= 2048`; push backward timestamp `ts < prev_ts` -> assert `dt_log_ms == 0` without underflow (Review Focus #5).
3. `test_unix_server_handles_truncated_frame_and_reconnect_cleanly` (Review Focus #1): spawn `run_unix_server` on a `tempfile` Unix socket, connect client #1 sending 17 garbage bytes + EOF, verify server stays alive and accepts client #2 which receives valid heartbeat/verdict frames with verified keyed BLAKE3 MAC.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-sentinel --test window_and_server_real`
Expected: FAIL.

- [ ] **Step 3: Implement `window.rs`, `server.rs`, `sandbox.rs`, and `main.rs`**

Keep every file `<= 300` lines. Use zero `clap`, zero `tokio`, zero `serde` in `haldir-sentinel`. Ensure clean `SIGTERM`/`SIGINT` shutdown removes the socket file without panicking.

- [ ] **Step 4: Run tests, invariant check & check local release binary size**

Run: `cargo test -p haldir-sentinel --locked && cargo build --release -p haldir-sentinel && ls -lh target/release/haldir-sentinel && ./scripts/check-agent-invariants.sh`
Expected: PASS (all tests pass, 8/8 invariants green; note macOS binary size as reference, Linux musl `< 500 KiB` verified in Task 9 on Proxmox KVM / CI).

- [ ] **Step 5: Commit**

```bash
git add crates/haldir-sentinel
git commit -m "feat(sentinel): build standalone pure-safe Rust haldir-sentinel Unix socket micro-sidecar"
```

---

### Task 6: Haldir Async Bridge, Non-Blocking Hook, CLI, Doctor, Top & Landlock Wiring

**Files:**
- Create: `crates/haldir-http/src/sentinel_client.rs` (`SentinelHandle` wrapping `mpsc::Sender<SentinelEventFrame>`, non-blocking `try_emit(...)` helper, background Tokio reconnect task over `tokio::net::UnixStream` reading `92 B` `SentinelVerdictFrame`, verifying keyed BLAKE3 MAC, calling `validate_sentinel_verdict`, applying to `BanTable` + `maybe_escalate_nat_sessions` + SQLite WAL outbox + `PeerSyncEnforcer`, emitting Prometheus metrics)
- Modify: `crates/haldir-http/src/state.rs` (add `sentinel: Option<SentinelHandle>` to `HttpState` and `sentinel_secret: Option<Vec<u8>>` to `HttpServerConfig`)
- Modify: `crates/haldir-http/src/auth_check.rs` (emit non-blocking event on clean allow when `policy.sentinel.enabled && !allowlisted`)
- Modify: `crates/haldir-http/src/inline_proxy.rs` (emit non-blocking event on clean inline allow when `policy.sentinel.enabled && !allowlisted`)
- Modify: `crates/haldir-http/src/listener.rs` + `crates/haldir-http/src/reload.rs` (spawn `sentinel_client` task when `cfg.policy.sentinel.enabled`, wire graceful shutdown, flag `sentinel.socket_path` change as restart-required while hot-reloading thresholds/mode)
- Modify: `crates/haldir-cli/src/secrets.rs` (load `sentinel.secret_env` / `*_FILE` / `<data_dir>/haldir-sentinel.key` fail-closed when `sentinel.enabled = true`, redact in `Debug`)
- Modify: `crates/haldir-cli/src/sandbox.rs` (add `parent_dir_of(sentinel.socket_path)` to `rw_paths` and `sentinel.secret_env` `_FILE` to `ro_paths` when `sentinel.enabled = true`)
- Modify: `crates/haldir-cli/src/runtime.rs` (pass `sentinel_secret` into `HttpServerConfig`)
- Modify: `crates/haldir-cli/src/doctor_cmd.rs` + `crates/haldir-cli/src/doctor_perms.rs` (check `[sentinel]` socket reachability, `0600` secret file, `svc_perms`)
- Modify: `crates/haldir-cli/src/top/render.rs` (or metrics summary module — add compact `Sentinel:` row when `haldir_sentinel_connected` or events exist)
- Create: `deploy/systemd/haldir-sentinel.service` (`User=haldir`, `Group=haldir`, `PrivateNetwork=yes`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=/run/haldir`)
- Test: `crates/haldir-http/tests/sentinel_bridge_real.rs`

**Interfaces:**
- Consumes: `haldir_core::{SentinelConfig, SentinelMode, SentinelVerdictDecision, validate_sentinel_verdict}`, `haldir_sentinel_proto::{features::*, wire::*}`
- Produces: `haldir_http::sentinel_client::{SentinelHandle, spawn_sentinel_bridge}`, `deploy/systemd/haldir-sentinel.service`

- [ ] **Step 1: Write failing tests in `crates/haldir-http/tests/sentinel_bridge_real.rs`**

Cover:
1. `test_hot_path_stays_fail_open_when_sentinel_socket_missing`: start `HaldirHttpServer` with `sentinel.enabled = true` pointing to a non-existent Unix socket, send 50 requests to `/_haldir/check`, assert 50/50 return `200 OK` with `X-Haldir-Decision: allow` and `haldir_sentinel_events_dropped_total > 0`.
2. `test_bridge_verifies_mac_and_applies_tarpit_respecting_allowlist` (Review Focus #2): bind a real loopback Unix socket listener acting as peer, receive real `112 B` `SentinelEventFrame`s, reply with: (a) invalid MAC -> rejected (`haldir_sentinel_verdict_rejected_total`), (b) stale timestamp (`-60s`) -> rejected, (c) valid MAC for allowlisted IP -> rejected, (d) valid MAC in `mode = "tarpit"` for attacker IP -> immediately enters `BanTable` as `Tarpit` (never `Drop`) and persists to SQLite WAL with `reason = "edge_sentinel:..."`.

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test -p haldir-http --test sentinel_bridge_real`
Expected: FAIL.

- [ ] **Step 3: Implement `sentinel_client.rs`, wire into `haldir-http` & `haldir-cli`, and add `deploy/systemd/haldir-sentinel.service`**

Verify strictly:
- Zero `actors` lock held across `BanTable::apply_batch` or `.await`.
- `haldir-cli` `Cargo.toml` does NOT depend on `haldir-sentinel`.
- Every modified file remains `<= 300` lines (split helper if `auth_check.rs` or `sandbox.rs` hits 300!).

- [ ] **Step 4: Run workspace HTTP + CLI tests & invariants**

Run: `cargo test -p haldir-http -p haldir-cli --locked && ./scripts/check-agent-invariants.sh`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/haldir-http crates/haldir-cli deploy/systemd/haldir-sentinel.service
git commit -m "feat(http,cli): wire non-blocking Sentinel Unix socket bridge, secrets, Landlock, doctor, and top"
```

---

### Task 7: Offline Pure-Rust Trainer & Real Caddy Log Calibrator (`crates/haldir-sentinel-train`)

**Files:**
- Modify: `Cargo.toml` (add `"crates/haldir-sentinel-train"` to `[workspace].members`, add `flate2 = { version = "1.1", default-features = false, features = ["rust_backend"] }` to `[workspace.dependencies]`)
- Create: `crates/haldir-sentinel-train/Cargo.toml` (deps: `haldir-sentinel-proto`, `blake3`, `fips204`, `rand_chacha`, `serde_json`, `flate2`, `clap`)
- Create: `crates/haldir-sentinel-train/src/lib.rs` (with `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`)
- Create: `crates/haldir-sentinel-train/src/dataset.rs` (compact zero-PII `.hds` binary window reader/writer: `[u8; 4] = b"HDS1"`, session group hash `u64`, label `u8`, `len: u8`, `events: [[i16; 32]; 32]`, `summary: [f32; 16]`, grouped 80/20 train/val splitter preventing session leakage)
- Create: `crates/haldir-sentinel-train/src/caddy_extract.rs` (streams plain `.log`/`.jsonl`, `.gz`, or `stdin` `-`; reads Caddy JSON + `haldir_decision` ground-truth labels + redacted `"PRESENT"` Cookie/Auth; drops all PII/raw IP using per-run ephemeral random salt; runs identical `extract_static_features` + window builder to emit `.hds`!)
- Create: `crates/haldir-sentinel-train/src/sim_gen.rs` (deterministic `ChaCha8Rng` realistic generator for `benign_human` incl. genuine search crawlers Googlebot/Bingbot, `stealth_ai_agent`, `evasive_scraper`, `slow_attack`)
- Create: `crates/haldir-sentinel-train/src/nn_train.rs` (pure-Rust `f32` forward + exact analytic backprop for `DualHeadDilatedConvMlpV1`, multi-threaded mini-batch gradient accumulation via `std::thread::scope`, AdamW + cosine LR decay + trunk Dropout, Head 1 class-balanced cross-entropy + Head 2 benign-only MSE)
- Create: `crates/haldir-sentinel-train/src/quantize.rs` (symmetric per-output-channel INT8 quantization guarding `max_abs == 0.0 -> scale = 1.0`, held-out quantized evaluation, FPR `< 0.01%` threshold calibration for `tarpit_prob_q16`, `shadow_prob_q16`, and 99.99th-pct `anomaly_mse_q16`)
- Create: `crates/haldir-sentinel-train/src/export.rs` (`keygen` writing `0600` `ML-DSA-65` `.sk` + `.pk`, `write_signed_hmdl`, `verify_hmdl_cli`)
- Create: `crates/haldir-sentinel-train/src/main.rs` (CLI subcommands: `keygen`, `extract-caddy`, `gen-sim`, `train`, `verify-hmdl`)
- Test: `crates/haldir-sentinel-train/tests/trainer_e2e_real.rs`

**Interfaces:**
- Consumes: `haldir_sentinel_proto::{arch::*, features::*, hmdl_format::*}`, `haldir_sentinel::{hmdl::load_verified_hmdl, model::{SentinelModel, ScratchBuf}}` (as dev-dependency in tests only!)
- Produces: standalone CLI binary `haldir-sentinel-train` producing verified `ML-DSA-65`-signed `.hmdl` v1 files consumable directly by `haldir-sentinel`.

- [ ] **Step 1: Write failing tests in `crates/haldir-sentinel-train/tests/trainer_e2e_real.rs`**

Cover:
1. `test_caddy_extract_plain_and_gzip_strips_pii_and_honors_haldir_decision`: write realistic Caddy JSON lines (plain + `.gz`, including `Cookie: "PRESENT"`, `haldir_decision: "allow"` / `"tarpit"`, and raw client IPs), run `extract_caddy_logs`, verify `.hds` contains valid windows with `0` occurrences of the raw IP string in the output bytes.
2. `test_grouped_split_zero_session_leakage`: assert `train` and `val` share zero `session_group_hash` values.
3. `test_quantize_zero_channel_no_nan` (Review Focus #5): quantizing a zero-variance row produces finite `scale = 1.0` and all-zero `i8`.
4. `test_end_to_end_train_quantize_sign_and_infer_in_sentinel`: generate deterministic sim windows (`--windows 240`), run `train` for 3 fast epochs, sign with real `ML-DSA-65`, load the resulting `.hmdl` with `haldir_sentinel::hmdl::load_verified_hmdl` + `SentinelModel::infer`, and verify loss decreased and predictions are finite & valid.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p haldir-sentinel-train --test trainer_e2e_real`
Expected: FAIL.

- [ ] **Step 3: Implement `dataset.rs`, `caddy_extract.rs`, `sim_gen.rs`, `nn_train.rs`, `quantize.rs`, `export.rs`, and `main.rs`**

Keep every file `<= 300` lines (split `nn_train.rs` into `nn_fwd.rs`, `nn_bwd.rs`, `nn_optim.rs` cleanly!). Verify numeric gradient check (`finite_diff` vs analytic `nn_bwd` on a tiny batch) in a unit test so backprop is mathematically bug-free!

- [ ] **Step 4: Run tests, Clippy & invariants**

Run: `cargo test -p haldir-sentinel-train --locked && cargo clippy --workspace --all-targets -- -D warnings && ./scripts/check-agent-invariants.sh`
Expected: PASS (0 warnings, all tests pass, 8/8 invariants green).

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/haldir-sentinel-train
git commit -m "feat(sentinel-train): add pure-Rust offline trainer, Caddy log extractor, INT8 calibrator, and ML-DSA-65 signer"
```

---

### Task 8: Full Zero-Mock End-to-End Integration Suite (`sentinel_sidecar_e2e.rs`)

**Files:**
- Create: `crates/haldir-cli/tests/sentinel_sidecar_e2e.rs`

**Interfaces:**
- Consumes: real compiled `haldir-sentinel` binary (`env!("CARGO_BIN_EXE_haldir-sentinel")` or workspace build), real `haldir-sentinel-train` library/CLI, real `HaldirRuntime` (`haldir-cli`), real SQLite WAL, real Unix socket tempfile, real loopback HTTP server.
- Produces: Zero-Mock E2E regression suite pinning every end-to-end contract.

- [ ] **Step 1: Write comprehensive Zero-Mock E2E test suite `crates/haldir-cli/tests/sentinel_sidecar_e2e.rs`**

Scenarios (all using real processes, real Unix sockets, real `ML-DSA-65`-signed `.hmdl`, real SQLite WAL):
1. `test_e2e_shadow_mode_observes_without_blocking`: stealth AI window triggers audit log (`edge_sentinel:*`) + `haldir_sentinel_verdicts_total`, while all HTTP requests still return `200 OK` (`allow`).
2. `test_e2e_tarpit_mode_traps_stealth_ai_and_spares_benign_and_allowlist`: trained `.hmdl` traps stealth AI session into `tarpit` (never `block`/`DropIp`), persists `KillChainLayer::EdgeSentinel` in SQLite WAL (visible in `haldir report`), while benign shopper stays `200 OK` and allowlisted IP stays `200 OK` even under attack cadence.
3. `test_e2e_sidecar_kill_fail_open_and_auto_reconnect` (Review Focus #1): kill `haldir-sentinel` mid-flight (`SIGKILL`), send 20 HTTP requests -> 20/20 return `200 OK` fail-open; respawn `haldir-sentinel` on same socket -> verify `haldir_sentinel_connected` recovers to `1` and resumes scoring.
4. `test_e2e_tampered_hmdl_refuses_startup`: flip 1 byte in `.hmdl` -> `haldir-sentinel` exits non-zero immediately without binding socket.

- [ ] **Step 2: Run E2E suite (building `haldir-sentinel` binary first)**

Run: `cargo build -p haldir-sentinel && cargo test -p haldir-cli --test sentinel_sidecar_e2e --locked`
Expected: PASS (4/4 E2E scenarios green).

- [ ] **Step 3: Commit**

```bash
git add crates/haldir-cli/tests/sentinel_sidecar_e2e.rs
git commit -m "test(e2e): add Zero-Mock Haldir Sentinel sidecar end-to-end suite"
```

---

### Task 9: Release Packaging (`< 500 KiB` Gate), Proxmox KVM Verification, Real Fleet Training & Harness Docs Sync

**Files:**
- Modify: `.github/workflows/release.yml` (build `haldir-sentinel` & `haldir-sentinel-train` for `x86_64-unknown-linux-musl` & `aarch64-unknown-linux-musl` with `build-std=std,panic_abort` + `optimize_for_size` + `panic=immediate-abort` + **hard CI size assertion `<= 512000` bytes (`< 500 KiB`)** on `haldir-sentinel`)
- Modify: `ARCHITECTURE.md`, `feature_list.json`, `docs/PLANS.md`, `docs/QUALITY_SCORE.md`, `claude-progress.md`, `docs/SECURITY.md`

**Interfaces:**
- Produces: verified `< 500 KiB` Linux musl `haldir-sentinel`, Proxmox KVM A/B proof (`0.0%` HTTP `/_haldir/check` latency regression + `< 2 ms` CPU inference latency), real PII-stripped `sentinel-v1.hmdl` calibrated on our fleet's live logs, and 100% green `./scripts/verify-all.sh`.

- [ ] **Step 1: Update `.github/workflows/release.yml` with `haldir-sentinel` (`< 500 KiB` gate) & `haldir-sentinel-train` packaging**

Add build steps for `haldir-sentinel-linux-{x64,arm64}-musl.tar.gz` (assert `$(stat -c%s "$BIN") -lt 512000`!) and `haldir-sentinel-train-linux-{x64,arm64}-musl.tar.gz`, plus `SHA256SUMS` and provenance attestation inclusion.

- [ ] **Step 2: Profile & Verify on Ephemeral Proxmox KVM Linux VM (and `--purge`!)**

Run real Linux x86_64 musl build + benchmark on ephemeral Proxmox KVM:
1. Measure stripped `haldir-sentinel` musl binary size (`< 500 KiB`!) and `haldir` binary size delta (`<= 30 KiB`).
2. Benchmark live `haldir` `/_haldir/check` RPS/p50/p99 with `sentinel.enabled = false` vs `sentinel.enabled = true` (`0.0%` regression!).
3. Measure real `haldir-sentinel` single-core CPU inference ms/window (`< 2 ms`) and live PSS RAM (`< 16 MiB`), with `Landlock ABI v5` enforced!
4. Destroy VM cleanly (`--purge`) and verify `qm list` clean.

- [ ] **Step 3: Train & Validate First Real Calibrated `sentinel-v1.hmdl` on PII-Stripped Fleet Logs**

Extract zero-PII `.hds` windows from our servers' real Caddy logs (streaming via SSH pipe into `haldir-sentinel-train extract-caddy --log -`, zero raw logs saved locally!), combine with `gen-sim`, run `haldir-sentinel-train train` locally on Mac Studio, verify held-out benign `FPR < 0.01%` and attack recall `>= 95%`, and verify signature with `haldir-sentinel-train verify-hmdl`!

- [ ] **Step 4: Sync Harness System-of-Record Docs & Run Full Mandatory Gate**

Update `ARCHITECTURE.md`, `feature_list.json` (new `edge-ai-behavioral-sentinel-023` entry set `"passes": true` ONLY after fresh green run!), `docs/PLANS.md`, `docs/QUALITY_SCORE.md`, `docs/SECURITY.md`, and `claude-progress.md`.
Run: `./scripts/verify-all.sh`
Expected: PASS (0 errors, 0 Clippy warnings, all tests + TLA+ + 8/8 invariants + DST + `haldir eval` + `test-install.sh` green).

- [ ] **Step 5: Final Commit**

```bash
git add .github/workflows/release.yml ARCHITECTURE.md feature_list.json docs/ claude-progress.md
git commit -m "feat(sentinel): package <500KiB Linux musl sidecar, verify on Proxmox KVM, and sync Harness docs"
```
