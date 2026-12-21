# Haldir Sentinel — Edge AI Behavioral Micro-Sidecar Design Spec

- **Date:** 2026-12-21
- **Status:** Approved
- **Target Release:** `v0.3.0`
- **Scope:** Standalone pure-safe Rust Edge AI behavioral sidecar (`haldir-sentinel`), custom `ML-DSA-65`-signed quantized INT8 model format (`.hmdl`), offline pure-Rust trainer & calibrator (`haldir-sentinel-train`), and zero-latency asynchronous Unix Domain Socket integration with `haldir`.

---

## 1. Intent & Why

Haldir (`v0.2.25`) already stops request-#1 exploits with deterministic zero-allocation precision: polymorphic stealth canaries, structural webshell/recon traps, Zero-Rule syntactic WAF, Response DLP, Cilium Tetragon kernel anti-RCE, and an autonomous PQ-mTLS mesh.

However, modern **stealth AI browser agents** (Playwright/CDP/LLM Computer-Use agents), **low-and-slow credential stuffers**, and **evasive scrapers** can deliberately avoid every single-request trap:
- They never probe `/.env`, webshells, or SQLi/XSS payloads.
- They respect `robots.txt` or never dereference hidden `Link` canaries.
- They stay below fixed requests-per-minute thresholds and rotate headers/User-Agents slowly.

What they **cannot** hide is their **multi-request behavioral trajectory** over a session window: unnatural inter-arrival cadence and jitter, missing internal referer/cookie continuity, abnormal asset-to-dynamic ratios, mechanical path-transition graphs, `Sec-Fetch-*` incoherence, and anomalous navigation rhythms compared to genuine human shoppers.

**Haldir Sentinel** closes this exact blind spot with a custom, 100% from-scratch behavioral neural model (~2.15M INT8 parameters) running in a tiny standalone pure-safe Rust micro-sidecar (`< 500 KiB` Linux musl binary) alongside Haldir — with **zero** third-party ML runtimes, **zero** bloat added to `haldir`, and **`+0.00 ms`** latency added to Haldir's inline hot path.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. **Zero Hot-Path Latency Impact (`+0.00 ms`)**: Haldir's synchronous `evaluate_check` / inline path performs only a single non-blocking `try_send` of a fixed-size event onto a bounded channel; if the sidecar is down, restarting, or saturated, Haldir drops telemetry silently and fails 100% open.
2. **Ultra-Compact Pure-Safe Rust Sidecar (`< 500 KiB`)**: Standalone `haldir-sentinel` static musl Linux binary (`x86_64` & `aarch64`) with zero `unsafe`, zero panics outside tests, zero Tokio/ONNX/PyTorch/BLAS dependencies, and `< 16 MiB` total live RSS (weights + bounded session state).
3. **Post-Quantum Signed Model Supply Chain (`.hmdl` v1)**: Custom zero-trust binary model format verified at startup via BLAKE3 + NIST FIPS 204 `ML-DSA-65` signature before allocating tensor buffers.
4. **Known + 0-Day Behavioral Detection (Dual-Head)**:
   - *Head 1 (Supervised Classifier)*: 4-class classification (`benign_human`, `stealth_ai_agent`, `evasive_scraper`, `slow_attack`).
   - *Head 2 (Self-Supervised Anomaly Autoencoder)*: reconstruction error against benign baseline distribution to catch unseen behavioral 0-days.
5. **100% From-Scratch Pure-Rust Offline Trainer (`haldir-sentinel-train`)**: Trains the model from scratch in pure Rust on synthetic adversarial scenarios plus 100% PII-stripped features extracted from real production Caddy logs, performs INT8 calibration targeting `< 0.01%` FPR, and signs `.hmdl` with `ML-DSA-65`.
6. **Strict Safety Parity with Haldir Core**: Default `shadow` mode; opt-in `tarpit` enforcement only above high calibrated threshold; **never** issues `DropIp`/`DropCidr` directly; strictly honors `allowlist_cidrs` (proven in TLA+ and Kani); integrates with NAT escalation, `KillChainLayer::EdgeSentinel`, `haldir top`, `haldir report`, and PQ Mesh propagation.

### Non-Goals
- No LLM text generation, prompt analysis, or raw HTTP body NLP inside the sidecar (Haldir's Zero-Rule WAF and Response DLP already inspect bodies deterministically).
- No synchronous per-request blocking inference inside `auth_check.rs`.
- No GPU/CUDA/Metal/ONNX/PyTorch runtime dependency in production or training.
- No raw PII (cookies, tokens, passwords, raw query values, raw IPs stored in training datasets) ever persisted in datasets or `.hmdl` files.
- No online self-modifying weight updates at runtime (models are immutable signed artifacts rotated via `SIGHUP` or restart).

### Anti-Goals (Failure Conditions Even If Code Compiles)
- Adding `> 64 KiB` to the `haldir` binary or regressing `/_haldir/check` throughput/p99 latency on Proxmox KVM. *(Amended from `30 KiB` via Controller Ruling 2026-12-21: measured `+53,752 B` / `+52.49 KiB` / `+0.58%` vs deployed `v0.2.25` `9,334,552 B`, incl. nightly `2026-12-20` stdlib delta; zero `haldir-sentinel` dependency in `haldir-cli`, `-0.31%` RPS / `-0.16%` p50 hot-path parity, and `haldir-sentinel` at `203.74 KiB` vs `< 500 KiB` gate.)*
- Exceeding `500 KiB` for the stripped `haldir-sentinel` Linux musl release binary.
- False-positive banning of real human WooCommerce shoppers (`FPR` must stay `< 0.01%` in `tarpit` mode; `shadow` is mandatory default).
- Unbounded memory growth in `haldir-sentinel` under spoofed-IP/session floods.
- Any `unsafe` block, panic on untrusted wire/model bytes, or bypass of `allowlist_cidrs`.

---

## 3. Hard Constraints (Haldir Engineering Constitution)

1. `unsafe_code = "forbid"` workspace-wide and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` in every crate entrypoint.
2. Every `crates/**/src/**/*.rs` file strictly `<= 300` lines.
3. Strict inward DAG: `haldir-core` remains 100% pure Sans-IO (no `tokio`, `hyper`, `reqwest`, `rusqlite`, `SystemTime::now()`, `thread_rng`, `OsRng`); `haldir-cli` never depends on `haldir-sentinel` or `haldir-sentinel-train`.
4. Zero mocks (`mockall`/`mockito`/`wiremock` forbidden) and zero `ring` (`fips204` + `blake3` only).
5. Formal-first safety: `HaldirSafety.tla` updated and verified via `./scripts/verify-tla.sh`, new 20th `#[kani::proof]` in `haldir-core`, and 2 new panic-free libFuzzer targets (`fuzz_hmdl_parser`, `fuzz_sentinel_wire`).
6. Linux Landlock `ABI::V5` confinement on both `haldir` (adding socket dir RW to `sandbox.rs`) and `haldir-sentinel` (RO `.hmdl`/`.pk`/auth key, RW socket dir only, zero network sockets).

---

## 4. Approaches Considered

### Approach 1 — Dual-Head Depthwise-Separable Dilated Conv1D + Residual MLP (`~2.10M` param INT8) + Dual-Level Async Sliding-Window over Unix Socket *(Selected)*
- **How it works**: Haldir streams fixed 112-byte zero-PII, **proxy-invariant** event frames asynchronously over a persistent Unix socket. `haldir-sentinel` maintains a **dual-level bounded sliding window**: (a) per-`(actor_ip, session_fp)` windows (`MAX_SESSION_WINDOWS = 4096`, `W = 32`) for CGNAT-safe detection of stealth AI agents and slow attacks, and (b) per-IP / IPv6-`/64` aggregate windows (`MAX_IP_WINDOWS = 2048`, `W = 32`) specifically for UA-rotating `evasive_scraper` detection (gated on `distinct_ua_hashes >= 3` plus low cookie/referer ratio to stay CGNAT-safe). Each window runs a 4-block Depthwise-Separable Dilated Conv1D (`dilations = [1, 2, 4, 8]`, receptive field = `31` covering the entire window in `O(W)`) fused with 16 window summary stats into a `~2.0M`-param INT8 Residual MLP with two heads (4-class supervised classifier + benign reconstruction anomaly head).
- **Trade-offs**: Total compute is only `~4.3M` MACs per window (`~0.7–1.5 ms` on 1 CPU core, amortized `< 0.35 ms/req` at `stride = 4`), `0.00 ms` added to Haldir's hot path, captures both known stealth patterns (including UA rotation without losing CGNAT safety) and 0-day behavioral anomalies, sidecar binary `< 500 KiB`, model `~2.2 MiB`. Requires `>= 6` requests before scoring (complementary to Haldir's request-#1 traps).

### Approach 2 — Causal Micro-Transformer (`~3.1M` param INT8, 4-Layer Attention + SwiGLU) *(Rejected)*
- **Trade-offs**: `O(W^2)` attention + `exp/softmax` at every layer is `2.5–4x` slower on CPU, needs larger activation buffers, and offers no practical accuracy advantage over full-receptive-field dilated Conv1D on `W = 32` behavioral windows.

### Approach 3 — Pure Tabular MLP on Aggregate Stats (`~200K` param INT8) *(Rejected)*
- **Trade-offs**: `< 0.1 ms` inference, but completely blind to event ordering (cannot distinguish *home -> category -> product -> cart* from mechanical *product -> wp-json -> product -> login* with identical marginal counts).

---

## 5. System Architecture

### 5.1 Crate & Binary Topology

```text
Layer 0 (Pure Sans-IO — zero-bloat leaf proto + policy contract, ~8 KiB in haldir)
  crates/haldir-sentinel-proto/src/ # Leaf crate (deps ONLY: blake3, subtle) imported by core, sentinel, train, fuzz
    ├── arch.rs                    # DualHeadDilatedConvMlpV1 tensor specs (2,098,548 params)
    ├── features.rs                # Pure Sans-IO 32-feature Q8.8 extractor (zero alloc, zero PII)
    ├── wire.rs                    # Fixed binary frames (112B Event, 92B Verdict, 16B Heartbeat) + BLAKE3 MAC
    └── hmdl_format.rs             # .hmdl v1 header, tensor directory, bounds & digest codec

  crates/haldir-core/src/
    ├── policy/sentinel.rs         # [sentinel] TOML config & validation (enabled=false default)
    └── sentinel/
          ├── mod.rs               # Re-exports haldir-sentinel-proto + verdict validator
          ├── verdict.rs           # Pure Sans-IO verdict validator (allowlist & no-DropIp invariant)
          └── kani_proofs.rs       # 20th Kani CBMC proof (allowlist immunity + never DropIp/DropCidr)

Layer 2 (Haldir Async Bridge — non-blocking, fail-open)
  crates/haldir-http/src/
    └── sentinel_client.rs         # Bounded mpsc(2048) try_send hook + reconnect Unix socket task + verdict apply

Layer 3 (Standalone Sidecar & Offline Trainer — ZERO code linked into `haldir`)
  crates/haldir-sentinel/          # Standalone binary `haldir-sentinel` (< 500 KiB Linux musl!)
    ├── src/main.rs                # Minimal std CLI (no clap, no tokio), Landlock self-sandbox, loop
    ├── src/hmdl.rs                # Zero-trust .hmdl v1 parser + BLAKE3 + fips204 ML-DSA-65 verifier
    ├── src/model.rs               # Pure-safe INT8/i32 Dual-Head Dilated Conv1D + Residual MLP engine
    ├── src/window.rs              # Dual-level bounded LRU rings (4096 session + 2048 IP/v6-64, W=32)
    ├── src/server.rs              # Persistent Unix socket framed reader/writer + SO_PEERCRED check
    └── src/sandbox.rs             # Linux Landlock ABI::V5 self-confinement (RO model/pk, RW sock dir)

  crates/haldir-sentinel-train/    # Separate offline CLI binary `haldir-sentinel-train` (excluded from sidecar)
    ├── src/main.rs                # Commands: keygen, extract-caddy, gen-sim, train, verify-hmdl
    ├── src/dataset.rs             # PII-stripped .hds binary window dataset + Caddy JSON log extractor
    ├── src/sim_gen.rs             # Deterministic benign shopper + stealth AI/scraper/slow-attack generators
    ├── src/nn_train.rs            # Pure-Rust f32 forward/backward, AdamW, cosine LR, multi-threaded batching
    ├── src/quantize.rs            # Symmetric per-channel INT8 quantization + FPR threshold calibration
    └── src/export.rs              # .hmdl v1 writer + BLAKE3 + fips204 ML-DSA-65 signer

Fuzzing (Layer 3)
  fuzz/fuzz_targets/
    ├── fuzz_hmdl_parser.rs        # Untrusted .hmdl byte stream parser fuzzing
    └── fuzz_sentinel_wire.rs      # Untrusted Event/Verdict frame & feature extractor fuzzing
```

**Note on release profile (`Cargo.toml`)**:
- `haldir-sentinel` compiles under `[profile.release]` (`opt-level = "z"`, `lto = "fat"`, `panic = "abort"`, `strip = "symbols"`), while its inner pure-Rust INT8 matmul/conv helper module (or a tiny `haldir-sentinel-infer` / `[profile.release.package]` override if split, decided by builder) may use `opt-level = 3` only if needed after Proxmox KVM profiling proves binary stays `< 500 KiB` and latency `< 2 ms`.

---

## 6. Neural Model Architecture (`DualHeadDilatedConvMlpV1`)

### 6.1 Proxy-Invariant Input Representation (Zero PII, Zero Train/Serve Skew)

**Design Call (Proxy-Invariant Contract)**: To guarantee **zero train/serve skew** between offline Caddy JSON access logs (`extract-caddy`), synthetic simulation (`gen-sim`), and live `forward_auth` / `inline` requests inside Haldir (without mutating existing reverse-proxy templates), **every feature extractor shares the exact same pure-Rust proxy-header filter** in `haldir-core::sentinel::features`:
- Hop-by-hop and proxy/CDN-injected headers (`x-forwarded-*`, `x-real-ip`, `x-original-*`, `x-haldir-*`, `cf-*`, `cdn-loop`, `via`, `connection`, `host`, `x-request-id`, `link`) are stripped before counting `client_header_count`.
- Proxy-distorted fields (`http_version` which collapses to loopback `HTTP/1.1` in `forward_auth`, and `content_length` which Nginx/Caddy subrequests zero out) are excluded and replaced by 100% proxy-invariant browser/request signals.

**Per-event feature vector** (`F = 32` signed `i16` values in fixed-point **Q8.8**, i.e., `1.0 == 256`, clamped to `[-4096, 4096]`):

| Index | Feature | Encoding (deterministic, zero-alloc, proxy-invariant) |
| --- | --- | --- |
| 0 | `dt_log_ms` | `log2(1 + delta_t_ms)` quantized Q8.8 (0 for first event; computed in sidecar window) |
| 1 | `dt_log_ratio` | `dt_log_ms - prev_dt_log_ms` (jitter / mechanical cadence; computed in sidecar window) |
| 2 | `method_bucket` | `0=GET, 1=HEAD, 2=POST, 3=PUT/PATCH, 4=DELETE, 5=OPTIONS, 6=OTHER` (via `select_check_method`) |
| 3 | `path_depth` | Canonical path segment count (capped `16`) |
| 4 | `path_len_log` | `log2(1 + path_len)` |
| 5 | `query_len_log` | `log2(1 + query_len)` |
| 6 | `query_param_count` | Count of `&`-delimited params (capped `32`, encoded `count / 2.0` Q8.8 = `count * 128`, range `0..=4096`) |
| 7 | `path_entropy` | Shannon byte entropy of canonical path (`0.0..8.0`) |
| 8 | `query_entropy` | Shannon byte entropy of query string (`0.0..8.0`) |
| 9 | `path_class` | Structural bucket (`0=root, 1=catalog/content, 2=cart/checkout, 3=auth/login, 4=api/json, 5=static_asset, 6=admin, 7=probe_like, 8=other`) |
| 10 | `prefix_bucket` | `first_segment_hash % 16` (path locality transitions without storing strings) |
| 11 | `same_path_prev` | `1.0` if current `path_hash` == previous `path_hash` in window (computed in sidecar) |
| 12 | `same_prefix_prev` | `1.0` if current `prefix_bucket` == previous in window (computed in sidecar) |
| 13 | `is_static_asset` | `1.0` if `is_clean_static_asset_request` else `0.0` |
| 14 | `has_referer` | `1.0` if `Referer` present |
| 15 | `referer_same_origin` | `1.0` if `Referer` host matches request `Host` / `allowed_origin` |
| 16 | `has_cookie` | `1.0` if `Cookie` header present (works identically with Caddy redacted `"PRESENT"`) |
| 17 | `client_header_count` | Count of non-proxy client headers (capped `64`, encoded `count / 4.0` Q8.8 = `count * 64`, range `0..=4096`) |
| 18 | `ua_len_log` | `log2(1 + ua_len)` |
| 19 | `ua_family` | Coarse bucket (`0=empty, 1=chrome, 2=safari, 3=firefox, 4=mobile, 5=cli/http_lib, 6=declared_bot, 7=other`) |
| 20 | `sec_fetch_coherence` | `0..4` count of coherent browser signals (`Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest`, `Accept-Language`) |
| 21 | `accept_html` | `1.0` if `Accept` includes `text/html` |
| 22 | `accept_json` | `1.0` if `Accept` includes `application/json` |
| 23 | `accept_enc_modern` | `1.0` if `Accept-Encoding` includes `br` or `zstd` |
| 24 | `has_sec_ch_ua` | `1.0` if `Sec-Ch-Ua` Chromium Client Hints header present |
| 25 | `has_accept_language` | `1.0` if `Accept-Language` present |
| 26 | `has_auth_or_origin` | `0=none, 1=Origin, 2=Authorization, 3=both` (works identically with redacted `"PRESENT"`) |
| 27 | `ua_changed` | `1.0` if `ua_hash` changed vs previous event in window (computed in sidecar; active on IP/v6-`/64` level) |
| 28 | `path_novelty` | `1.0` if `path_hash` unseen in current 32-event window (computed in sidecar) |
| 29 | `burst_1s` | Events in same window in last `1s` (capped `64`, encoded `count / 4.0` Q8.8 = `count * 64`, range `0..=4096`; computed in sidecar) |
| 30 | `burst_10s` | Events in same window in last `10s` (capped `255`, encoded `count / 16.0` Q8.8 = `count * 16`, range `0..=4080`; computed in sidecar) |
| 31 | `canonical_flags` | Proxy-invariant bitmask (`bit0=path_invalid, bit1=has_query, bit2=non_get_method, bit3=missing_ua`) |

**Dual-Level Sliding Window (`window.rs`)**:
- **Level A — Session Window (`(canonical_ip, session_fp)`)**, capacity `4,096` LRU entries, `W = 32`: isolates individual browsers behind corporate/carrier NAT. Produces verdicts with `target_scope = 0 (Session)`.
- **Level B — IP / IPv6-`/64` Aggregator (`ip_or_v6_64`)**, capacity `2,048` LRU entries, `W = 32`: catches scrapers rotating `User-Agent` (which changes `session_fp` on every request). To eliminate corporate NAT false positives, Level B only emits a verdict (`target_scope = 1 (IpOrPrefix)`) when `predicted_class == EvasiveScraper` **AND** `distinct_ua_hashes >= 3` **AND** `cookie_ratio <= 0.15` **AND** `referer_ratio <= 0.15`.
- When `nat_safe_inline_blocking = false` (`session_fp = [0; 16]`), only Level A runs keyed by `(canonical_ip, [0; 16])` with `target_scope = 1 (IpOrPrefix)`.

**Window summary vector** (`S = 16` `f32` features computed over the `N <= 32` active events in the window):
`event_count_norm`, `mean_dt_log`, `std_dt_log`, `cv_dt`, `min_dt_log`, `max_dt_log`, `unique_path_ratio`, `static_to_dynamic_ratio`, `referer_ratio`, `cookie_ratio`, `post_ratio`, `api_ratio`, `auth_ratio`, `ua_switch_ratio`, `mean_sec_fetch_coherence`, `mean_path_entropy`.

### 6.2 Network Layers & Exact Parameter / MAC Budget

| Stage | Operation | Parameters | MACs / Window |
| --- | --- | ---: | ---: |
| Input Projection | `Linear(32 -> 128)` per active step (`T <= 32`) + RMSNorm + ReLU6 | `4,352` | `131,072` |
| Temporal Block 1 | Depthwise `Conv1D(128, k=3, d=1)` + Pointwise `Linear(128 -> 128)` + Residual + RMSNorm + ReLU6 | `17,152` | `536,576` |
| Temporal Block 2 | Depthwise `Conv1D(128, k=3, d=2)` + Pointwise `Linear(128 -> 128)` + Residual + RMSNorm + ReLU6 | `17,152` | `536,576` |
| Temporal Block 3 | Depthwise `Conv1D(128, k=3, d=4)` + Pointwise `Linear(128 -> 128)` + Residual + RMSNorm + ReLU6 | `17,152` | `536,576` |
| Temporal Block 4 | Depthwise `Conv1D(128, k=3, d=8)` + Pointwise `Linear(128 -> 128)` + Residual + RMSNorm + ReLU6 | `17,152` | `536,576` |
| Temporal Pooling | Concat `[mean(128), max(128), last(128), summary(16)]` -> `400` dims | `0` | `0` |
| Trunk Layer 1 | `Linear(400 -> 1024)` + RMSNorm + SiLU | `411,648` | `409,600` |
| Trunk Layer 2 | `Linear(1024 -> 1024)` + Residual + RMSNorm + SiLU | `1,050,624` | `1,048,576` |
| Trunk Layer 3 | `Linear(1024 -> 512)` + RMSNorm + SiLU | `525,312` | `524,288` |
| **Head 1 (Classifier)** | `Linear(512 -> 4)` -> Softmax (`benign`, `stealth_ai`, `evasive_scraper`, `slow_attack`) | `2,052` | `2,048` |
| **Head 2 (Anomaly AE)** | `Linear(512 -> 64)` + SiLU + `Linear(64 -> 48)` (reconstructs `[mean_event(32), summary(16)]`; MSE anomaly score) | `35,952` | `35,840` |
| **TOTAL** | **`DualHeadDilatedConvMlpV1`** | **`2,098,548` (~2.10M)** | **`4,297,728` (~4.30M)** |

- **Quantization**: Symmetric per-output-channel `i8` weights + `f32` channel scale + `f32` bias; activations quantized dynamically per-vector to `i8` for `i8 * i8 -> i32` dot products (auto-vectorized by LLVM to AVX2 on x86_64 and NEON on ARM64, 100% pure-safe Rust, zero `unsafe`).
- **Pre-allocated Scratchpad**: A single reusable `ScratchBuf` allocated once at startup (`< 64 KiB`) — **zero heap allocations per inference**!
- **Scoring Trigger**: Evaluates an actor window once `events >= min_window_events` (default `6`) and every `eval_stride` (default `4`) new events thereafter, with a per-actor cooldown (`10s`) after emitting an alert verdict.

---

## 7. `.hmdl` v1 Signed Model Format

Little-endian, strict bounds-checked, zero-trust parser (`MAX_HMDL_BYTES = 32 MiB`, `MAX_TENSORS = 64`):

```text
+-------------------------------------------------------------------+
| Header (112 bytes)                                                |
|  [0..4]    magic             = b"HMDL"                            |
|  [4..6]    version           = 1u16                               |
|  [6..8]    arch_id           = 1u16 (DualHeadDilatedConvMlpV1)    |
|  [8..12]   flags             = u32 (bit0 = INT8_PER_CHANNEL)      |
|  [12..20]  created_unix_secs = u64                                |
|  [20..24]  param_count       = u32                                |
|  [24..28]  tensor_count      = u32                                |
|  [28..36]  payload_len       = u64                                |
|  [36..52]  model_id          = [u8; 16]                           |
|  [52..54]  tarpit_prob_q16   = u16 (default ~60292 = 0.92)        |
|  [54..56]  shadow_prob_q16   = u16 (default ~49152 = 0.75)        |
|  [56..60]  anomaly_mse_q16   = u32 (calibrated 99.99th pct MSE)   |
|  [60]      min_window_events = u8  (default 6)                    |
|  [61]      eval_stride       = u8  (default 4)                    |
|  [62..80]  reserved          = [0u8; 18] (must be zero in v1)     |
|  [80..112] payload_blake3    = [u8; 32] (BLAKE3 of [0..80]||body) |
+-------------------------------------------------------------------+
| Tensor Directory (tensor_count * 40 bytes)                        |
|  id: u16, dtype: u8 (1=I8, 2=F32), ndims: u8, dims: [u32; 4],     |
|  data_offset: u64, data_len: u64, reserved: u32                   |
+-------------------------------------------------------------------+
| Tensor Data (16-byte aligned, exact payload_len bytes total)      |
+-------------------------------------------------------------------+
| ML-DSA-65 Signature Trailer (3,309 bytes — NIST FIPS 204)         |
|  Signed message: b"haldir-hmdl-v1" || header[0..112]              |
+-------------------------------------------------------------------+
```

**Verification Order (Fail-Closed)**:
1. Check file is regular (no symlink traversal, not world-writable) and `112 + 3309 <= file_len <= 32 MiB`.
2. Parse Header, check `magic`, `version == 1`, `arch_id == 1`, `reserved == 0`, exact `file_len == 112 + payload_len + 3309`.
3. Verify `fips204::ml_dsa_65::PublicKey::verify(b"haldir-hmdl-v1" || header[0..112], sig)` **first** (before touching tensor directory!).
4. Compute streaming BLAKE3 over `header[0..80] || body[0..payload_len]` and verify constant-time match with `payload_blake3`.
5. Validate every tensor's ID, dtype, shape, alignment, and non-overlapping bounds against `DualHeadDilatedConvMlpV1`.

---

## 8. Unix Domain Socket Binary Protocol & Security

- **Socket**: `AF_UNIX` `SOCK_STREAM`, default `/run/haldir/sentinel.sock`, mode `0660` (`root:haldir` or `haldir:haldir`).
- **Mutual Authentication**:
  1. **OS Kernel Credential Check (`SO_PEERCRED` on Linux)**: `haldir-sentinel` verifies connecting peer UID/GID matches expected service user/group (configurable `--allow-uid`/`--allow-gid`, default: same UID or GID as sidecar).
  2. **Keyed BLAKE3 MAC (`32` bytes)** on every `SentinelVerdictFrame` (and optional on `SentinelEventFrame`) using a shared mode-`0600` keyfile (`sentinel.secret_env` / `{VAR}_FILE` / `<data_dir>/haldir-sentinel.key`). Prevents any local process tampering even if socket perms were misconfigured.
- **Fixed-Size Wire Frames** (zero serde/JSON overhead, zero unbounded allocations):
  - **`SentinelEventFrame` (`112` bytes, `haldir -> sentinel`)**:
    `magic: u16 (0x4853)`, `ver: u8 (1)`, `kind: u8 (1)`, `ts_ms: u64`, `actor_ip: [u8; 16]`, `session_fp: [u8; 16]`, `path_hash: u32`, `ua_hash: u32`, `static_features: [i16; 24]` (24 stateless Q8.8 features extracted by Haldir), `flags: u32`, `reserved: u64`. *(Total: `2+1+1+8+16+16+4+4+48+4+8 = 112` bytes.)*
  - **`SentinelVerdictFrame` (`92` bytes, `sentinel -> haldir`)**:
    `magic: u16 (0x4853)`, `ver: u8 (1)`, `kind: u8 (2)`, `ts_ms: u64`, `actor_ip: [u8; 16]`, `session_fp: [u8; 16]`, `predicted_class: u8`, `confidence_q16: u16` (Q0.16 in `[0..65535]`), `anomaly_mse_q16: u32` (Q16.16 matching `.hmdl`'s `u32` MSE scale, range `0..65535.9999`), `window_events: u8`, `trigger_kind: u8` (`1=Classifier, 2=AnomalyOnly, 3=Both`), `target_scope: u8` (`0=Session, 1=IpOrPrefix`), `reserved: u8`, `model_id_prefix: [u8; 4]`, `mac_blake3: [u8; 32]`. *(Total: `2+1+1+8+16+16+1+2+4+1+1+1+1+4+32 = 91` -> `92` bytes with 2-byte reserved alignment.)*
  - **`SentinelHeartbeatFrame` (`16` bytes, bidirectional every `15s`)**: liveness + `haldir_sentinel_connected` gauge (`0`/`1`).

---

## 9. Haldir Integration, Config & Safety Invariants

### 9.1 Declarative TOML Configuration (`[sentinel]`)
Added to `HaldirConfig` (opt-in, `enabled = false` by default so existing configs are 100% unchanged):

```toml
[sentinel]
enabled = false
socket_path = "/run/haldir/sentinel.sock"
mode = "shadow"                  # "shadow" (default) | "tarpit"
secret_env = "HALDIR_SENTINEL_SECRET"
shadow_threshold = 0.75          # min classifier probability to log/audit in shadow mode (0.50..=tarpit_threshold)
tarpit_threshold = 0.92          # min classifier probability to enforce tarpit (shadow_threshold..=0.999)
anomaly_enforce = false          # if false, AnomalyOnly detections emit AuditOnly even in mode = "tarpit"
anomaly_mse_threshold = 0.0      # 0.0 = trust signed .hmdl calibrated 99.99th pct MSE; >0.0 = explicit Haldir floor
min_window_events = 6            # floor enforced on verdict side too (4..=32)
tarpit_ttl_secs = 1800           # capped by classifier.max_ttl_secs
queue_capacity = 2048            # bounded non-blocking channel (64..=16384)
```

### 9.2 Hot Path & Verdict Application
1. **Emit (Hot Path)**: At the end of `auth_check.rs::evaluate_check` (and inline clean pass in `inline_proxy.rs`), **only when `policy.sentinel.enabled` and `!allowlisted`**, call `extract_request_features(...)` (stack-only, zero heap allocation) and `sentinel_tx.try_send(frame)`. If full or disconnected, increment `haldir_sentinel_events_dropped_total` and continue immediately (`+0.00 ms`).
2. **Apply (Background Verdict Task)**: When `SentinelVerdictFrame` arrives:
   - Verify magic/version, timestamp freshness (`±30s`), and keyed BLAKE3 MAC.
   - Pass through pure Sans-IO `validate_sentinel_verdict(&verdict, &policy, now_ms)`:
     - Rejects allowlisted IPv4/IPv6/`::ffff:` targets (`InvAllowlistProtected`).
     - Rejects `window_events < policy.sentinel.min_window_events`.
     - **Explicit Trigger-Kind Gate**:
       - `Classifier (1)`: requires `predicted_class != Benign` AND `confidence >= shadow_threshold`. Enforces `tarpit_action` ONLY if `!policy.shadow_mode && mode == Tarpit && confidence >= tarpit_threshold`, otherwise emits `AuditOnly`.
       - `AnomalyOnly (2)` *(0-day path)*: permits `predicted_class == Benign` and low classifier `confidence`; requires `anomaly_mse_q16 > 0` AND (`anomaly_mse_threshold == 0.0` OR `anomaly_mse >= anomaly_mse_threshold`). Enforces `tarpit_action` ONLY if `!policy.shadow_mode && mode == Tarpit && anomaly_enforce`, otherwise emits `AuditOnly`.
       - `Both (3)`: requires `predicted_class != Benign` AND `confidence >= shadow_threshold` AND `anomaly_mse` gate. Enforces `tarpit_action` if `!policy.shadow_mode && mode == Tarpit && (confidence >= tarpit_threshold || anomaly_enforce)`, otherwise emits `AuditOnly`.
     - **Target Scope**: `target_scope == Session (0)` builds `ActorKey::Session { ip, fingerprint }` (when `nat_safe_inline_blocking = true` and `session_fp != [0; 16]`); `target_scope == IpOrPrefix (1)` builds `ActorKey::Ip(ip)` -> `TarpitIp` or IPv6 `/64` `TarpitCidr`. **NEVER emits `DropIp` or `DropCidr`!**
   - Applies to `BanTable` (`apply_batch`), runs existing `maybe_escalate_nat_sessions` (respecting `nat_safe_inline_blocking` + IPv6 `/64` `TarpitCidr`), persists atomically to SQLite WAL (`KillChainLayer::EdgeSentinel`, `reason = "edge_sentinel:<class>:conf=<...>:anom=<...>"`), and enqueues onto existing `PeerSyncEnforcer` so **all PQ Mesh peers immediately receive the behavioral tarpit!**
   - Respects strict lock order (no `actors` lock held while calling `BanTable::apply_batch`).

### 9.3 Formal Verification, Fuzzing & Observability
- **TLA+ (`formal/tla/HaldirSafety.tla`)**: Add `SentinelVerdict(a)` action verifying `InvAllowlistProtected` and `InvSentinelNeverBlocksDirectly` (`sentinel` can transition `PassThrough/Monitored -> Tarpitted`, never directly to `Blocked`).
- **20th Kani CBMC Proof (`haldir-core`)**: Prove `validate_sentinel_verdict` never emits `DropIp`/`DropCidr`, always rejects allowlisted IPv4/IPv6/`::ffff:` targets, and `decode_event_frame`/`decode_verdict_frame` never panic on arbitrary bytes.
- **Fuzzing (`fuzz/`)**: Add `fuzz_hmdl_parser` and `fuzz_sentinel_wire` (total 15 targets).
- **Observability**:
  - Prometheus metrics: `haldir_sentinel_connected` (gauge), `haldir_sentinel_events_sent_total`, `haldir_sentinel_events_dropped_total`, `haldir_sentinel_verdicts_total{class,mode}`, `haldir_sentinel_verdict_rejected_total{reason}`.
  - `haldir doctor`: checks `[sentinel]` config, socket reachability, `0600` secret keyfile, and `svc_perms`.
  - `haldir top`: adds compact `Sentinel: UP/DOWN (shadow/tarpit) sent=N verdicts=M` line when enabled.
  - `haldir report` & `haldir-core::correlator`: recognizes `edge_sentinel:*` audit events as `KillChainLayer::EdgeSentinel`.
  - `sandbox.rs`: adds `parent_dir_of(sentinel.socket_path)` to Landlock `rw_paths` when `sentinel.enabled = true`.

---

## 10. Offline Pure-Rust Trainer & Real-Traffic Calibration (`haldir-sentinel-train`)

1. **`keygen --out-dir <DIR>`**: Generates `ML-DSA-65` model signing keypair (`sentinel-model-mldsa65.{sk,pk}`, `sk` mode `0600`).
2. **`extract-caddy --log <PATH_OR_GLOB_OR_MINUS_FOR_STDIN> --out <BENIGN.hds>`**:
   - Reads plain Caddy JSON logs (`.log`), gzipped archives (`.log.gz`), or `stdin` (`-`, e.g., `journalctl -u caddy -o cat`), honors Caddy `log_append` ground-truth `haldir_decision` labels (`allow` / `tarpit` / `block` / `agent_trap`) when present, filters out known-banned/403/5xx/probe paths, hashes IP with ephemeral per-run random salt (never written to disk!), extracts exact proxy-invariant 32-feature sliding windows (`W = 32`), recognizes redacted `"PRESENT"` Cookie/Auth headers accurately, and writes a clean zero-PII `.hds` binary dataset.
3. **`gen-sim --out <ADV.hds> --seed 42 --windows 8000`**:
   - Generates realistic deterministic windows covering:
     - `benign_human` (bursty page+asset loading, internal referers, cookies, coherent `Sec-Fetch-*`, realistic dwell time log-normal jitter, plus legitimate search crawlers like Googlebot/Bingbot so they are never misclassified)
     - `stealth_ai_agent` (Playwright/LLM think-act loops: regular 1.5–4s cadence, low asset ratio or missing referers, systematic catalog/API traversal, zero typos/canary trips)
     - `evasive_scraper` (headless rotating UA, stateless no-cookie, high unique-path ratio, uniform inter-arrival CV)
     - `slow_attack` (low-and-slow credential stuffing / API enumeration / auth-path cycling staying under RPM caps)
4. **`train [--benign <BENIGN.hds>] --sim <ADV.hds> --sk <ML_DSA_SK> --out <sentinel-v1.hmdl>`**:
   - Supports **both** real-log + synthetic hybrid training (`--benign` + `--sim`, recommended for production fleet calibration using the ~980K+ real Caddy requests across the 4 servers) **and** `--sim`-only training (so Nginx/Traefik/Envoy operators can train and sign a working starter `.hmdl` immediately with zero Caddy dependency).
   - Multi-threaded pure-Rust `f32` training (AdamW, cosine decay, class-balanced cross-entropy on Head 1 + benign-only MSE on Head 2).
   - Evaluates held-out validation split (`80/20` grouped by session so zero leakage!), quantizes weights to symmetric per-channel INT8, re-evaluates quantized accuracy + FPR/TPR, sets `tarpit_prob_q16` to achieve **FPR `< 0.01%`** on held-out benign windows, prints full confusion matrix & ROC metrics, and writes the `ML-DSA-65`-signed `.hmdl` v1 file!

---

## 11. Deployment, Packaging & Verification Plan

- **Release CI & Trust Model (`.github/workflows/release.yml`)**:
  - Ships `haldir-sentinel-linux-{x64,arm64}-musl.tar.gz` (verified **`< 500 KiB`** via CI size gate!), `haldir-sentinel-train-linux-{x64,arm64}-musl.tar.gz`, and `deploy/systemd/haldir-sentinel.service` (`User=haldir`, `Group=haldir`, `PrivateNetwork=yes`, `NoNewPrivileges=yes`, Landlock `ABI::V5`).
  - **Operator Sovereignty Trust Model**: `haldir-sentinel` always loads `--model <PATH.hmdl>` and `--model-pk <PATH.pk>` from disk (zero hardcoded vendor key lock-in); operators train/sign with their own offline `ML-DSA-65` keypair (and we will train & deploy the first live calibrated `sentinel-v1.hmdl` on the 4-server fleet right after verification).
  - `scripts/install.sh` and `haldir update` remain focused on `haldir` for `v0.3.0` (`haldir-sentinel` deploys via its standalone tarball + `deploy/systemd/haldir-sentinel.service`; integrated installer flags can follow cleanly once `shadow` soak completes).
- **Verification Gates**:
  1. `./scripts/verify-all.sh` (8/8 invariants, `<= 300` lines/file, Clippy 0 warnings, workspace tests, TLA+, Kani 20/20, `fuzz/` metadata, `test-install.sh`).
  2. Zero-Mock E2E test (`sentinel_sidecar_e2e.rs`): generates real `ML-DSA-65` keypair, trains a small/real `.hmdl`, spawns real `haldir-sentinel` over real Unix tempfile socket, streams real HTTP requests through real `haldir` forward-auth, verifies:
     - `shadow` mode logs behavioral detection without blocking,
     - `tarpit` mode traps stealth AI agent into Haldir's maze while benign human passes with `0%` FP,
     - allowlisted IP is never trapped even if sidecar flags it,
     - killing `haldir-sentinel` mid-flight keeps Haldir 100% fail-open (`200 OK`) and auto-reconnects when restarted,
     - forged MAC or tampered `.hmdl` byte is rejected fail-closed!
  3. **Proxmox KVM Linux Verification (x86_64 & release binary size)**:
     - Verify stripped `haldir-sentinel` musl binary `< 500 KiB`.
     - Benchmark BEFORE/AFTER on `haldir` `/_haldir/check` (`0.0%` latency regression) and measure real `haldir-sentinel` CPU inference ms/window and live PSS RAM.

---

## 12. Explicitly Left to the Builder

- Exact sub-module decomposition inside each crate (provided every `src/**/*.rs` file stays `<= 300` lines and passes `check-agent-invariants.sh`).
- Exact training hyperparameters (batch size, learning rate, epoch count, L2 weight decay, dropout) as long as validation meets `< 0.01%` FPR on benign windows and `>= 95%` recall on stealth AI / evasive scraper / slow attack synthetic + replayed benchmarks.
- Exact systemd drop-in wording and `haldir top` layout spacing.
- Whether `haldir-sentinel` reads socket I/O with blocking `std::os::unix::net::UnixStream` + reader/writer threads or non-blocking `poll`, provided memory is bounded and reconnects recover cleanly without leaking FDs.
