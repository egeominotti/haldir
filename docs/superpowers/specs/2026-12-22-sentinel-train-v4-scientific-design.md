# Haldir Sentinel Trainer v4 Scientific Upgrades — Design Spec

**Date:** 2026-12-22
**Branch:** `feat/sentinel-train-v4-scientific`
**Crate Scope:** `crates/haldir-sentinel-train`, `docs-site/`, `docs/design-docs/index.md`, `claude-progress.md`
**Runtime Compatibility:** 100% `.hmdl` v1 wire- & schema-compatible (`DualHeadDilatedConvMlpV1`, `2,098,548` params, `53` tensors). Zero changes to `haldir-sentinel`, `haldir-sentinel-proto`, `haldir-core`, `haldir-http`, or live inference latency.

---

## 1. Problem & Live Production Evidence

Live production shadow telemetry (`v0.3.2` + `sentinel-v3.hmdl`, `317,416` events across 7 servers) and the independent behavioral benchmark (`scripts/eval-sentinel-proxmox.sh`, 30 OOD scenarios across Caddy and Nginx lanes) exposed four concrete training weaknesses in `haldir-sentinel-train`:

1. **Autoencoder Generalization Paradox (Live Verified):** `nn_bwd.rs` trains the Autoencoder head strictly on `Benign` windows (`label == 0`) with zero gradient on attacks. In live production (`modernist-shop-com`, `funer24`, `franzstore`), rare legitimate cohorts (Googlebot, rare shopper sessions) cross `anomaly_mse_q16` (`benign_human [anomaly_only]` verdicts), while smooth evasive attacks achieve low reconstruction error.
2. **Proxy & Synthetic Shortcut Learning (Eval Verified):** Switching reverse proxies from Caddy to Nginx shifted benign FP from `12.3%` to `16.7%` on `sentinel-v2`, and flat class-level weights let majority desktop shoppers drown out rare benign cohorts (`erp_sync`, `mobile_app`, `webhooks`, `crawlers`).
3. **Unlabeled Attack Contamination in Real Production Logs:** Real Caddy logs extracted with `--mode benign` inevitably retain `~0.5%–2%` stealth bots that bypassed heuristic rules (`caddy_parse.rs`), forcing standard cross-entropy and AE MSE to memorize hidden attackers as `Benign`.
4. **Post-Training INT8 Quantization Drift:** Weights are trained purely in `f32` and symmetrically quantized to `i8` only after training (`quantize.rs`), causing decision-boundary and AE-reconstruction drift in sensitive layers (`cls_head`, `ae_dec`, `in_proj`).

---

## 2. Approaches Considered & Selected

| Approach | Summary | Trade-offs | Decision |
| --- | --- | --- | --- |
| **A — Pure-Rust Trainer v4 Upgrades (`.hmdl` v1 compatible)** | Implement all 4 peer-reviewed training mechanisms directly inside `crates/haldir-sentinel-train` (zero external deps, zero runtime/format changes) | Slightly more training compute (~15–25% for QAT/augmentation), zero runtime latency impact, immediately deployable to existing `haldir-sentinel 0.3.2+` daemons | **Selected** |
| **B — External Python/PyTorch trainer** | Train in PyTorch and export `.hmdl` v1 | Violates Haldir's pure-Rust deterministic zero-Python training supply chain and reintroduces train/serve feature skew | Rejected |
| **C — Jump straight to `.hmdl` v2 + JA4/micro-telemetry** | Change runtime wire schema before fixing training dynamics | Conflates feature-schema changes with trainer optimization and delays diagnosing pure trainer improvements (deferred cleanly to Track #3) | Deferred to Track #3 |

---

## 3. Architecture & Mathematical Specification

All 4 upgrades are **ON by default** in `TrainConfig::default()` and individually toggleable via `TrainConfig` / CLI flags for reproducible ablation studies.

### 3.1 Outlier Exposure (OE) Margin Loss on Autoencoder (*ANADOE 2025* / *IEEE TDSC OE*)
- For `Benign` (`label == 0`): unchanged `ae_loss = ae_weight * mse`, where `mse = (1 / AE_TARGET_DIM) * sum_i (ae_pred[i] - ae_target[i])^2`.
- For **Attack** (`label != 0`) when `ae_oe_weight > 0.0` (default `0.25`, `ae_oe_margin = 2.0`):
  - If `mse < ae_oe_margin`:
    - `ae_loss = ae_oe_weight * (ae_oe_margin - mse)`
    - Exact analytic gradient: `d(ae_loss)/d(ae_pred[i]) = -ae_oe_weight * (2.0 / AE_TARGET_DIM) * (ae_pred[i] - ae_target[i])`, backpropagated through `ae_dec -> SiLU -> ae_enc -> d_h3`.
  - If `mse >= ae_oe_margin`: `ae_loss = 0.0` and zero AE gradient (prevents unbounded divergence).
- Existing `backward_sample` / `forward_sample_loss` signatures stay intact (delegating with `ae_oe_weight = 0.0`); new `AeLossConfig` + `backward_sample_with_ae` / `forward_sample_loss_with_ae` expose OE cleanly.

### 3.2 Anti-Shortcut Augmentation + Proxy Perturbation + Behavioral GroupDRO (*Guida et al., IEEE TDSC 2026*; `arXiv Sep 2026`)
- New module `crates/haldir-sentinel-train/src/augment.rs` (`<= 300` lines), deterministic per `(seed, global_step, sample_idx)`:
  1. **Status-flag dropout** (`status_dropout = 0.50`): existing `bits 5..=7` masking (`STATUS_FLAGS_MASK`).
  2. **Proxy header-count perturbation** (`proxy_header_jitter = true`, `p = 0.50`): adds deterministic delta `{-128, -64, +64, +128}` (`±1..2` headers in Q8.8, clamped `[0, 4096]`) uniformly to feature `17` (`client_header_count`) across active events in the window, enforcing Caddy↔Nginx↔Cloudflare invariance.
  3. **Timing scale/jitter perturbation** (`timing_jitter = true`, `p = 0.50`): adds deterministic per-window log2-timing shift `delta ∈ [-64, +64]` Q8.8 (`±0.25` in `log2(dt_ms + 1)`) to `events[t][0]` (`t >= 1`, clamped `[0, 4096]`) and consistently shifts `summary[1]` (`mean_dt`), `summary[4]` (`min_dt`), `summary[5]` (`max_dt`), and recomputes `summary[3]` (`cv_dt = (std_dt / mean_dt).min(10.0)`), breaking synthetic timing memorization.
  4. **Shortcut feature dropout** (`shortcut_dropout = 0.12`): independently zeroes `prefix_bucket` (`idx 10`, with `same_prefix` `idx 12` zeroed to preserve consistency) or `accept_enc_modern` (`idx 23`) across the window so the model must integrate multi-signal sequence behavior.
  5. **Behavioral Sub-Domain GroupDRO (`dro_eta = 0.05`, `NUM_DOMAINS = 12`)**:
     - Deterministic zero-PII `sample_domain_id(sample) -> usize` in `0..12`:
       - `Benign` split into 6 behavioral cohorts using mean/mode static features: `0` desktop browser (`ua_fam 1..=3` + browser coherence), `1` mobile/PWA (`ua_fam 4` or AJAX), `2` declared crawler (`ua_fam 6`), `3` REST/ERP API client (`path_class 4` + auth/GET/PUT), `4` webhook/cron (`POST` + `path_class 4`, no cookie), `5` other/rare benign.
       - `StealthAiAgent` split into `6` (search flood / query-heavy) and `7` (browser/agent navigation).
       - `EvasiveScraper` split into `8` (CLI/API/spoofed UA) and `9` (rotating browser scraper).
       - `SlowAttack` split into `10` (auth/card-testing `POST`) and `11` (recon/API verb probe).
     - After each epoch, compute mean loss `L_d` per populated domain, update `q_d <- q_d * exp(dro_eta * (L_d - mean_L))`, normalize so mean active `q_d == 1.0`, and clamp each `q_d ∈ [0.5, 4.0]`. Per-sample effective weight multiplies `class_weight * q_d`.

### 3.3 Contamination-Robust PU / Trimmed Loss (*PUMD 2026*; *FLANDRE* `arXiv Jul 2026`)
- New module `crates/haldir-sentinel-train/src/pu_trim.rs` (`<= 300` lines):
  - Default `trim_fraction = 0.02`, `trim_warmup_epochs = 2`, `trim_floor_weight = 0.10`.
  - Records each training sample's unweighted benign loss `(cls_loss + ae_loss)` into a flat `Vec<f32>` (`O(N)` ~600 KiB for 150k windows) during epoch `e`.
  - For `epoch >= trim_warmup_epochs`, computes the exact deterministic `(1.0 - trim_fraction)` quantile threshold `tau` over all benign sample losses from epoch `e - 1`.
  - Any `Benign` sample whose previous-epoch loss exceeds `tau` is downweighted by `trim_floor_weight` (`0.10×`) on BOTH its classification and benign-AE loss, preventing hidden bots in real production Caddy logs from distorting the benign manifold. Completely deterministic regardless of thread count.

### 3.4 Quantization-Aware Training (QAT with STE) (*Octo*, USENIX/IEEE 2024–2025)
- New module `crates/haldir-sentinel-train/src/qat.rs` (`<= 300` lines):
  - Default `qat_epochs = 3` (activates for final `min(qat_epochs, epochs)` epochs when `qat_epochs > 0 && epochs >= 2`, i.e., `epoch + qat_epochs >= epochs`).
  - Once per mini-batch before `std::thread::scope`, builds `q_params = fake_quantize_params(&master_params)` applying exact symmetric per-output-channel INT8 fake quantization matching `quantize::quantize_row_i8`:
    - For every row of all 15 quantized 2D weight tensors (`in_proj.w`, `b{0..3}.{dw_w, pw.w}`, `trunk{1..3}.w`, `cls_head.w`, `ae_enc.w`, `ae_dec.w`): `s = max_abs / 127.0`; `w_q = (w / s).round().clamp(-127.0, 127.0) * s` (or `0.0` if `max_abs == 0.0` or non-finite).
    - Biases and RMSNorm gammas remain `f32` (matching `.hmdl` v1).
  - Forward and backward execute on `q_params`; accumulated gradients update `master_params` directly in `AdamW::step` (Straight-Through Estimator `dL/dw_master = dL/dw_q`).
  - Post-training `calibrate_and_quantize` still folds validation-NLL temperature scaling `T` into `cls_head` and quantizes to `.hmdl` v1 unchanged.

---

## 4. Constraints & Verification Plan

- Every `crates/**/src/**/*.rs` file MUST stay strictly `<= 300` lines (`./scripts/check-agent-invariants.sh`), including `main.rs` (extract `cli_args.rs`), `nn_train.rs`, `nn_fwd.rs`, `nn_bwd.rs`, `augment.rs`, `pu_trim.rs`, `qat.rs`.
- `unsafe_code = "forbid"`, `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` outside `#[cfg(test)]`, zero mocks, zero `ring`, deterministic seeded training across thread counts (`threads = 1` vs `threads = 4`).
- Unit & integration TDD tests in `crates/haldir-sentinel-train/tests/trainer_v4_scientific.rs`:
  1. Exact 38-tensor finite-difference gradient check for OE margin loss (`mse < margin` active gradient AND `mse >= margin` exact zero gradient).
  2. Augmentation determinism, Q8.8 bounds, summary consistency (`mean_dt`/`min_dt`/`max_dt`/`cv_dt`), and zero cross-class label corruption.
  3. GroupDRO domain assignment coverage across all 12 cohorts and worst-domain upweighting + `[0.5, 4.0]` clamping.
  4. PU trimmed loss quantile accuracy + proof that `2%` injected mislabeled attacks inside `Benign` are isolated into the trimmed tail and yield lower benign FPR / cleaner AE MSE than untrimmed training.
  5. QAT STE fake-quantization exact parity with `quantize_row_i8` (`dequant(quant(w)) == fake_quant(w)`) and end-to-end `train_model` -> `calibrate_and_quantize` -> `write_signed_hmdl` -> `haldir-sentinel` runtime bit-exact parity.
- Public docs (`docs-site/src/content/docs/docs/sentinel.mdx`, `benchmarks.mdx`, `docs/design-docs/index.md`, `claude-progress.md`) citing all 4 scientific papers + `./scripts/verify-all.sh` + `(cd docs-site && npm run build)`.
- Post-code empirical validation (separate step after merge): retrain `sentinel-v4.hmdl` on real 7-server Caddy logs + synthetic windows and run `scripts/eval-sentinel-proxmox.sh` BEFORE (`sentinel-v3.hmdl`) vs AFTER (`sentinel-v4.hmdl`) on an ephemeral Proxmox KVM VM (purged after).
