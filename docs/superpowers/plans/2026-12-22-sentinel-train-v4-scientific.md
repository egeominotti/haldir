# Haldir Sentinel Trainer v4 Scientific Upgrades Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Upgrade `haldir-sentinel-train` with four peer-reviewed training mechanisms — Outlier Exposure (OE) AE margin loss, Anti-Shortcut proxy/timing augmentation + behavioral GroupDRO, PU contamination-robust trimmed loss, and Quantization-Aware Training (QAT with STE) — keeping 100% `.hmdl` v1 compatibility and zero runtime overhead on `haldir-sentinel`.

**Architecture:** All upgrades live strictly inside Layer 3 offline crate `crates/haldir-sentinel-train` (three focused new modules `augment.rs`, `pu_trim.rs`, `qat.rs`, plus `cli_args.rs` extraction keeping `main.rs <= 300` lines, and backward-compatible AE OE support in `nn_fwd.rs`/`nn_bwd.rs`). Existing `train_model`, `backward_sample`, `forward_sample_loss`, `.hmdl` v1 serialization, and `haldir-sentinel` inference remain 100% compatible.

**Tech Stack:** Rust 2024 (`1.98`), `haldir-sentinel-proto`, `rand_chacha`, `clap`, `fips204`, Astro Starlight (`docs-site`).

**Spec:** [docs/superpowers/specs/2026-12-22-sentinel-train-v4-scientific-design.md](../specs/2026-12-22-sentinel-train-v4-scientific-design.md)

## Global Constraints

- `unsafe_code = "forbid"` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` across all userspace crates outside `#[cfg(test)]`.
- Every `crates/**/src/**/*.rs` file MUST be `<= 300` lines (`./scripts/check-agent-invariants.sh`).
- 100% `.hmdl` v1 wire & schema compatibility: zero edits to `crates/haldir-sentinel-proto`, `crates/haldir-sentinel`, `crates/haldir-core`, or `crates/haldir-http`.
- Zero mocks (`mockall`/`mockito`/`wiremock` forbidden) and zero `ring` in any `Cargo.toml`.
- Deterministic training: identical `(train_set, TrainConfig)` produces identical weights regardless of thread count (`threads = 1` vs `threads = 4`).
- Public docs (`docs-site/src/content/docs/docs/sentinel.mdx`, `benchmarks.mdx`, `docs/design-docs/index.md`) MUST cite all 4 peer-reviewed/arXiv studies (*Guida et al. IEEE TDSC 2026 / arXiv Sep 2026*, *ANADOE 2025 / IEEE TDSC OE*, *PUMD 2026 / FLANDRE arXiv Jul 2026*, *Octo USENIX/IEEE 2024–2025*) with zero fabricated benchmark numbers.

## Review Focus

1. **OE margin gradient sign & hinge boundary (`mse < margin` vs `mse >= margin`)**: Flipping the sign on attack AE gradient would minimize attack MSE instead of maximizing separation; crossing `mse >= margin` must produce exact `0.0` gradients across `ae_enc`/`ae_dec` (tested via 38-tensor central finite differences in Task 1).
2. **Augmentation numerical & semantic bounds**: Proxy header jitter and timing shift must stay within Q8.8 `[0, 4096]`, keep `summary[3]` (`cv_dt`) finite even when `mean_dt == 0.0`, and never corrupt padded rows `t >= len` or `session_group_hash`/`label` (tested in Task 2).
3. **GroupDRO with empty/single-domain datasets**: Training on a small synthetic dataset where some of the 12 behavioral cohorts have `0` samples must never produce `NaN`/`Inf` weights or divide by zero (tested in Task 2).
4. **PU trimmed loss edge cases**: `trim_fraction == 0.0`, `epoch < trim_warmup_epochs`, empty/single benign sample, or `NaN` loss values must degrade safely without panicking or zeroing out the entire benign class (tested in Task 3).
5. **QAT STE parity & thread-count determinism**: `fake_quantize_params` must match `quantize::quantize_row_i8` dequantized values exactly (including zero-variance and non-finite channels), and `train_model` with all 4 upgrades enabled must produce bit-identical `ModelParams` for `threads = 1` vs `threads = 4` and exact inference parity with `haldir-sentinel` (tested in Task 3).

---

### Task 1: Outlier Exposure (OE) Margin Loss on Autoencoder (`nn_fwd.rs`, `nn_bwd.rs`)

**Files:**
- Modify: `crates/haldir-sentinel-train/src/nn_fwd.rs` (stay `<= 300` lines — currently 262 lines)
- Modify: `crates/haldir-sentinel-train/src/nn_bwd.rs` (stay `<= 300` lines — currently 186 lines)
- Test: `crates/haldir-sentinel-train/tests/trainer_v4_scientific.rs` (new)

**Interfaces:**
- Consumes: `ModelParams`, `ForwardCache`, `DatasetSample`, `SentinelClass`, `AE_TARGET_DIM`, `AE_LATENT_DIM`.
- Produces:
  - `pub struct AeLossConfig { pub ae_weight: f32, pub oe_weight: f32, pub oe_margin: f32 }` (in `nn_bwd.rs`, `Copy + Clone + Debug`, with `pub const fn benign_only(ae_weight: f32) -> Self`)
  - `pub fn backward_sample_with_ae(params: &ModelParams, sample: &DatasetSample, cache: &ForwardCache, class_weight: f32, ae_cfg: AeLossConfig, label_smoothing: f32, grads: &mut ModelParams) -> (f32, f32)`
  - `pub fn forward_sample_loss_with_ae(params: &ModelParams, sample: &DatasetSample, class_weight: f32, ae_cfg: AeLossConfig, label_smoothing: f32) -> f64`
  - Preserves existing `backward_sample(...)` and `forward_sample_loss(...)` signatures delegating with `AeLossConfig::benign_only(ae_weight)`.

- [ ] **Step 1: Write failing 38-tensor finite-difference tests in `crates/haldir-sentinel-train/tests/trainer_v4_scientific.rs`**
  - `test_oe_margin_analytic_gradients_match_finite_differences`:
    - Tests an attack sample (`StealthAiAgent`) with `ae_cfg = AeLossConfig { ae_weight: 0.5, oe_weight: 0.25, oe_margin: 10.0 }` (ensuring `mse < oe_margin`): asserts `ae_loss > 0.0`, non-zero gradients on `ae_enc`/`ae_dec`, and central finite-difference match across all 38 learned tensors (`tol = 3e-3 + 5e-2 * max(|ana|, |fd|)`).
    - Tests the same attack sample with `oe_margin = 1e-6` (ensuring `mse >= oe_margin`): asserts `ae_loss == 0.0` and exact `0.0` gradients on tensors `34..=37` (`ae_enc`, `ae_dec`).
    - Tests a `Benign` sample with `oe_weight = 0.25`: asserts exact equivalence to `oe_weight = 0.0` (OE hinge applies strictly to attacks).

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p haldir-sentinel-train --test trainer_v4_scientific --locked`
  - Expected: FAIL (unresolved `AeLossConfig`, `backward_sample_with_ae`, `forward_sample_loss_with_ae`).

- [ ] **Step 3: Implement `AeLossConfig`, `backward_sample_with_ae`, and `forward_sample_loss_with_ae`**
  - Attack branch (`sample.label != SentinelClass::Benign && ae_cfg.oe_weight > 0.0 && ae_cfg.oe_margin > 0.0`): compute `mse`; if `mse < oe_margin`, set `ae_loss = oe_weight * (oe_margin - mse)` and `d_ae_pred[i] = -oe_weight * (2.0 / AE_TARGET_DIM) * (ae_pred[i] - ae_target[i])`, backprop through `ae_dec -> SiLU -> ae_enc -> d_h3`.
  - Keep `nn_fwd.rs <= 300` lines and `nn_bwd.rs <= 300` lines.

- [ ] **Step 4: Run tests & invariants**
  - Run: `cargo test -p haldir-sentinel-train --locked && cargo clippy -p haldir-sentinel-train --all-targets --locked -- -D warnings && ./scripts/check-agent-invariants.sh`
  - Expected: PASS (existing `trainer_e2e_real` + new `trainer_v4_scientific` green, 0 warnings).

- [ ] **Step 5: Commit**
  - `git commit -m "feat(sentinel-train): add Outlier Exposure AE margin loss with exact analytic gradients"`

---

### Task 2: Anti-Shortcut Augmentation & Behavioral GroupDRO (`augment.rs`)

**Files:**
- Create: `crates/haldir-sentinel-train/src/augment.rs` (`<= 260` lines)
- Modify: `crates/haldir-sentinel-train/src/lib.rs` (export `pub mod augment;`)
- Test: `crates/haldir-sentinel-train/tests/trainer_v4_scientific.rs`

**Interfaces:**
- Consumes: `DatasetSample`, `SentinelClass`, `WINDOW_LEN`, `EVENT_FEATURES`, `SUMMARY_FEATURES`, `STATUS_FLAGS_MASK`, `Q8_MAX`, `Q8_ONE`.
- Produces:
  - `pub const NUM_DOMAINS: usize = 12;`
  - `pub struct AugmentConfig { pub status_dropout: f32, pub proxy_header_jitter: bool, pub timing_jitter: bool, pub shortcut_dropout: f32 }` (with `Default`: `status_dropout: 0.50`, `proxy_header_jitter: true`, `timing_jitter: true`, `shortcut_dropout: 0.12`, plus `pub const fn disabled() -> Self`)
  - `pub fn augment_sample<'a>(sample: &'a DatasetSample, cfg: &AugmentConfig, seed: u64) -> Cow<'a, DatasetSample>`
  - `pub fn sample_domain_id(sample: &DatasetSample) -> usize` (always returns `< NUM_DOMAINS`)
  - `pub struct DomainWeights { weights: [f32; NUM_DOMAINS] }` with `new()`, `weight_for(domain: usize) -> f32`, `update(&mut self, loss_sums: &[f64; NUM_DOMAINS], counts: &[usize; NUM_DOMAINS], eta: f32)` (updates populated domains via `exp(eta * (L_d - mean_L))`, normalizes mean active weight to `1.0`, clamps `[0.5, 4.0]`, ignores empty domains cleanly).

- [ ] **Step 1: Write failing unit tests in `crates/haldir-sentinel-train/tests/trainer_v4_scientific.rs`**
  - `test_augment_sample_bounds_summary_consistency_and_determinism`: proves identical `(sample, cfg, seed)` yields identical output, `AugmentConfig::disabled()` borrows without mutating, proxy header jitter shifts `events[t][17]` within `[0, Q8_MAX]` across active rows only (padded rows `t >= len` stay `0`), timing jitter shifts `events[t][0]` (`t >= 1`) and updates `summary[1,3,4,5]` finitely without `NaN` even when `mean_dt == 0.0`, shortcut dropout zeros `idx 10`+`12` or `idx 23`, and `label`/`session_group_hash` never change.
  - `test_group_dro_domain_partition_and_worst_domain_upweighting`: proves `sample_domain_id` covers `>= 8` distinct cohorts across `generate_sim_windows(2026, 600)`, handles empty domains with zero `NaN`/`Inf`, upweights a high-loss domain above low-loss domains, and clamps weights strictly inside `[0.5, 4.0]`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p haldir-sentinel-train --test trainer_v4_scientific --locked`
  - Expected: FAIL (unresolved `augment`).

- [ ] **Step 3: Implement `crates/haldir-sentinel-train/src/augment.rs` and export in `lib.rs`**
  - Use deterministic splitmix64 PRNG seeded by `seed` (zero global RNG, zero `unsafe`, zero panics).
  - Keep `augment.rs <= 260` lines.

- [ ] **Step 4: Run tests & invariants**
  - Run: `cargo test -p haldir-sentinel-train --locked && cargo clippy -p haldir-sentinel-train --all-targets --locked -- -D warnings && ./scripts/check-agent-invariants.sh`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(sentinel-train): add anti-shortcut augmentation and behavioral GroupDRO reweighting"`

---

### Task 3: PU Trimmed Loss (`pu_trim.rs`), QAT/STE (`qat.rs`), `train_model` & CLI Wiring

**Files:**
- Create: `crates/haldir-sentinel-train/src/pu_trim.rs` (`<= 140` lines)
- Create: `crates/haldir-sentinel-train/src/qat.rs` (`<= 160` lines)
- Create: `crates/haldir-sentinel-train/src/cli_args.rs` (`<= 160` lines, extracted from `main.rs` so `main.rs <= 220` lines)
- Modify: `crates/haldir-sentinel-train/src/nn_train.rs` (stay `<= 300` lines — currently 255 lines!)
- Modify: `crates/haldir-sentinel-train/src/main.rs` (stay `<= 220` lines — currently 296 lines!)
- Modify: `crates/haldir-sentinel-train/src/lib.rs` (export `pub mod pu_trim; pub mod qat;`)
- Test: `crates/haldir-sentinel-train/tests/trainer_v4_scientific.rs`

**Interfaces:**
- Consumes: Task 1 (`AeLossConfig`, `backward_sample_with_ae`), Task 2 (`AugmentConfig`, `DomainWeights`, `NUM_DOMAINS`, `augment_sample`, `sample_domain_id`), `ModelParams`, `quantize::quantize_row_i8`.
- Produces:
  - `pu_trim::compute_benign_trim_threshold(benign_losses: &[f32], trim_fraction: f32) -> Option<f32>`
  - `pu_trim::benign_trim_multiplier(prev_loss: Option<f32>, threshold: Option<f32>, floor_weight: f32) -> f32`
  - `qat::fake_quantize_params(master: &ModelParams) -> ModelParams` (exact per-output-channel symmetric INT8 fake quantization on all 15 quantized 2D weight matrices; biases & RMSNorm gammas copied as `f32`)
  - Extended `TrainConfig` with research-backed defaults (`ae_oe_weight: 0.25`, `ae_oe_margin: 2.0`, `proxy_header_jitter: true`, `timing_jitter: true`, `shortcut_dropout: 0.12`, `dro_eta: 0.05`, `trim_fraction: 0.02`, `trim_warmup_epochs: 2`, `trim_floor_weight: 0.10`, `qat_epochs: 3`) — existing `..TrainConfig::default()` call sites compile seamlessly!
  - Extended `EpochStats` with `oe_loss: f32`, `trimmed_benign: usize`, `qat_active: bool`, `max_domain_weight: f32`.
  - CLI `train` optional flags (`--ae-oe-weight`, `--ae-oe-margin`, `--trim-fraction`, `--qat-epochs`, `--dro-eta`, `--no-augment`) with sensible defaults matching `TrainConfig::default()`.

- [ ] **Step 1: Write failing TDD tests in `crates/haldir-sentinel-train/tests/trainer_v4_scientific.rs`**
  - `test_pu_trim_threshold_and_edge_cases`: tests empty slice, 1 element, `trim_fraction = 0.0`, `NaN` elements, and exact 98th percentile separation on 100 losses (`98` small + `2` high outliers -> strictly the `2` outliers get `floor_weight = 0.10`).
  - `test_qat_fake_quantize_matches_int8_dequant_and_handles_zero_and_nan`: verifies for every quantized 2D layer in `ModelParams` that `fake_quantize_params(&params)` equals `(quantize_row_i8(row) as f32) * scale` element-by-element (`tol < 1e-6`), zero/NaN rows produce finite `0.0`, and biases/norms remain exact `f32`.
  - `test_train_model_v4_scientific_deterministic_across_threads_and_sentinel_parity`: trains `4` epochs (`trim_warmup_epochs = 2`, `qat_epochs = 2`, all 4 upgrades active) on 240 grouped sim windows with `threads = 1` and `threads = 4`; asserts bit-exact `ModelParams` equality across thread counts, `history[2].qat_active && history[3].qat_active`, `history[2].trimmed_benign > 0`, `history[3].total_loss < history[0].total_loss`, and exact quantized parity between `quantize_eval::infer_quantized` and `haldir_sentinel::model::SentinelModel::infer` after `ML-DSA-65` signing.
  - `test_train_cli_accepts_v4_scientific_flags_and_ablation`: smoke-checks `haldir-sentinel-train train --help` contains `--ae-oe-weight`, `--ae-oe-margin`, `--trim-fraction`, `--qat-epochs`, `--dro-eta`, `--no-augment`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p haldir-sentinel-train --test trainer_v4_scientific --locked`
  - Expected: FAIL.

- [ ] **Step 3: Implement `pu_trim.rs`, `qat.rs`, `cli_args.rs`, and wire `nn_train.rs` + `main.rs`**
  - Inside `train_model`:
    - Precompute `domains: Vec<usize>` once from `train_set`.
    - Track `prev_losses: Vec<Option<f32>>` (length `train_set.len()`); at start of each epoch `>= trim_warmup_epochs`, compute `trim_threshold` over `Benign` samples' `prev_losses`.
    - When `qat_active` (`cfg.qat_epochs > 0 && cfg.epochs >= 2 && epoch + cfg.qat_epochs >= cfg.epochs`), compute `q_params = fake_quantize_params(&params)` ONCE per mini-batch before `std::thread::scope` and pass `&q_params` to `forward_sample` & `backward_sample_with_ae`, then update `params` in `optim.step(&mut params, &mut accum_grads, lr)`.
    - Accumulate per-domain losses & per-sample losses deterministically in chunk return structs (`Vec<(usize, f32)>` per chunk merged in deterministic chunk order, ensuring 100% bit-exact parity between `threads = 1` and `threads = 4`!).
    - Update `DomainWeights` at the end of each epoch.
  - Ensure `trainer_e2e_real.rs` still compiles cleanly (update its `TrainConfig { .. }` literal to use `..TrainConfig::default()` if needed).
  - Keep every `src/*.rs` file strictly `<= 300` lines!

- [ ] **Step 4: Run full `haldir-sentinel-train` + `haldir-sentinel` suites & invariants**
  - Run: `cargo test -p haldir-sentinel-train -p haldir-sentinel --locked && cargo clippy -p haldir-sentinel-train -p haldir-sentinel --all-targets --locked -- -D warnings && ./scripts/check-agent-invariants.sh`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(sentinel-train): wire PU trimmed loss, INT8 QAT/STE, GroupDRO, and CLI flags"`

---

### Task 4: Public Documentation with 4 Scientific Citations & Full Verification Gate

**Files:**
- Modify: `docs-site/src/content/docs/docs/sentinel.mdx`
- Modify: `docs-site/src/content/docs/docs/benchmarks.mdx`
- Modify: `docs/design-docs/index.md`
- Modify: `claude-progress.md`

- [ ] **Step 1: Update public docs & design index with v4 trainer upgrades + Scientific References**
  - Document all 4 upgrades (`--ae-oe-weight`/`--ae-oe-margin`, anti-shortcut augmentation + GroupDRO `--dro-eta`, PU trimmed loss `--trim-fraction`, QAT STE `--qat-epochs`) and 100% `.hmdl` v1 compatibility in `sentinel.mdx`, `benchmarks.mdx`, `docs/design-docs/index.md`, and `claude-progress.md`.
  - Include explicit **Scientific References** citing all 4 papers (*Guida et al. IEEE TDSC 2026 / arXiv Sep 2026*, *ANADOE 2025 / IEEE TDSC OE*, *PUMD 2026 / FLANDRE arXiv Jul 2026*, *Octo USENIX/IEEE 2024–2025*).
  - Do NOT fabricate `sentinel-v4.hmdl` eval numbers (explicitly note Proxmox KVM A/B `eval-sentinel-proxmox.sh` retrain validation runs next).

- [ ] **Step 2: Run full mandatory verification gate & docs-site build**
  - Run: `./scripts/verify-all.sh && (cd docs-site && npm run build)`
  - Expected: `All Haldir verification gates completed successfully.` (exit 0) and Astro builds all 12 pages cleanly.

- [ ] **Step 3: Commit**
  - `git commit -m "docs(sentinel): document v4 scientific trainer upgrades and peer-reviewed citations"`
