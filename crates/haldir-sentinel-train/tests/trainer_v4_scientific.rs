use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

use haldir_sentinel::hmdl::load_verified_hmdl;
use haldir_sentinel::model::{ScratchBuf, SentinelModel};
use haldir_sentinel_proto::arch::{AE_TARGET_DIM, EVENT_FEATURES, SUMMARY_FEATURES, WINDOW_LEN};
use haldir_sentinel_proto::features::{
    FLAG_HAS_QUERY, FLAG_STATUS_404, FLAG_STATUS_4XX, FLAG_STATUS_AUTH_ERR, Q8_MAX, Q8_MIN, Q8_ONE,
    STATUS_FLAGS_MASK,
};
use haldir_sentinel_proto::wire::SentinelClass;
use haldir_sentinel_train::augment::{
    AugmentConfig, DomainWeights, NUM_DOMAINS, augment_sample, sample_domain_id,
};
use haldir_sentinel_train::dataset::{DatasetSample, split_grouped};
use haldir_sentinel_train::export::{keygen_to_dir, write_signed_hmdl};
use haldir_sentinel_train::nn_bwd::{AeLossConfig, backward_sample, backward_sample_with_ae};
use haldir_sentinel_train::nn_fwd::{
    forward_sample, forward_sample_loss, forward_sample_loss_with_ae,
};
use haldir_sentinel_train::nn_params::ModelParams;
use haldir_sentinel_train::nn_train::{TrainConfig, train_model};
use haldir_sentinel_train::pu_trim::{benign_trim_multiplier, compute_benign_trim_threshold};
use haldir_sentinel_train::qat::fake_quantize_params;
use haldir_sentinel_train::quantize::{calibrate_and_quantize, quantize_row_i8};
use haldir_sentinel_train::quantize_eval::infer_quantized;
use haldir_sentinel_train::sim_gen::generate_sim_windows;

fn make_sample(label: SentinelClass) -> DatasetSample {
    let mut events = [[0_i16; EVENT_FEATURES]; WINDOW_LEN];
    // len=20 ensures Block 2 (d=4) tap 0 (t>=8) and Block 3 (d=8) taps 0-1 (t>=8, t>=16) are active.
    for (t, row) in events.iter_mut().take(20).enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = (((t * 17 + j * 13) % 21) as i16 - 10) * 32;
        }
    }
    let mut summary = [0.0_f32; SUMMARY_FEATURES];
    for (i, slot) in summary.iter_mut().enumerate() {
        *slot = (i as f32 - 7.5) * 0.08;
    }
    DatasetSample {
        session_group_hash: 42,
        label,
        len: 20,
        events,
        summary,
    }
}

fn sample_mse(pred: &[f32; AE_TARGET_DIM], target: &[f32; AE_TARGET_DIM]) -> f32 {
    pred.iter()
        .zip(target.iter())
        .map(|(&p, &t)| (p - t) * (p - t))
        .sum::<f32>()
        / (AE_TARGET_DIM as f32)
}

#[test]
fn test_oe_margin_analytic_gradients_match_finite_differences() {
    let mut params = ModelParams::init_seeded(999);
    let attack_sample = make_sample(SentinelClass::StealthAiAgent);
    let active_oe = AeLossConfig {
        ae_weight: 0.5,
        oe_weight: 0.25,
        oe_margin: 10.0,
    };

    // 1. Active OE margin regime (mse < oe_margin): non-zero AE loss and exact 38-tensor gradients.
    let cache = forward_sample(&params, &attack_sample, 0.0, 0);
    let mse = sample_mse(&cache.ae_pred, &cache.ae_target);
    assert!(mse < active_oe.oe_margin, "expected mse {mse} < margin {}", active_oe.oe_margin);

    let mut grads = ModelParams::zeros();
    let (_cls_l, ae_l) =
        backward_sample_with_ae(&params, &attack_sample, &cache, 1.0, active_oe, 0.04, &mut grads);
    assert!(ae_l > 0.0, "expected positive OE ae_loss, got {ae_l}");

    let expected_oe_loss = f64::from(active_oe.oe_weight) * f64::from(active_oe.oe_margin - mse);
    let pure_oe_fwd =
        forward_sample_loss_with_ae(&params, &attack_sample, 0.0, active_oe, 0.04);
    assert!(
        (pure_oe_fwd - expected_oe_loss).abs() < 1e-5,
        "forward OE loss mismatch: fwd={pure_oe_fwd} expected={expected_oe_loss}"
    );
    assert!(
        (f64::from(ae_l) - expected_oe_loss).abs() < 1e-5,
        "backward OE loss mismatch: bwd={ae_l} expected={expected_oe_loss}"
    );

    for t_idx in 34..=37 {
        assert!(
            grads.tensor_slice(t_idx).iter().any(|&g| g.abs() > 1e-6),
            "expected non-zero OE gradient on tensor {t_idx}"
        );
    }

    let eps = 1e-3_f32;
    let total_tensors = params.tensor_count();
    assert_eq!(total_tensors, 38);
    let mut checked = 0usize;
    for t_idx in 0..total_tensors {
        let t_len = params.tensor_slice(t_idx).len();
        let indices: Vec<usize> = if matches!(t_idx, 3 | 8 | 13 | 18) {
            vec![0, 1, 2, t_len / 3, (2 * t_len) / 3, t_len - 1]
        } else {
            vec![0, t_len / 3, (2 * t_len) / 3, t_len - 1]
        };
        for p_idx in indices {
            let orig = params.tensor_slice(t_idx)[p_idx];
            params.tensor_slice_mut(t_idx)[p_idx] = orig + eps;
            let l_plus =
                forward_sample_loss_with_ae(&params, &attack_sample, 1.0, active_oe, 0.04);
            params.tensor_slice_mut(t_idx)[p_idx] = orig - eps;
            let l_minus =
                forward_sample_loss_with_ae(&params, &attack_sample, 1.0, active_oe, 0.04);
            params.tensor_slice_mut(t_idx)[p_idx] = orig;

            let fd = ((l_plus - l_minus) / (2.0 * f64::from(eps))) as f32;
            let ana = grads.tensor_slice(t_idx)[p_idx];
            let tol = 3e-3_f32 + 5e-2_f32 * ana.abs().max(fd.abs());
            assert!(
                (ana - fd).abs() <= tol,
                "OE grad mismatch tensor={t_idx} idx={p_idx}: ana={ana} fd={fd} diff={} tol={tol}",
                (ana - fd).abs()
            );
            checked += 1;
        }
    }
    assert!(checked >= 150);

    // 2. Saturated OE hinge regime (mse >= oe_margin): exact zero AE loss and gradients.
    let sat_oe = AeLossConfig {
        ae_weight: 0.5,
        oe_weight: 0.25,
        oe_margin: 1e-6,
    };
    assert!(mse >= sat_oe.oe_margin, "expected mse {mse} >= margin {}", sat_oe.oe_margin);
    let mut sat_grads = ModelParams::zeros();
    let (_sat_cls, sat_ae) = backward_sample_with_ae(
        &params,
        &attack_sample,
        &cache,
        1.0,
        sat_oe,
        0.04,
        &mut sat_grads,
    );
    assert_eq!(sat_ae, 0.0);
    for t_idx in 34..=37 {
        assert!(
            sat_grads.tensor_slice(t_idx).iter().all(|&g| g == 0.0),
            "expected zero OE grad above margin on tensor {t_idx}"
        );
    }
    let sat_fwd = forward_sample_loss_with_ae(&params, &attack_sample, 1.0, sat_oe, 0.04);
    let no_ae_fwd = forward_sample_loss(&params, &attack_sample, 1.0, 0.0, 0.04);
    assert_eq!(sat_fwd, no_ae_fwd);

    // 3. Benign sample: OE hinge must have zero effect (exact equivalence to oe_weight = 0.0).
    let benign_sample = make_sample(SentinelClass::Benign);
    let benign_cache = forward_sample(&params, &benign_sample, 0.0, 0);
    let benign_only = AeLossConfig::benign_only(0.5);
    assert_eq!(benign_only.ae_weight, 0.5);
    assert_eq!(benign_only.oe_weight, 0.0);
    assert_eq!(benign_only.oe_margin, 0.0);

    let mut grads_with_oe = ModelParams::zeros();
    let mut grads_no_oe = ModelParams::zeros();
    let mut grads_legacy = ModelParams::zeros();
    let loss_with_oe = backward_sample_with_ae(
        &params,
        &benign_sample,
        &benign_cache,
        1.0,
        active_oe,
        0.04,
        &mut grads_with_oe,
    );
    let loss_no_oe = backward_sample_with_ae(
        &params,
        &benign_sample,
        &benign_cache,
        1.0,
        benign_only,
        0.04,
        &mut grads_no_oe,
    );
    let loss_legacy = backward_sample(
        &params,
        &benign_sample,
        &benign_cache,
        1.0,
        0.5,
        0.04,
        &mut grads_legacy,
    );
    assert_eq!(loss_with_oe, loss_no_oe);
    assert_eq!(loss_no_oe, loss_legacy);
    for t_idx in 0..total_tensors {
        assert_eq!(
            grads_with_oe.tensor_slice(t_idx),
            grads_no_oe.tensor_slice(t_idx),
            "benign grad differed with oe_weight>0 on tensor {t_idx}"
        );
        assert_eq!(
            grads_no_oe.tensor_slice(t_idx),
            grads_legacy.tensor_slice(t_idx),
            "legacy backward_sample differed from benign_only on tensor {t_idx}"
        );
    }
    let fwd_with_oe = forward_sample_loss_with_ae(&params, &benign_sample, 1.0, active_oe, 0.04);
    let fwd_no_oe = forward_sample_loss_with_ae(&params, &benign_sample, 1.0, benign_only, 0.04);
    let fwd_legacy = forward_sample_loss(&params, &benign_sample, 1.0, 0.5, 0.04);
    assert_eq!(fwd_with_oe, fwd_no_oe);
    assert_eq!(fwd_no_oe, fwd_legacy);
}

#[test]
fn test_augment_sample_bounds_summary_consistency_and_determinism() {
    let mut base = make_sample(SentinelClass::Benign);
    base.len = 10;
    base.events = [[0_i16; EVENT_FEATURES]; WINDOW_LEN];
    for t in 0..10 {
        base.events[t][0] = if t == 0 { 0 } else { (t as i16) * 16 };
        base.events[t][1] = if t == 0 {
            0
        } else if t == 1 {
            base.events[t][0]
        } else {
            base.events[t][0] - base.events[t - 1][0]
        };
        base.events[t][10] = 3 * Q8_ONE;
        base.events[t][12] = Q8_ONE;
        base.events[t][17] = 512;
        base.events[t][23] = Q8_ONE;
        base.events[t][31] = (FLAG_HAS_QUERY | FLAG_STATUS_4XX | FLAG_STATUS_404 | FLAG_STATUS_AUTH_ERR) as i16;
    }

    // 1. Disabled config borrows without mutating.
    let disabled = AugmentConfig::disabled();
    let out_disabled = augment_sample(&base, &disabled, 123);
    assert!(matches!(out_disabled, Cow::Borrowed(_)));
    assert_eq!(out_disabled.events, base.events);
    assert_eq!(out_disabled.summary, base.summary);

    // 2. Determinism and label/session invariance under default config.
    let def = AugmentConfig::default();
    assert_eq!(def.status_dropout, 0.50);
    assert!(def.proxy_header_jitter);
    assert!(def.timing_jitter);
    assert_eq!(def.shortcut_dropout, 0.12);
    for seed in 0..64u64 {
        let a = augment_sample(&base, &def, seed);
        let b = augment_sample(&base, &def, seed);
        assert_eq!(a.events, b.events);
        assert_eq!(a.summary, b.summary);
        assert_eq!(a.len, base.len);
        assert_eq!(a.label, base.label);
        assert_eq!(a.session_group_hash, base.session_group_hash);
        for row in a.events.iter().skip(usize::from(base.len)) {
            assert!(row.iter().all(|&v| v == 0), "padded row modified at seed={seed}");
        }
    }

    // 3. Status dropout clears bits 5..=7 only on active rows.
    let status_cfg = AugmentConfig {
        status_dropout: 1.0,
        ..AugmentConfig::disabled()
    };
    let s_out = augment_sample(&base, &status_cfg, 7);
    for row in s_out.events.iter().take(10) {
        assert_eq!(row[31] as u32 & STATUS_FLAGS_MASK, 0);
        assert_eq!(row[31] as u32 & FLAG_HAS_QUERY, FLAG_HAS_QUERY);
    }

    // 4. Proxy header jitter shifts active events[t][17] uniformly within [0, Q8_MAX].
    let hdr_cfg = AugmentConfig {
        proxy_header_jitter: true,
        ..AugmentConfig::disabled()
    };
    let mut saw_hdr_shift = false;
    for seed in 0..64u64 {
        let h_out = augment_sample(&base, &hdr_cfg, seed);
        let delta = h_out.events[0][17] - base.events[0][17];
        if delta != 0 {
            saw_hdr_shift = true;
            assert!(matches!(delta, -128 | -64 | 64 | 128), "unexpected header delta {delta}");
        }
        for t in 0..10 {
            assert_eq!(h_out.events[t][17], h_out.events[0][17]);
            assert!((0..=Q8_MAX).contains(&h_out.events[t][17]));
        }
        for row in h_out.events.iter().take(WINDOW_LEN).skip(10) {
            assert_eq!(row[17], 0);
        }
    }
    assert!(saw_hdr_shift, "expected proxy header jitter to trigger at least once");

    // 5. Timing jitter updates events[t][0], events[t][1], and summary[1..=5] consistently,
    // including zero-mean and clamping boundaries (0 and Q8_MAX).
    let sync_timing = |s: &mut DatasetSample| {
        let mut prev_dt: i16 = 0;
        let mut dts = Vec::new();
        for t in 1..usize::from(s.len) {
            let dt = s.events[t][0];
            s.events[t][1] = (i32::from(dt) - i32::from(prev_dt))
                .clamp(i32::from(Q8_MIN), i32::from(Q8_MAX)) as i16;
            prev_dt = dt;
            dts.push(f32::from(dt) / f32::from(Q8_ONE));
        }
        let mean = dts.iter().sum::<f32>() / dts.len() as f32;
        let var = dts.iter().map(|&x| (x - mean) * (x - mean)).sum::<f32>() / dts.len() as f32;
        let std = var.sqrt();
        let min_v = dts.iter().copied().fold(f32::INFINITY, f32::min);
        let max_v = dts.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let cv = if mean > 1e-6 { (std / mean).min(10.0) } else { 0.0 };
        s.summary[1..=5].copy_from_slice(&[mean, std, cv, min_v, max_v]);
    };
    let mut edge_sample = base.clone();
    for (t, row) in edge_sample.events.iter_mut().enumerate().take(10).skip(1) {
        row[0] = if t < 5 { 0 } else { Q8_MAX };
    }
    sync_timing(&mut edge_sample);
    let timing_cfg = AugmentConfig {
        timing_jitter: true,
        ..AugmentConfig::disabled()
    };
    let mut saw_timing_shift = false;
    let mut saw_zero_mean = false;
    let mut zero_sample = base.clone();
    for row in zero_sample.events.iter_mut().take(10) {
        row[0] = 0;
        row[1] = 0;
    }
    sync_timing(&mut zero_sample);
    for seed in 0..64u64 {
        let t_out = augment_sample(&edge_sample, &timing_cfg, seed);
        assert_eq!(t_out.events[0][0], edge_sample.events[0][0]);
        assert_eq!(t_out.events[0][1], edge_sample.events[0][1]);
        let mut prev_dt: i16 = 0;
        let mut dts = Vec::new();
        for t in 1..10 {
            let dt = t_out.events[t][0];
            assert!((0..=Q8_MAX).contains(&dt));
            if dt != edge_sample.events[t][0] {
                saw_timing_shift = true;
            }
            let expected_delta = (i32::from(dt) - i32::from(prev_dt))
                .clamp(i32::from(Q8_MIN), i32::from(Q8_MAX)) as i16;
            assert_eq!(t_out.events[t][1], expected_delta, "dt_delta mismatch at t={t} seed={seed}");
            prev_dt = dt;
            dts.push(f32::from(dt) / f32::from(Q8_ONE));
        }
        let mean = dts.iter().sum::<f32>() / dts.len() as f32;
        let var = dts.iter().map(|&x| (x - mean) * (x - mean)).sum::<f32>() / dts.len() as f32;
        let std = var.sqrt();
        let min_v = dts.iter().copied().fold(f32::INFINITY, f32::min);
        let max_v = dts.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let cv = if mean > 1e-6 { (std / mean).min(10.0) } else { 0.0 };
        assert!((t_out.summary[1] - mean).abs() < 1e-5);
        assert!((t_out.summary[2] - std).abs() < 1e-5);
        assert!((t_out.summary[3] - cv).abs() < 1e-5);
        assert!((t_out.summary[4] - min_v).abs() < 1e-5);
        assert!((t_out.summary[5] - max_v).abs() < 1e-5);
        assert!(t_out.summary[1..=5].iter().all(|v| v.is_finite()));

        let z_out = augment_sample(&zero_sample, &timing_cfg, seed);
        assert!(z_out.summary[1..=5].iter().all(|v| v.is_finite()));
        if matches!(z_out, Cow::Owned(_)) && z_out.summary[1] == 0.0 {
            saw_zero_mean = true;
            assert_eq!(z_out.summary[3], 0.0);
        }
    }
    assert!(saw_timing_shift, "expected timing jitter to shift at least one clamped row");
    assert!(saw_zero_mean, "expected zero-mean timing case to occur");

    // 5b. Active len=1 keeps summary[1..=5] at 0.0 (no NaN) even when timing jitter fires.
    let mut single = base.clone();
    single.len = 1;
    let mut saw_single_owned = false;
    for seed in 0..64u64 {
        let out = augment_sample(&single, &timing_cfg, seed);
        if matches!(out, Cow::Owned(_)) {
            saw_single_owned = true;
            assert_eq!(out.summary[1..=5], [0.0; 5]);
        }
    }
    assert!(saw_single_owned, "expected timing jitter to trigger on len=1 sample");

    // 6. Shortcut dropout zeroes idx 10+12 or idx 23 independently across active rows.
    let sc_all = AugmentConfig {
        shortcut_dropout: 1.0,
        ..AugmentConfig::disabled()
    };
    let sc_out = augment_sample(&base, &sc_all, 19);
    for row in sc_out.events.iter().take(10) {
        assert_eq!(row[10], 0);
        assert_eq!(row[12], 0);
        assert_eq!(row[23], 0);
    }
    let sc_half = AugmentConfig {
        shortcut_dropout: 0.5,
        ..AugmentConfig::disabled()
    };
    let (mut saw_only_prefix, mut saw_only_enc) = (false, false);
    for seed in 0..64u64 {
        let out = augment_sample(&base, &sc_half, seed);
        let prefix_dropped = out.events[0][10] == 0 && out.events[0][12] == 0;
        let enc_dropped = out.events[0][23] == 0;
        if prefix_dropped && !enc_dropped {
            saw_only_prefix = true;
        }
        if !prefix_dropped && enc_dropped {
            saw_only_enc = true;
        }
    }
    assert!(saw_only_prefix && saw_only_enc, "shortcut features must drop independently");
}

#[test]
fn test_group_dro_domain_partition_and_worst_domain_upweighting() {
    let windows = generate_sim_windows(2026, 600);
    let mut seen = BTreeSet::new();
    for s in &windows {
        let d = sample_domain_id(s);
        assert!(d < NUM_DOMAINS, "domain {d} out of bounds");
        match s.label {
            SentinelClass::Benign => assert!(d < 6, "benign mapped to {d}"),
            SentinelClass::StealthAiAgent => assert!((6..8).contains(&d), "ai mapped to {d}"),
            SentinelClass::EvasiveScraper => assert!((8..10).contains(&d), "scraper mapped to {d}"),
            SentinelClass::SlowAttack => assert!((10..12).contains(&d), "slow mapped to {d}"),
        }
        seen.insert(d);
    }
    assert!(
        seen.len() >= 8,
        "expected >= 8 distinct cohorts, got {}: {seen:?}",
        seen.len()
    );

    // Empty domains ignored with zero NaN/Inf.
    let mut dw = DomainWeights::new();
    let zero_sums = [0.0_f64; NUM_DOMAINS];
    let zero_counts = [0_usize; NUM_DOMAINS];
    dw.update(&zero_sums, &zero_counts, 0.05);
    for d in 0..NUM_DOMAINS {
        assert_eq!(dw.weight_for(d), 1.0);
    }

    // Populated subset upweights high-loss domain above low-loss domain while leaving empty domains at 1.0.
    let mut sums = [0.0_f64; NUM_DOMAINS];
    let mut counts = [0_usize; NUM_DOMAINS];
    counts[0] = 10;
    sums[0] = 2.0; // L_0 = 0.2
    counts[3] = 5;
    sums[3] = 10.0; // L_3 = 2.0
    dw.update(&sums, &counts, 0.2);
    assert!(dw.weight_for(3) > dw.weight_for(0));
    assert_eq!(dw.weight_for(1), 1.0);
    for d in 0..NUM_DOMAINS {
        let w = dw.weight_for(d);
        assert!(w.is_finite() && (0.5..=4.0).contains(&w), "weight[{d}]={w} out of bounds");
    }

    // Extreme spread clamps strictly inside [0.5, 4.0] with zero NaN/Inf.
    let mut extreme = DomainWeights::new();
    let mut ext_sums = [1.0_f64; NUM_DOMAINS];
    let ext_counts = [10_usize; NUM_DOMAINS];
    ext_sums[11] = 10_000.0;
    extreme.update(&ext_sums, &ext_counts, 5.0);
    assert_eq!(extreme.weight_for(11), 4.0);
    for d in 0..11 {
        assert_eq!(extreme.weight_for(d), 0.5);
    }
}

#[test]
fn test_pu_trim_threshold_and_edge_cases() {
    assert_eq!(compute_benign_trim_threshold(&[], 0.02), None);
    assert_eq!(compute_benign_trim_threshold(&[1.25], 0.02), None);
    assert_eq!(compute_benign_trim_threshold(&[0.1, 0.2, 0.3], 0.0), None);
    assert_eq!(compute_benign_trim_threshold(&[0.1, 0.2, 0.3], -0.1), None);
    assert_eq!(compute_benign_trim_threshold(&[0.1, 0.2, 0.3], f32::NAN), None);
    assert_eq!(compute_benign_trim_threshold(&[f32::NAN, f32::INFINITY], 0.02), None);
    assert_eq!(compute_benign_trim_threshold(&[f32::NAN, 1.0, f32::NEG_INFINITY], 0.02), None);

    // Non-finite elements are ignored when computing quantile over remaining finite losses.
    let mixed = [f32::NAN, 0.1, 0.2, 0.3, f32::INFINITY, 9.0];
    let mixed_thr = compute_benign_trim_threshold(&mixed, 0.25).expect("mixed threshold");
    assert!(mixed_thr.is_finite());
    assert_eq!(benign_trim_multiplier(Some(9.0), Some(mixed_thr), 0.10), 0.10);
    assert_eq!(benign_trim_multiplier(Some(0.1), Some(mixed_thr), 0.10), 1.0);
    assert_eq!(benign_trim_multiplier(None, Some(mixed_thr), 0.10), 1.0);
    assert_eq!(benign_trim_multiplier(Some(9.0), None, 0.10), 1.0);
    assert_eq!(benign_trim_multiplier(Some(f32::NAN), Some(mixed_thr), 0.10), 1.0);

    // Exact 98th-percentile separation on 100 losses (98 small + 2 high outliers).
    let mut losses: Vec<f32> = (1..=98).map(|i| (i as f32) * 0.01).collect();
    losses.push(5.0);
    losses.push(9.0);
    let thr = compute_benign_trim_threshold(&losses, 0.02).expect("98th pct threshold");
    assert!((thr - 0.98).abs() < 1e-6, "expected threshold 0.98, got {thr}");
    let mut trimmed = 0usize;
    for &l in &losses {
        let m = benign_trim_multiplier(Some(l), Some(thr), 0.10);
        if l > 1.0 {
            assert_eq!(m, 0.10);
            trimmed += 1;
        } else {
            assert_eq!(m, 1.0);
        }
    }
    assert_eq!(trimmed, 2);
}

#[test]
fn test_qat_fake_quantize_matches_int8_dequant_and_handles_zero_and_nan() {
    let mut params = ModelParams::init_seeded(2026);
    // Inject a zero row into cls_head (tensor 32) and non-finite row into in_proj (tensor 0).
    let in_dim_cls = params.cls_head.in_dim;
    params.cls_head.w[..in_dim_cls].fill(0.0);
    let in_dim_proj = params.in_proj.in_dim;
    params.in_proj.w[0] = f32::NAN;
    params.in_proj.w[1] = f32::INFINITY;
    params.in_proj.w[2] = f32::NEG_INFINITY;
    params.in_proj.w[in_dim_proj..2 * in_dim_proj].fill(f32::NAN);

    let q_params = fake_quantize_params(&params);
    assert_eq!(q_params.tensor_count(), params.tensor_count());

    let quantized_specs: &[(usize, usize, usize)] = &[
        (0, params.in_proj.out_dim, params.in_proj.in_dim),
        (3, params.blocks[0].dw_b.len(), 3),
        (5, params.blocks[0].pw.out_dim, params.blocks[0].pw.in_dim),
        (8, params.blocks[1].dw_b.len(), 3),
        (10, params.blocks[1].pw.out_dim, params.blocks[1].pw.in_dim),
        (13, params.blocks[2].dw_b.len(), 3),
        (15, params.blocks[2].pw.out_dim, params.blocks[2].pw.in_dim),
        (18, params.blocks[3].dw_b.len(), 3),
        (20, params.blocks[3].pw.out_dim, params.blocks[3].pw.in_dim),
        (23, params.trunk1.out_dim, params.trunk1.in_dim),
        (26, params.trunk2.out_dim, params.trunk2.in_dim),
        (29, params.trunk3.out_dim, params.trunk3.in_dim),
        (32, params.cls_head.out_dim, params.cls_head.in_dim),
        (34, params.ae_enc.out_dim, params.ae_enc.in_dim),
        (36, params.ae_dec.out_dim, params.ae_dec.in_dim),
    ];
    for &(t_idx, out_dim, in_dim) in quantized_specs {
        let orig = params.tensor_slice(t_idx);
        let fq = q_params.tensor_slice(t_idx);
        assert_eq!(orig.len(), out_dim * in_dim);
        assert_eq!(fq.len(), orig.len());
        let mut q_row = vec![0_i8; in_dim];
        for (row_idx, (src_row, fq_row)) in orig
            .chunks_exact(in_dim)
            .zip(fq.chunks_exact(in_dim))
            .enumerate()
        {
            let scale = quantize_row_i8(src_row, &mut q_row);
            for (c_idx, (&qi, &fv)) in q_row.iter().zip(fq_row.iter()).enumerate() {
                let expected = (qi as f32) * scale;
                assert!(
                    fv.is_finite() && (fv - expected).abs() < 1e-6,
                    "tensor={t_idx} row={row_idx} col={c_idx}: fq={fv} expected={expected}"
                );
            }
        }
    }
    // Zero and all-NaN rows must produce exact finite 0.0.
    assert!(q_params.cls_head.w[..in_dim_cls].iter().all(|&v| v == 0.0 && v.is_finite()));
    assert!(q_params.in_proj.w[in_dim_proj..2 * in_dim_proj].iter().all(|&v| v == 0.0 && v.is_finite()));
    assert_eq!(q_params.in_proj.w[0], 0.0);
    assert_eq!(q_params.in_proj.w[1], 0.0);
    assert_eq!(q_params.in_proj.w[2], 0.0);

    // Biases and RMSNorm gammas (all 23 non-weight tensors) remain exact bit-identical f32.
    for t_idx in 0..params.tensor_count() {
        if ModelParams::is_decay_tensor(t_idx) {
            continue;
        }
        let orig = params.tensor_slice(t_idx);
        let fq = q_params.tensor_slice(t_idx);
        assert_eq!(orig.len(), fq.len());
        for (&a, &b) in orig.iter().zip(fq.iter()) {
            assert_eq!(a.to_bits(), b.to_bits(), "non-weight tensor {t_idx} altered by fake_quantize");
        }
    }
}

#[test]
fn test_train_model_v4_scientific_deterministic_across_threads_and_sentinel_parity() {
    let def = TrainConfig::default();
    assert_eq!(def.ae_oe_weight, 0.25);
    assert_eq!(def.ae_oe_margin, 2.0);
    assert!(def.proxy_header_jitter);
    assert!(def.timing_jitter);
    assert_eq!(def.shortcut_dropout, 0.12);
    assert_eq!(def.dro_eta, 0.05);
    assert_eq!(def.trim_fraction, 0.02);
    assert_eq!(def.trim_warmup_epochs, 2);
    assert_eq!(def.trim_floor_weight, 0.10);
    assert_eq!(def.qat_epochs, 3);

    let samples = generate_sim_windows(42, 240);
    let (train_set, val_set) = split_grouped(&samples, 0.2, 42);
    let cfg_1 = TrainConfig {
        epochs: 4,
        batch_size: 32,
        lr: 0.004,
        trim_warmup_epochs: 2,
        qat_epochs: 2,
        seed: 42,
        threads: 1,
        ..TrainConfig::default()
    };
    let cfg_4 = TrainConfig { threads: 4, ..cfg_1 };

    let (params_1, hist_1) = train_model(&train_set, &cfg_1).expect("train threads=1");
    let (params_4, hist_4) = train_model(&train_set, &cfg_4).expect("train threads=4");
    assert_eq!(hist_1.len(), 4);
    assert_eq!(hist_4.len(), 4);

    for t_idx in 0..params_1.tensor_count() {
        let a = params_1.tensor_slice(t_idx);
        let b = params_4.tensor_slice(t_idx);
        assert_eq!(a.len(), b.len());
        for (i, (&va, &vb)) in a.iter().zip(b.iter()).enumerate() {
            assert_eq!(
                va.to_bits(),
                vb.to_bits(),
                "thread determinism mismatch tensor={t_idx} idx={i}: t1={va} t4={vb}"
            );
        }
    }
    assert!(!hist_1[0].qat_active && !hist_1[1].qat_active);
    assert!(hist_1[2].qat_active && hist_1[3].qat_active);
    assert_eq!(hist_1[0].trimmed_benign, 0);
    assert_eq!(hist_1[1].trimmed_benign, 0);
    assert!(hist_1[2].trimmed_benign > 0, "expected trimmed_benign > 0 at epoch 3, got {:?}", hist_1[2]);
    assert!(
        hist_1[3].total_loss < hist_1[0].total_loss,
        "expected total_loss to drop: {:?}",
        hist_1
    );
    for (s1, s4) in hist_1.iter().zip(hist_4.iter()) {
        assert_eq!(s1.cls_loss.to_bits(), s4.cls_loss.to_bits());
        assert_eq!(s1.ae_loss.to_bits(), s4.ae_loss.to_bits());
        assert_eq!(s1.oe_loss.to_bits(), s4.oe_loss.to_bits());
        assert_eq!(s1.trimmed_benign, s4.trimmed_benign);
        assert_eq!(s1.qat_active, s4.qat_active);
        assert_eq!(s1.max_domain_weight.to_bits(), s4.max_domain_weight.to_bits());
        assert!(s1.oe_loss.is_finite() && s1.oe_loss >= 0.0);
        assert!(s1.max_domain_weight >= 1.0 && s1.max_domain_weight <= 4.0);
    }

    // Export signed .hmdl v1 and confirm exact parity inside haldir-sentinel.
    let dir = tempfile::tempdir().expect("tempdir");
    let (pk_path, sk_path) = keygen_to_dir(dir.path()).expect("keygen");
    let (quantized, metrics) = calibrate_and_quantize(&params_4, &val_set);
    let model_path = dir.path().join("sentinel-v4.hmdl");
    write_signed_hmdl(&quantized, &metrics, &sk_path, &model_path, 6, 4, 1_766_340_000)
        .expect("write signed hmdl");
    let verified = load_verified_hmdl(&model_path, &pk_path).expect("load verified hmdl");
    let model = SentinelModel::from_verified(&verified).expect("sentinel model");
    let mut scratch = ScratchBuf::new();
    for sample in val_set.iter().take(16) {
        let q_out = infer_quantized(&quantized, sample);
        let rt_out = model.infer(&sample.events, usize::from(sample.len), &sample.summary, &mut scratch);
        assert_eq!(q_out.predicted_class, usize::from(rt_out.predicted_class.as_u8()));
        assert_eq!(q_out.confidence_q16, rt_out.confidence_q16);
        assert_eq!(q_out.anomaly_mse_q16, rt_out.anomaly_mse_q16);
        for (qp, rp) in q_out.probs.iter().zip(rt_out.probs.iter()) {
            assert!((qp - rp).abs() < 1e-5, "prob mismatch qp={qp} rp={rp}");
        }
    }
}

#[test]
fn test_train_cli_accepts_v4_scientific_flags_and_ablation() {
    let bin = env!("CARGO_BIN_EXE_haldir-sentinel-train");
    let help = Command::new(bin).args(["train", "--help"]).output().expect("run --help");
    assert!(help.status.success(), "help failed: {}", String::from_utf8_lossy(&help.stderr));
    let stdout = String::from_utf8_lossy(&help.stdout);
    for flag in [
        "--ae-oe-weight",
        "--ae-oe-margin",
        "--trim-fraction",
        "--qat-epochs",
        "--dro-eta",
        "--no-augment",
    ] {
        assert!(stdout.contains(flag), "missing flag {flag} in train --help:\n{stdout}");
    }

    // Verify clap accepts every new flag and --no-augment together (fails at missing/bad --sk).
    let dir = tempfile::tempdir().expect("tempdir");
    let bad_sk = dir.path().join("bad.sk");
    fs::write(&bad_sk, [0xAAu8; 64]).expect("write bad sk");
    let missing_sim = dir.path().join("missing.hds");
    let out_model = dir.path().join("out.hmdl");
    let res = Command::new(bin)
        .args([
            "train",
            "--sim", &missing_sim.to_string_lossy(),
            "--sk", &bad_sk.to_string_lossy(),
            "--out", &out_model.to_string_lossy(),
            "--ae-oe-weight", "0.0",
            "--ae-oe-margin", "1.5",
            "--trim-fraction", "0.0",
            "--qat-epochs", "0",
            "--dro-eta", "0.0",
            "--no-augment",
        ])
        .output()
        .expect("run train with v4 flags");
    assert!(!res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(stderr.contains("invalid ML-DSA-65 key"), "unexpected stderr: {stderr}");
}

#[test]
fn test_train_model_rejects_invalid_v4_hyperparameters() {
    let samples = generate_sim_windows(7, 8);
    let valid = TrainConfig {
        epochs: 1,
        batch_size: 4,
        lr: 0.002,
        ae_oe_weight: 0.0,
        ae_oe_margin: 0.0,
        dro_eta: 0.0,
        trim_fraction: 0.0,
        trim_floor_weight: 0.0,
        shortcut_dropout: 0.0,
        qat_epochs: 0,
        threads: 1,
        ..TrainConfig::default()
    };
    let (_, hist) = train_model(&samples, &valid).expect("all-zero ablation flags must pass");
    assert_eq!(hist.len(), 1);

    let invalid_cases: Vec<(&str, TrainConfig)> = vec![
        ("ae_oe_weight negative", TrainConfig { ae_oe_weight: -0.01, ..valid }),
        ("ae_oe_weight nan", TrainConfig { ae_oe_weight: f32::NAN, ..valid }),
        ("ae_oe_weight inf", TrainConfig { ae_oe_weight: f32::INFINITY, ..valid }),
        ("ae_oe_weight neg_inf", TrainConfig { ae_oe_weight: f32::NEG_INFINITY, ..valid }),
        ("ae_oe_margin negative", TrainConfig { ae_oe_margin: -0.01, ..valid }),
        ("ae_oe_margin nan", TrainConfig { ae_oe_margin: f32::NAN, ..valid }),
        ("ae_oe_margin inf", TrainConfig { ae_oe_margin: f32::INFINITY, ..valid }),
        ("dro_eta negative", TrainConfig { dro_eta: -0.01, ..valid }),
        ("dro_eta nan", TrainConfig { dro_eta: f32::NAN, ..valid }),
        ("dro_eta inf", TrainConfig { dro_eta: f32::INFINITY, ..valid }),
        ("trim_fraction negative", TrainConfig { trim_fraction: -0.01, ..valid }),
        ("trim_fraction gt_half", TrainConfig { trim_fraction: 0.51, ..valid }),
        ("trim_fraction nan", TrainConfig { trim_fraction: f32::NAN, ..valid }),
        ("trim_fraction inf", TrainConfig { trim_fraction: f32::INFINITY, ..valid }),
        ("trim_floor_weight negative", TrainConfig { trim_floor_weight: -0.01, ..valid }),
        ("trim_floor_weight gt_one", TrainConfig { trim_floor_weight: 1.01, ..valid }),
        ("trim_floor_weight nan", TrainConfig { trim_floor_weight: f32::NAN, ..valid }),
        ("trim_floor_weight inf", TrainConfig { trim_floor_weight: f32::INFINITY, ..valid }),
        ("shortcut_dropout negative", TrainConfig { shortcut_dropout: -0.01, ..valid }),
        ("shortcut_dropout gt_one", TrainConfig { shortcut_dropout: 1.01, ..valid }),
        ("shortcut_dropout nan", TrainConfig { shortcut_dropout: f32::NAN, ..valid }),
        ("shortcut_dropout inf", TrainConfig { shortcut_dropout: f32::INFINITY, ..valid }),
    ];

    for (name, bad_cfg) in invalid_cases {
        match train_model(&samples, &bad_cfg) {
            Err(err) => {
                let msg = err.to_string();
                assert!(
                    msg.contains("invalid training argument"),
                    "{name}: expected invalid training argument error, got: {msg}"
                );
            }
            Ok(_) => panic!("{name} must fail"),
        }
    }
}

#[test]
fn test_train_cli_rejects_invalid_v4_flags_before_reading_sim() {
    let bin = env!("CARGO_BIN_EXE_haldir-sentinel-train");
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_sim = dir.path().join("does-not-exist.hds");
    let missing_sk = dir.path().join("does-not-exist.sk");
    let out_model = dir.path().join("out.hmdl");

    let cases: &[(&[&str], &str)] = &[
        (&["--trim-fraction", "1.5"], "trim_fraction"),
        (&["--ae-oe-weight=-0.25"], "ae_oe_weight"),
        (&["--dro-eta=-0.05"], "dro_eta"),
        (&["--ae-oe-margin=-0.1"], "ae_oe_margin"),
    ];
    for &(extra, expected_field) in cases {
        let mut cmd = Command::new(bin);
        cmd.args([
            "train",
            "--sim", &missing_sim.to_string_lossy(),
            "--sk", &missing_sk.to_string_lossy(),
            "--out", &out_model.to_string_lossy(),
        ]);
        cmd.args(extra);
        let res = cmd.output().expect("run train with invalid flag");
        assert!(!res.status.success(), "expected failure for {extra:?}");
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains("invalid training argument") && stderr.contains(expected_field),
            "for {extra:?}, expected invalid training argument mentioning {expected_field}, got: {stderr}"
        );
    }
}

#[test]
fn test_pu_trim_isolates_injected_mislabeled_attacks_in_benign() {
    let all_samples = generate_sim_windows(2026, 520);
    let (grouped_train, val_set) = split_grouped(&all_samples, 0.2, 2026);
    let mut clean_benign: Vec<DatasetSample> = grouped_train
        .iter()
        .filter(|s| s.label == SentinelClass::Benign)
        .cloned()
        .collect();
    let attacks: Vec<DatasetSample> = grouped_train
        .iter()
        .filter(|s| s.label != SentinelClass::Benign)
        .cloned()
        .collect();
    assert!(clean_benign.len() >= 100 && attacks.len() >= 102);
    clean_benign.truncate(100);
    let attack_pool: Vec<DatasetSample> = attacks[100..].to_vec();
    let mut train_set: Vec<DatasetSample> = clean_benign;
    train_set.extend(attacks.into_iter().take(100));

    // Replace exactly 2% (2 of 100) of benign training windows with real attack windows mislabeled as Benign.
    let benign_indices: Vec<usize> = (0..100).collect();
    let mut injected_indices = BTreeSet::new();
    for (k, &target_idx) in [0usize, 50usize].iter().enumerate() {
        let mut mislabeled = attack_pool[k].clone();
        mislabeled.session_group_hash = train_set[target_idx].session_group_hash;
        mislabeled.label = SentinelClass::Benign;
        train_set[target_idx] = mislabeled;
        injected_indices.insert(target_idx);
    }

    let base_cfg = TrainConfig {
        epochs: 5,
        batch_size: 32,
        lr: 0.002,
        dropout: 0.0,
        status_dropout: 0.0,
        proxy_header_jitter: false,
        timing_jitter: false,
        shortcut_dropout: 0.0,
        dro_eta: 0.0,
        trim_warmup_epochs: 2,
        trim_floor_weight: 0.10,
        qat_epochs: 0,
        seed: 2026,
        threads: 0,
        ..TrainConfig::default()
    };
    let cfg_trim = TrainConfig { trim_fraction: 0.02, ..base_cfg };
    let cfg_untrim = TrainConfig { trim_fraction: 0.0, ..base_cfg };

    let (params_trim, hist_trim) = train_model(&train_set, &cfg_trim).expect("train with PU trim");
    let (params_untrim, hist_untrim) = train_model(&train_set, &cfg_untrim).expect("train untrimmed");

    assert_eq!(hist_trim[0].trimmed_benign, 0);
    assert_eq!(hist_trim[1].trimmed_benign, 0);
    assert!(
        hist_trim[2..].iter().all(|e| e.trimmed_benign > 0),
        "expected trimmed_benign > 0 after warmup: {hist_trim:?}"
    );
    assert!(hist_untrim.iter().all(|e| e.trimmed_benign == 0));

    // Evaluate per-sample benign loss on train_set using forward_sample_loss_with_ae.
    let ae_cfg = AeLossConfig::benign_only(cfg_trim.ae_loss_weight);
    let mut benign_losses = Vec::with_capacity(benign_indices.len());
    let mut clean_losses = Vec::new();
    let mut injected_losses = Vec::new();
    for &idx in &benign_indices {
        let loss = forward_sample_loss_with_ae(
            &params_trim,
            &train_set[idx],
            1.0,
            ae_cfg,
            cfg_trim.label_smoothing,
        ) as f32;
        assert!(loss.is_finite());
        benign_losses.push((idx, loss));
        if injected_indices.contains(&idx) {
            injected_losses.push(loss);
        } else {
            clean_losses.push(loss);
        }
    }
    let all_loss_vals: Vec<f32> = benign_losses.iter().map(|&(_, l)| l).collect();
    let thr = compute_benign_trim_threshold(&all_loss_vals, cfg_trim.trim_fraction)
        .expect("trim threshold");
    let injected_trimmed = benign_losses
        .iter()
        .filter(|&&(idx, l)| injected_indices.contains(&idx) && l > thr)
        .count();
    let clean_trimmed = benign_losses
        .iter()
        .filter(|&&(idx, l)| !injected_indices.contains(&idx) && l > thr)
        .count();
    let injected_mean = injected_losses.iter().sum::<f32>() / (injected_losses.len() as f32);
    let clean_mean = clean_losses.iter().sum::<f32>() / (clean_losses.len() as f32);
    let injected_trim_rate = (injected_trimmed as f32) / (injected_indices.len() as f32);
    let clean_trim_rate = (clean_trimmed as f32) / (clean_losses.len() as f32);

    let val_benign_mse = |p: &ModelParams| -> f32 {
        let mses: Vec<f32> = val_set
            .iter()
            .filter(|s| s.label == SentinelClass::Benign)
            .map(|s| {
                let c = forward_sample(p, s, 0.0, 0);
                sample_mse(&c.ae_pred, &c.ae_target)
            })
            .collect();
        mses.iter().sum::<f32>() / (mses.len() as f32)
    };
    let trim_val_mse = val_benign_mse(&params_trim);
    let untrim_val_mse = val_benign_mse(&params_untrim);

    eprintln!(
        "PU-trim 2% contamination: benign=100 injected=2 thr={thr:.4} clean_mean={clean_mean:.4} injected_mean={injected_mean:.4} injected_trimmed={injected_trimmed}/2 ({:.1}%) clean_trimmed={clean_trimmed}/98 ({:.1}%) val_mse_trim={trim_val_mse:.4} val_mse_untrim={untrim_val_mse:.4}",
        injected_trim_rate * 100.0,
        clean_trim_rate * 100.0,
    );

    assert!(
        injected_mean > clean_mean,
        "expected injected mean loss ({injected_mean}) > clean mean loss ({clean_mean})"
    );
    assert!(
        injected_trim_rate >= 0.50 && injected_trim_rate > clean_trim_rate,
        "expected >= 50% injected attacks trimmed and > clean rate, got injected={injected_trimmed}/2 ({:.1}%) clean={clean_trimmed}/98 ({:.1}%)",
        injected_trim_rate * 100.0,
        clean_trim_rate * 100.0
    );
    assert!(
        clean_trim_rate <= 0.05,
        "expected <= 5% clean benign trimmed, got {clean_trimmed}/98 ({:.1}%)",
        clean_trim_rate * 100.0
    );
    assert!(trim_val_mse.is_finite() && untrim_val_mse.is_finite() && trim_val_mse < 5.0);
}
