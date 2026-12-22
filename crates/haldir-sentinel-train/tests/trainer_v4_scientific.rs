use std::borrow::Cow;
use std::collections::BTreeSet;

use haldir_sentinel_proto::arch::{AE_TARGET_DIM, EVENT_FEATURES, SUMMARY_FEATURES, WINDOW_LEN};
use haldir_sentinel_proto::features::{
    FLAG_HAS_QUERY, FLAG_STATUS_404, FLAG_STATUS_4XX, FLAG_STATUS_AUTH_ERR, Q8_MAX, Q8_MIN, Q8_ONE,
    STATUS_FLAGS_MASK,
};
use haldir_sentinel_proto::wire::SentinelClass;
use haldir_sentinel_train::augment::{
    AugmentConfig, DomainWeights, NUM_DOMAINS, augment_sample, sample_domain_id,
};
use haldir_sentinel_train::dataset::DatasetSample;
use haldir_sentinel_train::nn_bwd::{AeLossConfig, backward_sample, backward_sample_with_ae};
use haldir_sentinel_train::nn_fwd::{
    forward_sample, forward_sample_loss, forward_sample_loss_with_ae,
};
use haldir_sentinel_train::nn_params::ModelParams;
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
    for t in 0..10 {
        assert_eq!(s_out.events[t][31] as u32 & STATUS_FLAGS_MASK, 0);
        assert_eq!(s_out.events[t][31] as u32 & FLAG_HAS_QUERY, FLAG_HAS_QUERY);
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
        for t in 10..WINDOW_LEN {
            assert_eq!(h_out.events[t][17], 0);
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
    for t in 1..10 {
        edge_sample.events[t][0] = if t < 5 { 0 } else { Q8_MAX };
    }
    sync_timing(&mut edge_sample);
    let timing_cfg = AugmentConfig {
        timing_jitter: true,
        ..AugmentConfig::disabled()
    };
    let mut saw_timing_shift = false;
    let mut saw_zero_mean = false;
    let mut zero_sample = base.clone();
    for t in 0..10 {
        zero_sample.events[t][0] = 0;
        zero_sample.events[t][1] = 0;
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
    for t in 0..10 {
        assert_eq!(sc_out.events[t][10], 0);
        assert_eq!(sc_out.events[t][12], 0);
        assert_eq!(sc_out.events[t][23], 0);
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
