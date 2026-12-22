use haldir_sentinel_proto::arch::{AE_TARGET_DIM, EVENT_FEATURES, SUMMARY_FEATURES, WINDOW_LEN};
use haldir_sentinel_proto::wire::SentinelClass;
use haldir_sentinel_train::dataset::DatasetSample;
use haldir_sentinel_train::nn_bwd::{AeLossConfig, backward_sample, backward_sample_with_ae};
use haldir_sentinel_train::nn_fwd::{
    forward_sample, forward_sample_loss, forward_sample_loss_with_ae,
};
use haldir_sentinel_train::nn_params::ModelParams;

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
