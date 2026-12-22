//! Exact `f32` forward pass matching `haldir-sentinel/src/model.rs` layer-for-layer.

use haldir_sentinel_proto::arch::{
    AE_LATENT_DIM, AE_TARGET_DIM, CONV_CHANNELS, CONV_DILATIONS, EVENT_FEATURES, NUM_CLASSES,
    POOLED_DIM, SUMMARY_FEATURES, TRUNK1_DIM, TRUNK2_DIM, TRUNK3_DIM, WINDOW_LEN,
};
use haldir_sentinel_proto::wire::SentinelClass;

use crate::dataset::DatasetSample;
use crate::nn_bwd::AeLossConfig;
use crate::nn_fwd_layers::{
    apply_silu_dropout, dw_conv_fwd, linear_fwd, relu6, rmsnorm_fwd, silu, softmax4_f32,
};
use crate::nn_params::ModelParams;

const Q8_INV_SCALE: f32 = 1.0 / 256.0;

#[derive(Debug, Clone, Default)]
pub struct BlockCache {
    pub x_in: Vec<f32>,
    pub dw_out: Vec<f32>,
    pub res_sum: Vec<f32>,
    pub norm_out: Vec<f32>,
    pub inv_rms: Vec<f32>,
}

/// Saved intermediate activations required for exact analytic backpropagation.
#[derive(Debug, Clone)]
pub struct ForwardCache {
    pub active: usize,
    pub events_f32: Vec<f32>,
    pub ae_target: [f32; AE_TARGET_DIM],
    pub in_lin: Vec<f32>,
    pub in_norm: Vec<f32>,
    pub in_inv_rms: Vec<f32>,
    pub blocks: [BlockCache; 4],
    pub seq_final: Vec<f32>,
    pub max_idx: [usize; CONV_CHANNELS],
    pub pooled: Vec<f32>,
    pub t1_lin: Vec<f32>,
    pub t1_norm: Vec<f32>,
    pub t1_inv_rms: Vec<f32>,
    pub t1_mask: Vec<f32>,
    pub h1: Vec<f32>,
    pub t2_sum: Vec<f32>,
    pub t2_norm: Vec<f32>,
    pub t2_inv_rms: Vec<f32>,
    pub t2_mask: Vec<f32>,
    pub h2: Vec<f32>,
    pub t3_lin: Vec<f32>,
    pub t3_norm: Vec<f32>,
    pub t3_inv_rms: Vec<f32>,
    pub t3_mask: Vec<f32>,
    pub h3: Vec<f32>,
    pub logits: [f32; NUM_CLASSES],
    pub probs: [f32; NUM_CLASSES],
    pub ae_pre: Vec<f32>,
    pub ae_lat: Vec<f32>,
    pub ae_pred: [f32; AE_TARGET_DIM],
}

/// Runs the exact `f32` forward pass for one sample, saving activations for `backward_sample`.
pub fn forward_sample(
    params: &ModelParams,
    sample: &DatasetSample,
    dropout_rate: f32,
    dropout_seed: u64,
) -> ForwardCache {
    let active = usize::from(sample.len).clamp(1, WINDOW_LEN);
    let active_c = active * CONV_CHANNELS;
    let mut rng_state = dropout_seed;

    let mut events_f32 = vec![0.0_f32; active * EVENT_FEATURES];
    let mut ae_target = [0.0_f32; AE_TARGET_DIM];
    for t in 0..active {
        for j in 0..EVENT_FEATURES {
            let v = f32::from(sample.events[t][j]) * Q8_INV_SCALE;
            events_f32[t * EVENT_FEATURES + j] = v;
            ae_target[j] += v;
        }
    }
    let inv_active = 1.0_f32 / (active as f32);
    for slot in &mut ae_target[..EVENT_FEATURES] {
        *slot *= inv_active;
    }
    for (dst, &s) in ae_target[EVENT_FEATURES..]
        .iter_mut()
        .zip(sample.summary[..SUMMARY_FEATURES].iter())
    {
        *dst = if s.is_finite() { s } else { 0.0 };
    }

    // 1. in_proj + RMSNorm + ReLU6.
    let mut in_lin = vec![0.0_f32; active_c];
    let mut in_norm = vec![0.0_f32; active_c];
    let mut in_inv_rms = vec![0.0_f32; active];
    let mut seq = vec![0.0_f32; active_c];
    for t in 0..active {
        let ev = &events_f32[t * EVENT_FEATURES..(t + 1) * EVENT_FEATURES];
        let r = t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS;
        linear_fwd(&params.in_proj, ev, &mut in_lin[r.clone()]);
        in_inv_rms[t] =
            rmsnorm_fwd(&in_lin[r.clone()], &params.in_proj_norm, &mut in_norm[r.clone()]);
        for (dst, &nv) in seq[r.clone()].iter_mut().zip(in_norm[r].iter()) {
            *dst = relu6(nv);
        }
    }

    // 2. Four causal depthwise-separable dilated Conv1D residual blocks.
    let mut blocks: [BlockCache; 4] = std::array::from_fn(|_| BlockCache::default());
    let mut pw_row = vec![0.0_f32; CONV_CHANNELS];
    for ((blk, &dilation), cache_slot) in params
        .blocks
        .iter()
        .zip(CONV_DILATIONS.iter())
        .zip(blocks.iter_mut())
    {
        let x_in = seq.clone();
        let mut dw_out = vec![0.0_f32; active_c];
        dw_conv_fwd(&blk.dw_w, &blk.dw_b, &x_in, active, dilation, &mut dw_out);
        let mut res_sum = vec![0.0_f32; active_c];
        let mut norm_out = vec![0.0_f32; active_c];
        let mut inv_rms = vec![0.0_f32; active];
        for (t, inv_slot) in inv_rms.iter_mut().enumerate().take(active) {
            let r = t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS;
            linear_fwd(&blk.pw, &dw_out[r.clone()], &mut pw_row);
            for ((dst, &xi), &pv) in res_sum[r.clone()]
                .iter_mut()
                .zip(x_in[r.clone()].iter())
                .zip(pw_row.iter())
            {
                *dst = xi + pv;
            }
            *inv_slot = rmsnorm_fwd(&res_sum[r.clone()], &blk.norm, &mut norm_out[r.clone()]);
            for (dst, &nv) in seq[r.clone()].iter_mut().zip(norm_out[r].iter()) {
                *dst = relu6(nv);
            }
        }
        *cache_slot = BlockCache {
            x_in,
            dw_out,
            res_sum,
            norm_out,
            inv_rms,
        };
    }

    // 3. Temporal pooling: [mean(128), max(128), last(128), summary(16)] -> 400.
    let mut pooled = vec![0.0_f32; POOLED_DIM];
    let mut max_idx = [0usize; CONV_CHANNELS];
    pooled[CONV_CHANNELS..2 * CONV_CHANNELS].copy_from_slice(&seq[..CONV_CHANNELS]);
    for t in 0..active {
        let row = &seq[t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS];
        for c in 0..CONV_CHANNELS {
            let v = row[c];
            pooled[c] += v;
            if v > pooled[CONV_CHANNELS + c] {
                pooled[CONV_CHANNELS + c] = v;
                max_idx[c] = t;
            }
        }
    }
    for slot in &mut pooled[..CONV_CHANNELS] {
        *slot *= inv_active;
    }
    let last_off = (active - 1) * CONV_CHANNELS;
    pooled[2 * CONV_CHANNELS..3 * CONV_CHANNELS]
        .copy_from_slice(&seq[last_off..last_off + CONV_CHANNELS]);
    pooled[3 * CONV_CHANNELS..].copy_from_slice(&ae_target[EVENT_FEATURES..]);

    // 4-6. Residual MLP trunk.
    let mut t1_lin = vec![0.0_f32; TRUNK1_DIM];
    let mut t1_norm = vec![0.0_f32; TRUNK1_DIM];
    let mut t1_mask = vec![0.0_f32; TRUNK1_DIM];
    let mut h1 = vec![0.0_f32; TRUNK1_DIM];
    linear_fwd(&params.trunk1, &pooled, &mut t1_lin);
    let t1_inv_rms = vec![rmsnorm_fwd(&t1_lin, &params.trunk1_norm, &mut t1_norm)];
    apply_silu_dropout(&t1_norm, &mut h1, &mut t1_mask, dropout_rate, &mut rng_state);

    let mut t2_sum = vec![0.0_f32; TRUNK2_DIM];
    let mut t2_norm = vec![0.0_f32; TRUNK2_DIM];
    let mut t2_mask = vec![0.0_f32; TRUNK2_DIM];
    let mut h2 = vec![0.0_f32; TRUNK2_DIM];
    linear_fwd(&params.trunk2, &h1, &mut t2_sum);
    for (d, &r) in t2_sum.iter_mut().zip(h1.iter()) {
        *d += r;
    }
    let t2_inv_rms = vec![rmsnorm_fwd(&t2_sum, &params.trunk2_norm, &mut t2_norm)];
    apply_silu_dropout(&t2_norm, &mut h2, &mut t2_mask, dropout_rate, &mut rng_state);

    let mut t3_lin = vec![0.0_f32; TRUNK3_DIM];
    let mut t3_norm = vec![0.0_f32; TRUNK3_DIM];
    let mut t3_mask = vec![0.0_f32; TRUNK3_DIM];
    let mut h3 = vec![0.0_f32; TRUNK3_DIM];
    linear_fwd(&params.trunk3, &h2, &mut t3_lin);
    let t3_inv_rms = vec![rmsnorm_fwd(&t3_lin, &params.trunk3_norm, &mut t3_norm)];
    apply_silu_dropout(&t3_norm, &mut h3, &mut t3_mask, dropout_rate, &mut rng_state);

    // 7-8. Classifier head + Anomaly AE head.
    let mut logits = [0.0_f32; NUM_CLASSES];
    linear_fwd(&params.cls_head, &h3, &mut logits);
    let probs = softmax4_f32(logits);

    let mut ae_pre = vec![0.0_f32; AE_LATENT_DIM];
    let mut ae_lat = vec![0.0_f32; AE_LATENT_DIM];
    let mut ae_pred = [0.0_f32; AE_TARGET_DIM];
    linear_fwd(&params.ae_enc, &h3, &mut ae_pre);
    for (d, &z) in ae_lat.iter_mut().zip(ae_pre.iter()) {
        *d = silu(z);
    }
    linear_fwd(&params.ae_dec, &ae_lat, &mut ae_pred);

    ForwardCache {
        active, events_f32, ae_target, in_lin, in_norm, in_inv_rms, blocks,
        seq_final: seq, max_idx, pooled, t1_lin, t1_norm, t1_inv_rms, t1_mask, h1,
        t2_sum, t2_norm, t2_inv_rms, t2_mask, h2, t3_lin, t3_norm, t3_inv_rms, t3_mask, h3,
        logits, probs, ae_pre, ae_lat, ae_pred,
    }
}

fn ae_mse_f64(pred: &[f32; AE_TARGET_DIM], target: &[f32; AE_TARGET_DIM]) -> f64 {
    pred.iter()
        .zip(target.iter())
        .map(|(&p, &t)| (f64::from(p) - f64::from(t)).powi(2))
        .sum::<f64>()
        / (AE_TARGET_DIM as f64)
}

/// Computes exact `f64` scalar loss (class-balanced smoothed CE + benign-only MSE) with dropout disabled.
pub fn forward_sample_loss(
    params: &ModelParams,
    sample: &DatasetSample,
    class_weight: f32,
    ae_weight: f32,
    label_smoothing: f32,
) -> f64 {
    forward_sample_loss_with_ae(
        params,
        sample,
        class_weight,
        AeLossConfig::benign_only(ae_weight),
        label_smoothing,
    )
}

/// Computes exact `f64` scalar loss (class-balanced smoothed CE + benign MSE / attack OE hinge)
/// with dropout disabled.
pub fn forward_sample_loss_with_ae(
    params: &ModelParams,
    sample: &DatasetSample,
    class_weight: f32,
    ae_cfg: AeLossConfig,
    label_smoothing: f32,
) -> f64 {
    let cache = forward_sample(params, sample, 0.0, 0);
    let label = usize::from(sample.label.as_u8());
    let max_l = cache
        .logits
        .iter()
        .map(|&v| f64::from(v))
        .fold(f64::NEG_INFINITY, f64::max);
    let log_sum_exp = cache
        .logits
        .iter()
        .map(|&v| (f64::from(v) - max_l).exp())
        .sum::<f64>()
        .ln();
    let eps = f64::from(label_smoothing.clamp(0.0, 0.2));
    let off = eps / ((NUM_CLASSES - 1) as f64);
    let mut ce = 0.0_f64;
    for (k, &logit) in cache.logits.iter().enumerate().take(NUM_CLASSES) {
        let target = if k == label { 1.0 - eps } else { off };
        ce -= target * (f64::from(logit) - max_l - log_sum_exp);
    }
    let cls_loss = f64::from(class_weight) * ce;
    let is_benign = sample.label == SentinelClass::Benign;
    let ae_loss = if is_benign && ae_cfg.ae_weight > 0.0 {
        f64::from(ae_cfg.ae_weight) * ae_mse_f64(&cache.ae_pred, &cache.ae_target)
    } else if !is_benign && ae_cfg.oe_weight > 0.0 && ae_cfg.oe_margin > 0.0 {
        let mse = ae_mse_f64(&cache.ae_pred, &cache.ae_target);
        let margin = f64::from(ae_cfg.oe_margin);
        if mse < margin {
            f64::from(ae_cfg.oe_weight) * (margin - mse)
        } else {
            0.0
        }
    } else {
        0.0
    };
    cls_loss + ae_loss
}
