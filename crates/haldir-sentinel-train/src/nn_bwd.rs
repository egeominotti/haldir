//! Exact analytic backpropagation for `DualHeadDilatedConvMlpV1`.

use haldir_sentinel_proto::arch::{
    AE_LATENT_DIM, AE_TARGET_DIM, CONV_CHANNELS, CONV_DILATIONS, EVENT_FEATURES, NUM_CLASSES,
    POOLED_DIM, TRUNK1_DIM, TRUNK2_DIM, TRUNK3_DIM,
};
use haldir_sentinel_proto::wire::SentinelClass;

use crate::dataset::DatasetSample;
use crate::nn_bwd_layers::{
    dw_conv_bwd_acc, linear_bwd_acc, relu6_bwd_inplace, rmsnorm_bwd, silu_bwd_inplace,
};
use crate::nn_fwd::ForwardCache;
use crate::nn_params::ModelParams;

/// Weights and hinge margin for the Autoencoder reconstruction and Outlier Exposure heads.
#[derive(Debug, Clone, Copy)]
pub struct AeLossConfig {
    pub ae_weight: f32,
    pub oe_weight: f32,
    pub oe_margin: f32,
}

impl AeLossConfig {
    /// Configures benign-only MSE reconstruction loss with Outlier Exposure disabled.
    pub const fn benign_only(ae_weight: f32) -> Self {
        Self {
            ae_weight,
            oe_weight: 0.0,
            oe_margin: 0.0,
        }
    }
}

/// Accumulates exact analytic parameter gradients into `grads` and returns `(cls_loss, ae_loss)`.
pub fn backward_sample(
    params: &ModelParams,
    sample: &DatasetSample,
    cache: &ForwardCache,
    class_weight: f32,
    ae_weight: f32,
    label_smoothing: f32,
    grads: &mut ModelParams,
) -> (f32, f32) {
    backward_sample_with_ae(
        params,
        sample,
        cache,
        class_weight,
        AeLossConfig::benign_only(ae_weight),
        label_smoothing,
        grads,
    )
}

/// Accumulates exact analytic parameter gradients into `grads` with benign MSE and optional
/// attack Outlier Exposure hinge loss, returning `(cls_loss, ae_loss)`.
pub fn backward_sample_with_ae(
    params: &ModelParams,
    sample: &DatasetSample,
    cache: &ForwardCache,
    class_weight: f32,
    ae_cfg: AeLossConfig,
    label_smoothing: f32,
    grads: &mut ModelParams,
) -> (f32, f32) {
    let label = usize::from(sample.label.as_u8());
    let eps = label_smoothing.clamp(0.0, 0.2);
    let off = eps / ((NUM_CLASSES - 1) as f32);
    let mut cls_loss = 0.0_f32;
    let mut d_logits = [0.0_f32; NUM_CLASSES];
    for (k, d_slot) in d_logits.iter_mut().enumerate().take(NUM_CLASSES) {
        let target = if k == label { 1.0_f32 - eps } else { off };
        cls_loss -= class_weight * target * cache.probs[k].max(1e-12).ln();
        *d_slot = class_weight * (cache.probs[k] - target);
    }

    // Head 1: cls_head -> d_h3.
    let mut d_h3 = vec![0.0_f32; TRUNK3_DIM];
    linear_bwd_acc(&params.cls_head, &cache.h3, &d_logits, &mut grads.cls_head, &mut d_h3);

    // Head 2: benign MSE reconstruction or attack Outlier Exposure hinge -> accumulates into d_h3.
    let mut ae_loss = 0.0_f32;
    let is_benign = sample.label == SentinelClass::Benign;
    let oe_active = !is_benign && ae_cfg.oe_weight > 0.0 && ae_cfg.oe_margin > 0.0;
    if (is_benign && ae_cfg.ae_weight > 0.0) || oe_active {
        let mse_sum: f32 = cache
            .ae_pred
            .iter()
            .zip(cache.ae_target.iter())
            .map(|(&p, &t)| (p - t) * (p - t))
            .sum();
        let mse = mse_sum / (AE_TARGET_DIM as f32);
        let active_term = if is_benign {
            Some((ae_cfg.ae_weight * mse, ae_cfg.ae_weight))
        } else if mse < ae_cfg.oe_margin {
            Some((ae_cfg.oe_weight * (ae_cfg.oe_margin - mse), -ae_cfg.oe_weight))
        } else {
            None
        };
        if let Some((loss, grad_scale)) = active_term {
            ae_loss = loss;
            let mut d_ae_pred = [0.0_f32; AE_TARGET_DIM];
            let coeff = grad_scale * (2.0_f32 / (AE_TARGET_DIM as f32));
            for (d_slot, (&p, &t)) in d_ae_pred
                .iter_mut()
                .zip(cache.ae_pred.iter().zip(cache.ae_target.iter()))
            {
                *d_slot = coeff * (p - t);
            }
            let mut d_ae_lat = vec![0.0_f32; AE_LATENT_DIM];
            linear_bwd_acc(&params.ae_dec, &cache.ae_lat, &d_ae_pred, &mut grads.ae_dec, &mut d_ae_lat);
            silu_bwd_inplace(&cache.ae_pre, &mut d_ae_lat);
            linear_bwd_acc(&params.ae_enc, &cache.h3, &d_ae_lat, &mut grads.ae_enc, &mut d_h3);
        }
    }

    // Trunk 3: dropout -> SiLU -> RMSNorm -> Linear(1024 -> 512).
    for (d, &m) in d_h3.iter_mut().zip(cache.t3_mask.iter()) {
        *d *= m;
    }
    silu_bwd_inplace(&cache.t3_norm, &mut d_h3);
    let mut d_t3_lin = vec![0.0_f32; TRUNK3_DIM];
    rmsnorm_bwd(
        &cache.t3_lin,
        &params.trunk3_norm,
        cache.t3_inv_rms[0],
        &d_h3,
        &mut grads.trunk3_norm,
        &mut d_t3_lin,
    );
    let mut d_h2 = vec![0.0_f32; TRUNK2_DIM];
    linear_bwd_acc(&params.trunk3, &cache.h2, &d_t3_lin, &mut grads.trunk3, &mut d_h2);

    // Trunk 2 (residual): dropout -> SiLU -> RMSNorm -> (+ h1) -> Linear(1024 -> 1024).
    for (d, &m) in d_h2.iter_mut().zip(cache.t2_mask.iter()) {
        *d *= m;
    }
    silu_bwd_inplace(&cache.t2_norm, &mut d_h2);
    let mut d_t2_sum = vec![0.0_f32; TRUNK2_DIM];
    rmsnorm_bwd(
        &cache.t2_sum,
        &params.trunk2_norm,
        cache.t2_inv_rms[0],
        &d_h2,
        &mut grads.trunk2_norm,
        &mut d_t2_sum,
    );
    let mut d_h1 = d_t2_sum.clone();
    linear_bwd_acc(&params.trunk2, &cache.h1, &d_t2_sum, &mut grads.trunk2, &mut d_h1);

    // Trunk 1: dropout -> SiLU -> RMSNorm -> Linear(400 -> 1024).
    for (d, &m) in d_h1.iter_mut().zip(cache.t1_mask.iter()) {
        *d *= m;
    }
    silu_bwd_inplace(&cache.t1_norm, &mut d_h1);
    let mut d_t1_lin = vec![0.0_f32; TRUNK1_DIM];
    rmsnorm_bwd(
        &cache.t1_lin,
        &params.trunk1_norm,
        cache.t1_inv_rms[0],
        &d_h1,
        &mut grads.trunk1_norm,
        &mut d_t1_lin,
    );
    let mut d_pooled = vec![0.0_f32; POOLED_DIM];
    linear_bwd_acc(&params.trunk1, &cache.pooled, &d_t1_lin, &mut grads.trunk1, &mut d_pooled);

    // Temporal pooling backward: [mean(128), max(128), last(128), summary(16)].
    let active = cache.active;
    let active_c = active * CONV_CHANNELS;
    let inv_active = 1.0_f32 / (active as f32);
    let mut d_seq = vec![0.0_f32; active_c];
    for t in 0..active {
        let row = &mut d_seq[t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS];
        for c in 0..CONV_CHANNELS {
            row[c] += d_pooled[c] * inv_active;
        }
    }
    for c in 0..CONV_CHANNELS {
        d_seq[cache.max_idx[c] * CONV_CHANNELS + c] += d_pooled[CONV_CHANNELS + c];
    }
    let last_off = (active - 1) * CONV_CHANNELS;
    for c in 0..CONV_CHANNELS {
        d_seq[last_off + c] += d_pooled[2 * CONV_CHANNELS + c];
    }

    // 4 causal dilated Conv1D residual blocks in reverse order.
    let mut d_res = vec![0.0_f32; CONV_CHANNELS];
    let mut d_dw_out = vec![0.0_f32; active_c];
    let mut d_x = vec![0.0_f32; active_c];
    for b in (0..4).rev() {
        let blk = &params.blocks[b];
        let gblk = &mut grads.blocks[b];
        let bc = &cache.blocks[b];
        d_dw_out.fill(0.0);
        d_x.fill(0.0);
        for t in 0..active {
            let r = t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS;
            relu6_bwd_inplace(&bc.norm_out[r.clone()], &mut d_seq[r.clone()]);
            rmsnorm_bwd(
                &bc.res_sum[r.clone()],
                &blk.norm,
                bc.inv_rms[t],
                &d_seq[r.clone()],
                &mut gblk.norm,
                &mut d_res,
            );
            d_x[r.clone()].copy_from_slice(&d_res);
            linear_bwd_acc(&blk.pw, &bc.dw_out[r.clone()], &d_res, &mut gblk.pw, &mut d_dw_out[r]);
        }
        dw_conv_bwd_acc(
            &blk.dw_w,
            &bc.x_in,
            &d_dw_out,
            active,
            CONV_DILATIONS[b],
            &mut gblk.dw_w,
            &mut gblk.dw_b,
            &mut d_x,
        );
        std::mem::swap(&mut d_seq, &mut d_x);
    }

    // Input projection backward.
    let mut d_in_lin = vec![0.0_f32; CONV_CHANNELS];
    let mut d_ev = [0.0_f32; EVENT_FEATURES];
    for t in 0..active {
        let r = t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS;
        relu6_bwd_inplace(&cache.in_norm[r.clone()], &mut d_seq[r.clone()]);
        rmsnorm_bwd(
            &cache.in_lin[r.clone()],
            &params.in_proj_norm,
            cache.in_inv_rms[t],
            &d_seq[r],
            &mut grads.in_proj_norm,
            &mut d_in_lin,
        );
        d_ev.fill(0.0);
        let ev = &cache.events_f32[t * EVENT_FEATURES..(t + 1) * EVENT_FEATURES];
        linear_bwd_acc(&params.in_proj, ev, &d_in_lin, &mut grads.in_proj, &mut d_ev);
    }

    (cls_loss, ae_loss)
}
