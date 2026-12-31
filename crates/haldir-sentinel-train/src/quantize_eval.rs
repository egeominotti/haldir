//! Exact INT8/i32 forward evaluator mirroring `haldir-sentinel/src/{matmul,model}.rs`.

use haldir_sentinel_proto::arch::{
    AE_LATENT_DIM, AE_TARGET_DIM, CONV_CHANNELS, CONV_DILATIONS, EVENT_FEATURES, NUM_CLASSES,
    POOLED_DIM, SUMMARY_FEATURES, TRUNK1_DIM, TRUNK2_DIM, TRUNK3_DIM, WINDOW_LEN,
};

use crate::dataset::DatasetSample;
use crate::quantize::{QuantizedBlock, QuantizedLinear, QuantizedModel, quantize_row_i8};

const Q8_INV_SCALE: f32 = 1.0 / 256.0;

fn linear_i8(layer: &QuantizedLinear, input: &[f32], out: &mut [f32]) {
    let mut x_q = vec![0i8; input.len()];
    let act_scale = quantize_row_i8(input, &mut x_q);
    linear_i8_preq(layer, &x_q, act_scale, out);
}

fn linear_i8_preq(layer: &QuantizedLinear, x_q: &[i8], act_scale: f32, out: &mut [f32]) {
    let in_dim = x_q.len();
    let safe_act = if act_scale.is_finite() { act_scale } else { 0.0 };
    for (((row, &ws), &b), dst) in layer
        .w
        .chunks_exact(in_dim)
        .zip(layer.scale.iter())
        .zip(layer.bias.iter())
        .zip(out.iter_mut())
    {
        let mut acc: i32 = 0;
        for (&w, &xq) in row.iter().zip(x_q.iter()) {
            acc = acc.wrapping_add(i32::from(w) * i32::from(xq));
        }
        let y = (acc as f32) * (ws * safe_act) + b;
        *dst = if y.is_finite() { y } else { 0.0 };
    }
}

fn dw_conv_i8(
    blk: &QuantizedBlock,
    x_q: &[i8],
    act_scale: f32,
    active: usize,
    dilation: usize,
    out: &mut [f32],
) {
    let safe_act = if act_scale.is_finite() { act_scale } else { 0.0 };
    for t in 0..active {
        let r = t * CONV_CHANNELS;
        for c in 0..CONV_CHANNELS {
            let taps = c * 3;
            let mut acc: i32 = i32::from(blk.dw_w[taps + 2]) * i32::from(x_q[r + c]);
            if t >= dilation {
                acc += i32::from(blk.dw_w[taps + 1])
                    * i32::from(x_q[(t - dilation) * CONV_CHANNELS + c]);
            }
            if t >= 2 * dilation {
                acc += i32::from(blk.dw_w[taps])
                    * i32::from(x_q[(t - 2 * dilation) * CONV_CHANNELS + c]);
            }
            let y = (acc as f32) * (blk.dw_scale[c] * safe_act) + blk.dw_bias[c];
            out[r + c] = if y.is_finite() { y } else { 0.0 };
        }
    }
}

fn rmsnorm_inplace(x: &mut [f32], gamma: &[f32]) {
    let n = x.len().min(gamma.len());
    if n == 0 {
        return;
    }
    let sum_sq: f32 = x[..n]
        .iter()
        .map(|&v| {
            let vf = if v.is_finite() { v } else { 0.0 };
            vf * vf
        })
        .sum();
    let inv = 1.0_f32 / (sum_sq / (n as f32) + 1e-5_f32).sqrt();
    let inv = if inv.is_finite() { inv } else { 0.0 };
    for (v, &g) in x[..n].iter_mut().zip(gamma[..n].iter()) {
        let vf = if v.is_finite() { *v } else { 0.0 };
        let y = vf * inv * g;
        *v = if y.is_finite() { y } else { 0.0 };
    }
}

fn relu6_inplace(x: &mut [f32]) {
    for v in x.iter_mut() {
        *v = if v.is_finite() { v.clamp(0.0, 6.0) } else { 0.0 };
    }
}

fn silu_inplace(x: &mut [f32]) {
    for v in x.iter_mut() {
        let xf = if v.is_finite() { *v } else { 0.0 };
        let denom = 1.0_f32 + (-xf).exp();
        let y = if denom.is_finite() { xf / denom } else { 0.0 };
        *v = if y.is_finite() { y } else { 0.0 };
    }
}

fn softmax4(logits: [f32; NUM_CLASSES]) -> [f32; NUM_CLASSES] {
    let max_v = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let mut exps = [0.0_f32; NUM_CLASSES];
    let mut sum = 0.0_f32;
    for (dst, &v) in exps.iter_mut().zip(logits.iter()) {
        let e = (if v.is_finite() { v } else { 0.0 } - max_v).exp();
        *dst = e;
        sum += e;
    }
    if !sum.is_finite() || sum <= 0.0 {
        return [0.25; NUM_CLASSES];
    }
    let inv = 1.0_f32 / sum;
    [exps[0] * inv, exps[1] * inv, exps[2] * inv, exps[3] * inv]
}

/// Prediction returned by [`infer_quantized`], matching `haldir-sentinel::model::InferenceOutput`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QuantizedPrediction {
    pub predicted_class: usize,
    pub confidence_q16: u16,
    pub anomaly_mse_q16: u32,
    pub anomaly_mse: f64,
    pub probs: [f32; NUM_CLASSES],
}

/// Evaluates `sample` using exact `i8 * i8 -> i32` arithmetic matching `haldir-sentinel`.
pub fn infer_quantized(model: &QuantizedModel, sample: &DatasetSample) -> QuantizedPrediction {
    let active = usize::from(sample.len).min(WINDOW_LEN);
    if active == 0 {
        return QuantizedPrediction {
            predicted_class: 0,
            confidence_q16: 0,
            anomaly_mse_q16: 0,
            anomaly_mse: 0.0,
            probs: [1.0, 0.0, 0.0, 0.0],
        };
    }
    let active_c = active * CONV_CHANNELS;
    let mut seq_a = vec![0.0_f32; active_c];
    let mut seq_b = vec![0.0_f32; active_c];
    let mut q_seq = vec![0i8; active_c];
    let mut pw_out = vec![0.0_f32; CONV_CHANNELS];
    let mut ev_f32 = [0.0_f32; EVENT_FEATURES];
    let mut ae_target = [0.0_f32; AE_TARGET_DIM];

    for (t, ev) in sample.events.iter().enumerate().take(active) {
        for j in 0..EVENT_FEATURES {
            let v = f32::from(ev[j]) * Q8_INV_SCALE;
            ev_f32[j] = v;
            ae_target[j] += v;
        }
        let r = t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS;
        linear_i8(&model.in_proj, &ev_f32, &mut seq_a[r.clone()]);
        rmsnorm_inplace(&mut seq_a[r.clone()], &model.in_proj_norm);
        relu6_inplace(&mut seq_a[r]);
    }
    let inv_active = 1.0_f32 / (active as f32);
    for slot in &mut ae_target[..EVENT_FEATURES] {
        *slot *= inv_active;
    }
    for (dst, &s) in ae_target[EVENT_FEATURES..].iter_mut().zip(sample.summary[..SUMMARY_FEATURES].iter()) {
        *dst = if s.is_finite() { s } else { 0.0 };
    }

    for (blk, &dilation) in model.blocks.iter().zip(CONV_DILATIONS.iter()) {
        let act_scale = quantize_row_i8(&seq_a, &mut q_seq);
        dw_conv_i8(blk, &q_seq, act_scale, active, dilation, &mut seq_b);
        for t in 0..active {
            let r = t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS;
            linear_i8(&blk.pw, &seq_b[r.clone()], &mut pw_out);
            for ((dst, &res), &pw) in seq_b[r.clone()].iter_mut().zip(seq_a[r.clone()].iter()).zip(pw_out.iter()) {
                let sum = res + pw;
                *dst = if sum.is_finite() { sum } else { 0.0 };
            }
            rmsnorm_inplace(&mut seq_b[r.clone()], &blk.norm);
            relu6_inplace(&mut seq_b[r]);
        }
        std::mem::swap(&mut seq_a, &mut seq_b);
    }

    let mut pooled = vec![0.0_f32; POOLED_DIM];
    pooled[CONV_CHANNELS..2 * CONV_CHANNELS].copy_from_slice(&seq_a[..CONV_CHANNELS]);
    for t in 0..active {
        let row = &seq_a[t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS];
        for c in 0..CONV_CHANNELS {
            let v = row[c];
            pooled[c] += v;
            if v > pooled[CONV_CHANNELS + c] {
                pooled[CONV_CHANNELS + c] = v;
            }
        }
    }
    for slot in &mut pooled[..CONV_CHANNELS] {
        *slot *= inv_active;
    }
    let last_off = (active - 1) * CONV_CHANNELS;
    pooled[2 * CONV_CHANNELS..3 * CONV_CHANNELS].copy_from_slice(&seq_a[last_off..last_off + CONV_CHANNELS]);
    pooled[3 * CONV_CHANNELS..].copy_from_slice(&ae_target[EVENT_FEATURES..]);

    let mut h1 = vec![0.0_f32; TRUNK1_DIM];
    let mut h2 = vec![0.0_f32; TRUNK2_DIM];
    let mut h3 = vec![0.0_f32; TRUNK3_DIM];
    linear_i8(&model.trunk1, &pooled, &mut h1);
    rmsnorm_inplace(&mut h1, &model.trunk1_norm);
    silu_inplace(&mut h1);
    linear_i8(&model.trunk2, &h1, &mut h2);
    for (d, &r) in h2.iter_mut().zip(h1.iter()) {
        let sum = *d + r;
        *d = if sum.is_finite() { sum } else { 0.0 };
    }
    rmsnorm_inplace(&mut h2, &model.trunk2_norm);
    silu_inplace(&mut h2);
    linear_i8(&model.trunk3, &h2, &mut h3);
    rmsnorm_inplace(&mut h3, &model.trunk3_norm);
    silu_inplace(&mut h3);

    let mut q_h3 = vec![0i8; TRUNK3_DIM];
    let s_h3 = quantize_row_i8(&h3, &mut q_h3);
    let mut logits = [0.0_f32; NUM_CLASSES];
    linear_i8_preq(&model.cls_head, &q_h3, s_h3, &mut logits);
    let probs = softmax4(logits);

    let mut ae_lat = vec![0.0_f32; AE_LATENT_DIM];
    let mut ae_pred = [0.0_f32; AE_TARGET_DIM];
    linear_i8_preq(&model.ae_enc, &q_h3, s_h3, &mut ae_lat);
    silu_inplace(&mut ae_lat);
    linear_i8(&model.ae_dec, &ae_lat, &mut ae_pred);

    let mse_sum: f64 = ae_pred
        .iter()
        .zip(ae_target.iter())
        .map(|(&p, &t)| (f64::from(p) - f64::from(t)).powi(2))
        .sum();
    let mse = if mse_sum.is_finite() {
        (mse_sum / (AE_TARGET_DIM as f64)).max(0.0)
    } else {
        65_535.999_9
    };
    let (best_idx, max_prob) = probs
        .iter()
        .copied()
        .enumerate()
        .skip(1)
        .fold((0usize, probs[0]), |best, cand| if cand.1 > best.1 { cand } else { best });
    QuantizedPrediction {
        predicted_class: best_idx,
        confidence_q16: (max_prob.clamp(0.0, 1.0) * 65_535.0).round() as u16,
        anomaly_mse_q16: (mse.clamp(0.0, 65_535.999_9) * 65_536.0).round() as u32,
        anomaly_mse: mse,
        probs,
    }
}
