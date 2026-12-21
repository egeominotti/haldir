//! Zero-allocation forward pass for `DualHeadDilatedConvMlpV1` (INT8 weights, i32 accumulation).

use haldir_sentinel_proto::arch::{
    AE_LATENT_DIM, AE_TARGET_DIM, CONV_CHANNELS, CONV_DILATIONS, EVENT_FEATURES, NUM_CLASSES,
    POOLED_DIM, SUMMARY_FEATURES, TRUNK1_DIM, TRUNK2_DIM, TRUNK3_DIM, WINDOW_LEN,
};
use haldir_sentinel_proto::hmdl_format::HmdlHeader;
use haldir_sentinel_proto::wire::SentinelClass;

use crate::hmdl::{HmdlLoadError, VerifiedHmdl};
use crate::matmul::{
    depthwise_conv1d_dilated_i8, linear_i8_acc_i32, quantize_activations_i8, relu6_inplace,
    rmsnorm_inplace, silu_inplace, softmax4,
};
use crate::model_load::{LinearI8, ModelWeights, unpack_weights};

const Q8_INV_SCALE: f32 = 1.0 / 256.0;
const _: () = assert!(EVENT_FEATURES + SUMMARY_FEATURES == AE_TARGET_DIM);
const _: () = assert!(CONV_CHANNELS * 3 + SUMMARY_FEATURES == POOLED_DIM);
const _: () = assert!(TRUNK1_DIM >= POOLED_DIM && TRUNK1_DIM >= TRUNK3_DIM);

/// Inference output quantized to match `haldir-core/src/sentinel/verdict.rs` Q16 contracts.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InferenceOutput {
    pub predicted_class: SentinelClass,
    pub confidence_q16: u16,
    pub anomaly_mse_q16: u32,
    pub probs: [f32; NUM_CLASSES],
}

/// Pre-allocated scratch buffers (~48 KiB heap) reused across calls so `infer()` allocates 0 bytes.
#[derive(Debug)]
pub struct ScratchBuf {
    seq_a: Vec<f32>,
    seq_b: Vec<f32>,
    q_seq: Vec<i8>,
    pw_out: Vec<f32>,
    event_f32: [f32; EVENT_FEATURES],
    summary_clean: [f32; SUMMARY_FEATURES],
    pooled: Vec<f32>,
    h1: Vec<f32>,
    h2: Vec<f32>,
    h3: Vec<f32>,
    q_work: Vec<i8>,
    ae_latent: Vec<f32>,
    ae_pred: [f32; AE_TARGET_DIM],
    ae_target: [f32; AE_TARGET_DIM],
    logits: [f32; NUM_CLASSES],
}

impl Default for ScratchBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl ScratchBuf {
    /// Allocates all intermediate inference buffers once.
    pub fn new() -> Self {
        Self {
            seq_a: vec![0.0; WINDOW_LEN * CONV_CHANNELS],
            seq_b: vec![0.0; WINDOW_LEN * CONV_CHANNELS],
            q_seq: vec![0; WINDOW_LEN * CONV_CHANNELS],
            pw_out: vec![0.0; CONV_CHANNELS],
            event_f32: [0.0; EVENT_FEATURES],
            summary_clean: [0.0; SUMMARY_FEATURES],
            pooled: vec![0.0; POOLED_DIM],
            h1: vec![0.0; TRUNK1_DIM],
            h2: vec![0.0; TRUNK2_DIM],
            h3: vec![0.0; TRUNK3_DIM],
            q_work: vec![0; TRUNK1_DIM],
            ae_latent: vec![0.0; AE_LATENT_DIM],
            ae_pred: [0.0; AE_TARGET_DIM],
            ae_target: [0.0; AE_TARGET_DIM],
            logits: [0.0; NUM_CLASSES],
        }
    }
}

/// Verified, immutable `DualHeadDilatedConvMlpV1` model ready for inference.
#[derive(Debug, Clone)]
pub struct SentinelModel {
    header: HmdlHeader,
    weights: ModelWeights,
}

fn linear_q(layer: &LinearI8, input: &[f32], q_work: &mut [i8], out: &mut [f32]) {
    let q_buf = &mut q_work[..input.len()];
    let scale = quantize_activations_i8(input, q_buf);
    linear_i8_acc_i32(&layer.w, &layer.scale, &layer.bias, q_buf, scale, out);
}

fn add_finite_inplace(dst: &mut [f32], src: &[f32]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        let sum = *d + s;
        *d = if sum.is_finite() { sum } else { 0.0 };
    }
}

impl SentinelModel {
    /// Unpacks all 53 verified tensors from a [`VerifiedHmdl`] capability token.
    pub fn from_verified(verified: &VerifiedHmdl) -> Result<Self, HmdlLoadError> {
        let weights = unpack_weights(verified)?;
        Ok(Self {
            header: *verified.header(),
            weights,
        })
    }

    /// Returns the verified `.hmdl` header (model id, calibrated thresholds, window params).
    pub fn header(&self) -> &HmdlHeader {
        &self.header
    }

    /// Runs the dual-head forward pass with zero heap allocations using `scratch`.
    pub fn infer(
        &self,
        seq: &[[i16; EVENT_FEATURES]],
        len: usize,
        summary: &[f32; SUMMARY_FEATURES],
        scratch: &mut ScratchBuf,
    ) -> InferenceOutput {
        let active = len.min(seq.len()).min(WINDOW_LEN);
        if active == 0 {
            return InferenceOutput {
                predicted_class: SentinelClass::Benign,
                confidence_q16: 0,
                anomaly_mse_q16: 0,
                probs: [1.0, 0.0, 0.0, 0.0],
            };
        }

        // Sanitize summary and initialize AE target [mean_event(32), summary_clean(16)].
        for (dst, &v) in scratch.summary_clean.iter_mut().zip(summary.iter()) {
            *dst = if v.is_finite() { v } else { 0.0 };
        }
        scratch.ae_target[..EVENT_FEATURES].fill(0.0);

        // 1. in_proj per step: Linear_i8(32 -> 128) + bias -> RMSNorm -> ReLU6.
        for (t, step) in seq[..active].iter().enumerate() {
            for ((dst, mean_slot), &q8) in scratch
                .event_f32
                .iter_mut()
                .zip(scratch.ae_target[..EVENT_FEATURES].iter_mut())
                .zip(step.iter())
            {
                let val = f32::from(q8) * Q8_INV_SCALE;
                *dst = val;
                *mean_slot += val;
            }
            let row_out = &mut scratch.seq_a[t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS];
            linear_q(&self.weights.in_proj, &scratch.event_f32, &mut scratch.q_work, row_out);
            rmsnorm_inplace(row_out, &self.weights.in_proj_norm);
            relu6_inplace(row_out);
        }
        let inv_active = 1.0 / (active as f32);
        for slot in &mut scratch.ae_target[..EVENT_FEATURES] {
            *slot *= inv_active;
        }
        scratch.ae_target[EVENT_FEATURES..].copy_from_slice(&scratch.summary_clean);

        // 2. Four causal depthwise-separable dilated Conv1D residual blocks (d = 1, 2, 4, 8).
        let active_elems = active * CONV_CHANNELS;
        for (blk, &dilation) in self.weights.blocks.iter().zip(CONV_DILATIONS.iter()) {
            let act_scale = quantize_activations_i8(
                &scratch.seq_a[..active_elems],
                &mut scratch.q_seq[..active_elems],
            );
            depthwise_conv1d_dilated_i8(
                &blk.dw_w,
                &blk.dw_scale,
                &blk.dw_bias,
                &scratch.q_seq[..active_elems],
                act_scale,
                active,
                CONV_CHANNELS,
                dilation,
                &mut scratch.seq_b[..active_elems],
            );
            for t in 0..active {
                let row = t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS;
                linear_q(&blk.pw, &scratch.seq_b[row.clone()], &mut scratch.q_work, &mut scratch.pw_out);
                let dst_row = &mut scratch.seq_b[row.clone()];
                for ((dst, &res), &pw) in dst_row
                    .iter_mut()
                    .zip(scratch.seq_a[row].iter())
                    .zip(scratch.pw_out.iter())
                {
                    let sum = res + pw;
                    *dst = if sum.is_finite() { sum } else { 0.0 };
                }
                rmsnorm_inplace(dst_row, &blk.norm);
                relu6_inplace(dst_row);
            }
            std::mem::swap(&mut scratch.seq_a, &mut scratch.seq_b);
        }

        // 3. Temporal pooling: [mean(128), max(128), last(128), summary_sanitized(16)] -> 400.
        let (mean_buf, rest) = scratch.pooled.split_at_mut(CONV_CHANNELS);
        let (max_buf, rest) = rest.split_at_mut(CONV_CHANNELS);
        let (last_buf, sum_buf) = rest.split_at_mut(CONV_CHANNELS);
        mean_buf.fill(0.0);
        max_buf.copy_from_slice(&scratch.seq_a[..CONV_CHANNELS]);
        for t in 0..active {
            let row = &scratch.seq_a[t * CONV_CHANNELS..(t + 1) * CONV_CHANNELS];
            for ((m, mx), &v) in mean_buf.iter_mut().zip(max_buf.iter_mut()).zip(row.iter()) {
                *m += v;
                if v > *mx {
                    *mx = v;
                }
            }
        }
        for m in mean_buf.iter_mut() {
            *m *= inv_active;
        }
        let last_start = (active - 1) * CONV_CHANNELS;
        last_buf.copy_from_slice(&scratch.seq_a[last_start..last_start + CONV_CHANNELS]);
        sum_buf.copy_from_slice(&scratch.summary_clean);

        // 4-6. Residual MLP trunk: 400 -> 1024 -> 1024 (res) -> 512.
        linear_q(&self.weights.trunk1, &scratch.pooled, &mut scratch.q_work, &mut scratch.h1);
        rmsnorm_inplace(&mut scratch.h1, &self.weights.trunk1_norm);
        silu_inplace(&mut scratch.h1);

        linear_q(&self.weights.trunk2, &scratch.h1, &mut scratch.q_work, &mut scratch.h2);
        add_finite_inplace(&mut scratch.h2, &scratch.h1);
        rmsnorm_inplace(&mut scratch.h2, &self.weights.trunk2_norm);
        silu_inplace(&mut scratch.h2);

        linear_q(&self.weights.trunk3, &scratch.h2, &mut scratch.q_work, &mut scratch.h3);
        rmsnorm_inplace(&mut scratch.h3, &self.weights.trunk3_norm);
        silu_inplace(&mut scratch.h3);

        // 7-8. Shared quantized trunk output feeds classifier head and AE encoder.
        let s_h3 = quantize_activations_i8(&scratch.h3, &mut scratch.q_work[..TRUNK3_DIM]);
        linear_i8_acc_i32(
            &self.weights.cls_head.w,
            &self.weights.cls_head.scale,
            &self.weights.cls_head.bias,
            &scratch.q_work[..TRUNK3_DIM],
            s_h3,
            &mut scratch.logits,
        );
        let probs = softmax4(scratch.logits);

        linear_i8_acc_i32(
            &self.weights.ae_enc.w,
            &self.weights.ae_enc.scale,
            &self.weights.ae_enc.bias,
            &scratch.q_work[..TRUNK3_DIM],
            s_h3,
            &mut scratch.ae_latent,
        );
        silu_inplace(&mut scratch.ae_latent);
        linear_q(&self.weights.ae_dec, &scratch.ae_latent, &mut scratch.q_work, &mut scratch.ae_pred);
        let mse_sum: f64 = scratch
            .ae_pred
            .iter()
            .zip(scratch.ae_target.iter())
            .map(|(&p, &t)| (f64::from(p) - f64::from(t)).powi(2))
            .sum();
        let mse = if mse_sum.is_finite() {
            (mse_sum / (AE_TARGET_DIM as f64)).max(0.0)
        } else {
            65_535.999_9
        };

        // 9. Exact Q16 conversion matching haldir-core/src/sentinel/verdict.rs.
        let (best_idx, max_prob) = probs.iter().copied().enumerate().skip(1).fold(
            (0usize, probs[0]),
            |best, cand| if cand.1 > best.1 { cand } else { best },
        );
        InferenceOutput {
            predicted_class: SentinelClass::from_u8(best_idx as u8).unwrap_or(SentinelClass::Benign),
            confidence_q16: (max_prob.clamp(0.0, 1.0) * 65_535.0).round() as u16,
            anomaly_mse_q16: (mse.clamp(0.0, 65_535.999_9) * 65_536.0).round() as u32,
            probs,
        }
    }
}
