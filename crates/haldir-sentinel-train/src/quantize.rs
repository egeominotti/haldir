//! Symmetric per-output-channel INT8 quantization and held-out FPR calibration.

use haldir_sentinel_proto::arch::TensorId;

use crate::calibrate::{apply_temperature_to_params, fit_temperature};
use crate::dataset::DatasetSample;
use crate::nn_params::{ConvBlockParams, LinearParams, ModelParams};
use crate::quantize_eval::infer_quantized;

const DEFAULT_TARPIT_Q16: u16 = 60_292; // ~0.92
const DEFAULT_SHADOW_Q16: u16 = 49_152; // ~0.75
const DEFAULT_ANOMALY_MSE_Q16: u32 = 65_536; // 1.0 in Q16.16

#[derive(Debug, Clone)]
pub struct QuantizedLinear {
    pub w: Vec<i8>,
    pub scale: Vec<f32>,
    pub bias: Vec<f32>,
}

#[derive(Debug, Clone)]
pub struct QuantizedBlock {
    pub dw_w: Vec<i8>,
    pub dw_scale: Vec<f32>,
    pub dw_bias: Vec<f32>,
    pub pw: QuantizedLinear,
    pub norm: Vec<f32>,
}

/// All 53 quantized `.hmdl` tensors for `DualHeadDilatedConvMlpV1`.
#[derive(Debug, Clone)]
pub struct QuantizedModel {
    pub in_proj: QuantizedLinear,
    pub in_proj_norm: Vec<f32>,
    pub blocks: [QuantizedBlock; 4],
    pub trunk1: QuantizedLinear,
    pub trunk1_norm: Vec<f32>,
    pub trunk2: QuantizedLinear,
    pub trunk2_norm: Vec<f32>,
    pub trunk3: QuantizedLinear,
    pub trunk3_norm: Vec<f32>,
    pub cls_head: QuantizedLinear,
    pub ae_enc: QuantizedLinear,
    pub ae_dec: QuantizedLinear,
}

/// Held-out quantized evaluation and calibrated `.hmdl` header thresholds.
#[derive(Debug, Clone, Copy)]
pub struct CalibrationMetrics {
    pub confusion: [[usize; 4]; 4],
    pub benign_count: usize,
    pub attack_count: usize,
    pub tarpit_benign_fpr: f32,
    pub tarpit_attack_recall: f32,
    pub shadow_benign_fpr: f32,
    pub shadow_attack_recall: f32,
    pub per_class_recall: [f32; 4],
    pub tarpit_prob_q16: u16,
    pub shadow_prob_q16: u16,
    pub anomaly_mse_q16: u32,
    pub temperature: f32,
    pub val_nll_before: f32,
    pub val_nll_after: f32,
}

/// Quantizes one output channel symmetrically into `[-127, 127]`.
/// Zero-variance or non-finite rows emit all-zero `i8` values and `scale = 1.0`.
pub fn quantize_row_i8(row: &[f32], out: &mut [i8]) -> f32 {
    let n = row.len().min(out.len());
    let mut max_abs = 0.0_f32;
    for &v in &row[..n] {
        let av = if v.is_finite() { v.abs() } else { 0.0 };
        if av > max_abs {
            max_abs = av;
        }
    }
    if !max_abs.is_finite() || max_abs == 0.0 {
        out[..n].fill(0);
        return 1.0;
    }
    let scale = max_abs / 127.0;
    for (&v, q) in row[..n].iter().zip(out[..n].iter_mut()) {
        let vf = if v.is_finite() { v } else { 0.0 };
        *q = (vf / scale).round().clamp(-127.0, 127.0) as i8;
    }
    scale
}

fn sanitize_vec(src: &[f32]) -> Vec<f32> {
    src.iter().map(|&v| if v.is_finite() { v } else { 0.0 }).collect()
}

fn quantize_matrix(w: &[f32], out_dim: usize, in_dim: usize) -> (Vec<i8>, Vec<f32>) {
    let mut qw = vec![0i8; out_dim * in_dim];
    let mut scales = vec![1.0_f32; out_dim];
    for (o, (src_row, dst_row)) in w
        .chunks_exact(in_dim)
        .zip(qw.chunks_exact_mut(in_dim))
        .enumerate()
    {
        scales[o] = quantize_row_i8(src_row, dst_row);
    }
    (qw, scales)
}

fn quantize_linear(layer: &LinearParams) -> QuantizedLinear {
    let (w, scale) = quantize_matrix(&layer.w, layer.out_dim, layer.in_dim);
    QuantizedLinear {
        w,
        scale,
        bias: sanitize_vec(&layer.b),
    }
}

fn quantize_block(blk: &ConvBlockParams) -> QuantizedBlock {
    let (dw_w, dw_scale) = quantize_matrix(&blk.dw_w, blk.dw_b.len(), 3);
    QuantizedBlock {
        dw_w,
        dw_scale,
        dw_bias: sanitize_vec(&blk.dw_b),
        pw: quantize_linear(&blk.pw),
        norm: sanitize_vec(&blk.norm),
    }
}

/// Quantizes all 38 learned `f32` tensors into the 53 `.hmdl` INT8 + scale + f32 tensors.
pub fn quantize_model(params: &ModelParams) -> QuantizedModel {
    QuantizedModel {
        in_proj: quantize_linear(&params.in_proj),
        in_proj_norm: sanitize_vec(&params.in_proj_norm),
        blocks: [
            quantize_block(&params.blocks[0]),
            quantize_block(&params.blocks[1]),
            quantize_block(&params.blocks[2]),
            quantize_block(&params.blocks[3]),
        ],
        trunk1: quantize_linear(&params.trunk1),
        trunk1_norm: sanitize_vec(&params.trunk1_norm),
        trunk2: quantize_linear(&params.trunk2),
        trunk2_norm: sanitize_vec(&params.trunk2_norm),
        trunk3: quantize_linear(&params.trunk3),
        trunk3_norm: sanitize_vec(&params.trunk3_norm),
        cls_head: quantize_linear(&params.cls_head),
        ae_enc: quantize_linear(&params.ae_enc),
        ae_dec: quantize_linear(&params.ae_dec),
    }
}

fn encode_f32(vals: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 4);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn encode_i8(vals: &[i8]) -> Vec<u8> {
    vals.iter().map(|&v| v as u8).collect()
}

fn push_linear(out: &mut Vec<(TensorId, Vec<u8>)>, ids: (TensorId, TensorId, TensorId), l: &QuantizedLinear) {
    out.push((ids.0, encode_i8(&l.w)));
    out.push((ids.1, encode_f32(&l.scale)));
    out.push((ids.2, encode_f32(&l.bias)));
}

impl QuantizedModel {
    /// Serializes all 53 quantized tensors in canonical `.hmdl` little-endian byte layout.
    pub fn to_tensor_bytes(&self) -> Vec<(TensorId, Vec<u8>)> {
        let mut out = Vec::with_capacity(53);
        push_linear(&mut out, (TensorId::InProjWeight, TensorId::InProjScale, TensorId::InProjBias), &self.in_proj);
        out.push((TensorId::InProjNorm, encode_f32(&self.in_proj_norm)));
        let block_ids = [
            (TensorId::B0DwWeight, TensorId::B0DwScale, TensorId::B0DwBias, TensorId::B0PwWeight, TensorId::B0PwScale, TensorId::B0PwBias, TensorId::B0Norm),
            (TensorId::B1DwWeight, TensorId::B1DwScale, TensorId::B1DwBias, TensorId::B1PwWeight, TensorId::B1PwScale, TensorId::B1PwBias, TensorId::B1Norm),
            (TensorId::B2DwWeight, TensorId::B2DwScale, TensorId::B2DwBias, TensorId::B2PwWeight, TensorId::B2PwScale, TensorId::B2PwBias, TensorId::B2Norm),
            (TensorId::B3DwWeight, TensorId::B3DwScale, TensorId::B3DwBias, TensorId::B3PwWeight, TensorId::B3PwScale, TensorId::B3PwBias, TensorId::B3Norm),
        ];
        for (blk, ids) in self.blocks.iter().zip(block_ids.iter()) {
            out.push((ids.0, encode_i8(&blk.dw_w)));
            out.push((ids.1, encode_f32(&blk.dw_scale)));
            out.push((ids.2, encode_f32(&blk.dw_bias)));
            push_linear(&mut out, (ids.3, ids.4, ids.5), &blk.pw);
            out.push((ids.6, encode_f32(&blk.norm)));
        }
        push_linear(&mut out, (TensorId::Trunk1Weight, TensorId::Trunk1Scale, TensorId::Trunk1Bias), &self.trunk1);
        out.push((TensorId::Trunk1Norm, encode_f32(&self.trunk1_norm)));
        push_linear(&mut out, (TensorId::Trunk2Weight, TensorId::Trunk2Scale, TensorId::Trunk2Bias), &self.trunk2);
        out.push((TensorId::Trunk2Norm, encode_f32(&self.trunk2_norm)));
        push_linear(&mut out, (TensorId::Trunk3Weight, TensorId::Trunk3Scale, TensorId::Trunk3Bias), &self.trunk3);
        out.push((TensorId::Trunk3Norm, encode_f32(&self.trunk3_norm)));
        push_linear(&mut out, (TensorId::ClsHeadWeight, TensorId::ClsHeadScale, TensorId::ClsHeadBias), &self.cls_head);
        push_linear(&mut out, (TensorId::AeEncWeight, TensorId::AeEncScale, TensorId::AeEncBias), &self.ae_enc);
        push_linear(&mut out, (TensorId::AeDecWeight, TensorId::AeDecScale, TensorId::AeDecBias), &self.ae_dec);
        out
    }
}

/// Quantizes `params`, evaluates the INT8 model on `val_set`, and calibrates thresholds
/// targeting `< 0.01%` FPR (`tarpit_prob_q16`, `shadow_prob_q16`, 99.99th-pct `anomaly_mse_q16`).
pub fn calibrate_and_quantize(
    params: &ModelParams,
    val_set: &[DatasetSample],
) -> (QuantizedModel, CalibrationMetrics) {
    let (temperature, val_nll_before, val_nll_after) = fit_temperature(params, val_set);
    let scaled_params = apply_temperature_to_params(params, temperature);
    let qmodel = quantize_model(&scaled_params);
    let mut confusion = [[0usize; 4]; 4];
    let mut benign_attack_q16 = Vec::new();
    let mut attack_det_q16 = Vec::new();
    let mut benign_mses = Vec::new();
    let (mut benign_count, mut attack_count) = (0usize, 0usize);

    for sample in val_set {
        let out = infer_quantized(&qmodel, sample);
        let truth = usize::from(sample.label.as_u8());
        confusion[truth][out.predicted_class] += 1;
        if truth == 0 {
            benign_count += 1;
            benign_mses.push(out.anomaly_mse);
            if out.predicted_class != 0 {
                benign_attack_q16.push(out.confidence_q16);
            }
        } else {
            attack_count += 1;
            if out.predicted_class != 0 {
                attack_det_q16.push(out.confidence_q16);
            }
        }
    }

    // Target FPR < 0.01% without dropping below spec defaults (~0.92 tarpit / ~0.75 shadow).
    benign_attack_q16.sort_unstable();
    let tarpit_prob_q16 = if benign_attack_q16.is_empty() {
        DEFAULT_TARPIT_Q16
    } else {
        let mut chosen = 65_535_u16;
        let mut candidates = vec![DEFAULT_TARPIT_Q16];
        for &fp_q in &benign_attack_q16 {
            if (DEFAULT_TARPIT_Q16..65_535).contains(&fp_q) {
                candidates.push(fp_q + 1);
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        for c in candidates {
            let fps = benign_attack_q16.iter().filter(|&&q| q >= c).count();
            if fps.saturating_mul(10_000) < benign_count {
                chosen = c;
                break;
            }
        }
        chosen
    };
    let shadow_prob_q16 = DEFAULT_SHADOW_Q16.min(tarpit_prob_q16);
    let anomaly_mse_q16 = if benign_mses.is_empty() {
        DEFAULT_ANOMALY_MSE_Q16
    } else {
        benign_mses.sort_by(|a, b| a.total_cmp(b));
        let idx = (((benign_mses.len() - 1) as f64) * 0.9999).ceil() as usize;
        let p9999 = benign_mses[idx.min(benign_mses.len() - 1)];
        ((p9999.clamp(0.0, 65_535.999_9) * 65_536.0).round() as u32).max(1)
    };
    let rate_at = |vals: &[u16], denom: usize, thr: u16| -> f32 {
        if denom == 0 {
            0.0
        } else {
            vals.iter().filter(|&&q| q >= thr).count() as f32 / denom as f32
        }
    };
    let mut per_class_recall = [0.0_f32; 4];
    for c in 0..4 {
        let total_c: usize = confusion[c].iter().sum();
        if total_c > 0 {
            per_class_recall[c] = confusion[c][c] as f32 / total_c as f32;
        }
    }
    (
        qmodel,
        CalibrationMetrics {
            confusion,
            benign_count,
            attack_count,
            tarpit_benign_fpr: rate_at(&benign_attack_q16, benign_count, tarpit_prob_q16),
            tarpit_attack_recall: rate_at(&attack_det_q16, attack_count, tarpit_prob_q16),
            shadow_benign_fpr: rate_at(&benign_attack_q16, benign_count, shadow_prob_q16),
            shadow_attack_recall: rate_at(&attack_det_q16, attack_count, shadow_prob_q16),
            per_class_recall,
            tarpit_prob_q16,
            shadow_prob_q16,
            anomaly_mse_q16,
            temperature,
            val_nll_before,
            val_nll_after,
        },
    )
}
