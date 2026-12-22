//! Quantization-Aware Training (QAT) fake quantization matching `.hmdl` INT8 weights exactly.

use haldir_sentinel_proto::arch::CONV_KERNEL;

use crate::nn_params::{ConvBlockParams, LinearParams, ModelParams};
use crate::quantize::quantize_row_i8;

/// Returns `true` when QAT with Straight-Through Estimation should run for `epoch`.
pub const fn qat_is_active(epoch: usize, total_epochs: usize, qat_epochs: usize) -> bool {
    qat_epochs > 0 && total_epochs >= 2 && epoch.saturating_add(qat_epochs) >= total_epochs
}

fn fake_quantize_matrix(src: &[f32], out_dim: usize, in_dim: usize) -> Vec<f32> {
    let mut out = vec![0.0_f32; out_dim * in_dim];
    let mut q_row = vec![0_i8; in_dim];
    for (src_row, dst_row) in src.chunks_exact(in_dim).zip(out.chunks_exact_mut(in_dim)) {
        let scale = quantize_row_i8(src_row, &mut q_row);
        for (&q, dst) in q_row.iter().zip(dst_row.iter_mut()) {
            *dst = f32::from(q) * scale;
        }
    }
    out
}

fn fake_quantize_linear(layer: &LinearParams) -> LinearParams {
    LinearParams {
        in_dim: layer.in_dim,
        out_dim: layer.out_dim,
        w: fake_quantize_matrix(&layer.w, layer.out_dim, layer.in_dim),
        b: layer.b.clone(),
    }
}

fn fake_quantize_block(blk: &ConvBlockParams) -> ConvBlockParams {
    ConvBlockParams {
        dw_w: fake_quantize_matrix(&blk.dw_w, blk.dw_b.len(), CONV_KERNEL),
        dw_b: blk.dw_b.clone(),
        pw: fake_quantize_linear(&blk.pw),
        norm: blk.norm.clone(),
    }
}

/// Applies exact per-output-channel symmetric INT8 fake quantization (via `quantize_row_i8`)
/// to all 15 quantized 2D weight matrices in `master`. Biases and RMSNorm gammas stay exact `f32`.
pub fn fake_quantize_params(master: &ModelParams) -> ModelParams {
    ModelParams {
        in_proj: fake_quantize_linear(&master.in_proj),
        in_proj_norm: master.in_proj_norm.clone(),
        blocks: [
            fake_quantize_block(&master.blocks[0]),
            fake_quantize_block(&master.blocks[1]),
            fake_quantize_block(&master.blocks[2]),
            fake_quantize_block(&master.blocks[3]),
        ],
        trunk1: fake_quantize_linear(&master.trunk1),
        trunk1_norm: master.trunk1_norm.clone(),
        trunk2: fake_quantize_linear(&master.trunk2),
        trunk2_norm: master.trunk2_norm.clone(),
        trunk3: fake_quantize_linear(&master.trunk3),
        trunk3_norm: master.trunk3_norm.clone(),
        cls_head: fake_quantize_linear(&master.cls_head),
        ae_enc: fake_quantize_linear(&master.ae_enc),
        ae_dec: fake_quantize_linear(&master.ae_dec),
    }
}
