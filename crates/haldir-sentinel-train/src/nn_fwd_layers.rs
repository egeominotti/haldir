//! Primitive `f32` forward kernels for `DualHeadDilatedConvMlpV1`.

use haldir_sentinel_proto::arch::{CONV_CHANNELS, NUM_CLASSES};

use crate::nn_params::LinearParams;

pub(crate) const RMS_EPS: f32 = 1e-5;

#[inline]
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

pub(crate) fn linear_fwd(layer: &LinearParams, x: &[f32], out: &mut [f32]) {
    let in_dim = layer.in_dim;
    for ((row, &b), dst) in layer
        .w
        .chunks_exact(in_dim)
        .zip(layer.b.iter())
        .zip(out.iter_mut())
    {
        let mut acc = b;
        for (&w, &xi) in row.iter().zip(x.iter()) {
            acc += w * xi;
        }
        *dst = acc;
    }
}

pub(crate) fn rmsnorm_fwd(x: &[f32], gamma: &[f32], out: &mut [f32]) -> f32 {
    let n = x.len();
    let mut sum_sq = 0.0_f32;
    for &v in x {
        sum_sq += v * v;
    }
    let inv_rms = 1.0_f32 / (sum_sq / (n as f32) + RMS_EPS).sqrt();
    for ((dst, &xi), &g) in out.iter_mut().zip(x.iter()).zip(gamma.iter()) {
        *dst = xi * inv_rms * g;
    }
    inv_rms
}

#[inline]
pub(crate) fn relu6(x: f32) -> f32 {
    x.clamp(0.0, 6.0)
}

#[inline]
pub(crate) fn silu(x: f32) -> f32 {
    x / (1.0_f32 + (-x).exp())
}

pub(crate) fn apply_silu_dropout(
    src: &[f32],
    dst: &mut [f32],
    mask: &mut [f32],
    rate: f32,
    state: &mut u64,
) {
    if rate <= 0.0 {
        mask.fill(1.0);
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d = silu(s);
        }
        return;
    }
    let keep = (1.0_f32 - rate).clamp(0.05, 1.0);
    let scale = 1.0_f32 / keep;
    for ((d, m), &s) in dst.iter_mut().zip(mask.iter_mut()).zip(src.iter()) {
        let u = (splitmix64(state) >> 40) as f32 / ((1u32 << 24) as f32);
        let mk = if u < keep { scale } else { 0.0 };
        *m = mk;
        *d = silu(s) * mk;
    }
}

pub(crate) fn softmax4_f32(logits: [f32; NUM_CLASSES]) -> [f32; NUM_CLASSES] {
    let max_v = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let mut exps = [0.0_f32; NUM_CLASSES];
    let mut sum = 0.0_f32;
    for (dst, &v) in exps.iter_mut().zip(logits.iter()) {
        let e = (v - max_v).exp();
        *dst = e;
        sum += e;
    }
    let inv = if sum.is_finite() && sum > 0.0 { 1.0 / sum } else { 0.25 };
    [exps[0] * inv, exps[1] * inv, exps[2] * inv, exps[3] * inv]
}

pub(crate) fn dw_conv_fwd(
    dw_w: &[f32],
    dw_b: &[f32],
    x: &[f32],
    active: usize,
    dilation: usize,
    out: &mut [f32],
) {
    for t in 0..active {
        let row_off = t * CONV_CHANNELS;
        for c in 0..CONV_CHANNELS {
            let mut acc = dw_b[c];
            let taps = c * 3;
            if t >= 2 * dilation {
                acc += dw_w[taps] * x[(t - 2 * dilation) * CONV_CHANNELS + c];
            }
            if t >= dilation {
                acc += dw_w[taps + 1] * x[(t - dilation) * CONV_CHANNELS + c];
            }
            acc += dw_w[taps + 2] * x[row_off + c];
            out[row_off + c] = acc;
        }
    }
}
