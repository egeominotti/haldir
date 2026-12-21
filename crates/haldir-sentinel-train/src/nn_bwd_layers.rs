//! Primitive backward kernels (Linear, RMSNorm, SiLU, ReLU6, causal dilated depthwise Conv1D).

use haldir_sentinel_proto::arch::CONV_CHANNELS;

use crate::nn_params::LinearParams;

/// Accumulates `d_layer.b`, `d_layer.w`, and `d_x` given `d_out` and forward input `x`.
pub(crate) fn linear_bwd_acc(
    layer: &LinearParams,
    x: &[f32],
    d_out: &[f32],
    d_layer: &mut LinearParams,
    d_x: &mut [f32],
) {
    let in_dim = layer.in_dim;
    for (o, &dy) in d_out.iter().enumerate() {
        d_layer.b[o] += dy;
        let row = o * in_dim..(o + 1) * in_dim;
        let w_row = &layer.w[row.clone()];
        let dw_row = &mut d_layer.w[row];
        for ((dw, dx), (&w, &xi)) in dw_row
            .iter_mut()
            .zip(d_x.iter_mut())
            .zip(w_row.iter().zip(x.iter()))
        {
            *dw += dy * xi;
            *dx += dy * w;
        }
    }
}

/// Exact backward pass for `y_i = (x_i * inv_rms) * gamma_i`.
pub(crate) fn rmsnorm_bwd(
    x: &[f32],
    gamma: &[f32],
    inv_rms: f32,
    d_out: &[f32],
    d_gamma: &mut [f32],
    d_x: &mut [f32],
) {
    let n = x.len();
    let mut sum_gx = 0.0_f32;
    for i in 0..n {
        let dy = d_out[i];
        d_gamma[i] += dy * (x[i] * inv_rms);
        sum_gx += (dy * gamma[i]) * x[i];
    }
    let scale = (inv_rms * inv_rms) * (sum_gx / (n as f32));
    for i in 0..n {
        let g = d_out[i] * gamma[i];
        d_x[i] = inv_rms * (g - x[i] * scale);
    }
}

/// Multiplies `d_vec` in-place by `ReLU6'(pre_act)`.
pub(crate) fn relu6_bwd_inplace(pre_act: &[f32], d_vec: &mut [f32]) {
    for (d, &z) in d_vec.iter_mut().zip(pre_act.iter()) {
        if !(z > 0.0 && z < 6.0) {
            *d = 0.0;
        }
    }
}

/// Multiplies `d_vec` in-place by `SiLU'(pre_act)`.
pub(crate) fn silu_bwd_inplace(pre_act: &[f32], d_vec: &mut [f32]) {
    for (d, &z) in d_vec.iter_mut().zip(pre_act.iter()) {
        let s = 1.0_f32 / (1.0_f32 + (-z).exp());
        *d *= s * (1.0_f32 + z * (1.0_f32 - s));
    }
}

/// Exact backward pass for causal dilated depthwise Conv1D (`k = 3`, taps `[t-2d, t-d, t]`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn dw_conv_bwd_acc(
    dw_w: &[f32],
    x_in: &[f32],
    d_dw_out: &[f32],
    active: usize,
    dilation: usize,
    d_dw_w: &mut [f32],
    d_dw_b: &mut [f32],
    d_x: &mut [f32],
) {
    for t in 0..active {
        let row_off = t * CONV_CHANNELS;
        for c in 0..CONV_CHANNELS {
            let dy = d_dw_out[row_off + c];
            d_dw_b[c] += dy;
            let taps = c * 3;
            if t >= 2 * dilation {
                let src = (t - 2 * dilation) * CONV_CHANNELS + c;
                d_dw_w[taps] += dy * x_in[src];
                d_x[src] += dy * dw_w[taps];
            }
            if t >= dilation {
                let src = (t - dilation) * CONV_CHANNELS + c;
                d_dw_w[taps + 1] += dy * x_in[src];
                d_x[src] += dy * dw_w[taps + 1];
            }
            d_dw_w[taps + 2] += dy * x_in[row_off + c];
            d_x[row_off + c] += dy * dw_w[taps + 2];
        }
    }
}
