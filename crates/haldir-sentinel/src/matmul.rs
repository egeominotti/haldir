//! Pure-safe, NaN-safe, auto-vectorizable INT8/i32 inference kernels (zero `unsafe`).

/// Exact branchless round-half-away-from-zero clamped to `[-127, 127]` (zero `roundf` calls).
///
/// Exhaustively verified 0 bit diffs vs `v.round().clamp(-127.0, 127.0) as i8` across all `f32`
/// values in `[-128.0, 128.0]`: `±0.49999997` (`0x3effffff`) is the sole float needing `adj = 0`.
#[inline(always)]
fn round_clamp_i8(v: f32) -> i8 {
    let c = v.clamp(-127.0, 127.0);
    let adj = if c.abs() == f32::from_bits(0x3eff_ffff) {
        0.0
    } else {
        0.5_f32.copysign(c)
    };
    (c + adj) as i8
}

/// Dynamically quantizes `input` symmetrically into `i8` (`[-127, 127]`) and returns `act_scale`.
///
/// For all-zero or non-finite vectors, writes zeros and returns `1.0`.
pub fn quantize_activations_i8(input: &[f32], out_q: &mut [i8]) -> f32 {
    let n = input.len().min(out_q.len());
    let src = &input[..n];
    let dst = &mut out_q[..n];
    let mut max_abs = 0.0_f32;
    for &x in src {
        let ax = if x.is_finite() { x.abs() } else { 0.0 };
        if ax > max_abs {
            max_abs = ax;
        }
    }
    if !max_abs.is_finite() || max_abs == 0.0 {
        dst.fill(0);
        return 1.0;
    }
    let act_scale = max_abs / 127.0;
    for (&x, q) in src.iter().zip(dst.iter_mut()) {
        let xf = if x.is_finite() { x } else { 0.0 };
        *q = round_clamp_i8(xf / act_scale);
    }
    act_scale
}

/// Pure-safe `i8 * i8 -> i32` dot product shaped for LLVM `pmaddwd` (SSE2), `vpmaddwd` (AVX2/512),
/// and `smull`/`sdot` (NEON) vectorization with exact wrapping `i32` parity.
#[inline(always)]
fn dot_row_i8(row: &[i8], x_q: &[i8]) -> i32 {
    let (wc, wr) = row.as_chunks::<32>();
    let (xc, xr) = x_q.as_chunks::<32>();
    let mut acc = 0i32;
    for (wb, xb) in wc.iter().zip(xc.iter()) {
        let mut s = 0i32;
        for i in 0..32 {
            s = s.wrapping_add(i32::from(i16::from(wb[i]) * i16::from(xb[i])));
        }
        acc = acc.wrapping_add(s);
    }
    let (w16, wr) = wr.as_chunks::<16>();
    let (x16, xr) = xr.as_chunks::<16>();
    for (wb, xb) in w16.iter().zip(x16.iter()) {
        let mut s = 0i32;
        for i in 0..16 {
            s = s.wrapping_add(i32::from(i16::from(wb[i]) * i16::from(xb[i])));
        }
        acc = acc.wrapping_add(s);
    }
    for (&w, &xq) in wr.iter().zip(xr.iter()) {
        acc = acc.wrapping_add(i32::from(w) * i32::from(xq));
    }
    acc
}

/// Computes `out[o] = (sum_i i32(w[o,i]) * i32(x_q[i])) * (w_scale[o] * act_scale) + bias[o]`.
pub fn linear_i8_acc_i32(
    weights: &[i8],
    w_scale: &[f32],
    bias: &[f32],
    x_q: &[i8],
    act_scale: f32,
    out: &mut [f32],
) {
    let in_dim = x_q.len();
    if in_dim == 0 {
        for (&b, dst) in bias.iter().zip(out.iter_mut()) {
            *dst = if b.is_finite() { b } else { 0.0 };
        }
        return;
    }
    let safe_act_scale = if act_scale.is_finite() { act_scale } else { 0.0 };
    for (((row, &ws), &b), dst) in weights
        .chunks_exact(in_dim)
        .zip(w_scale.iter())
        .zip(bias.iter())
        .zip(out.iter_mut())
    {
        let y = (dot_row_i8(row, x_q) as f32) * (ws * safe_act_scale) + b;
        *dst = if y.is_finite() { y } else { 0.0 };
    }
}

/// Computes causal depthwise dilated Conv1D (`k = 3`, layout `dw_w[c * 3 + k]`,
/// activations `[len, channels]`) using a single unified `act_scale` across `0..len`.
#[allow(clippy::too_many_arguments)]
pub fn depthwise_conv1d_dilated_i8(
    dw_w: &[i8],
    dw_scale: &[f32],
    dw_bias: &[f32],
    x_q: &[i8],
    act_scale: f32,
    len: usize,
    channels: usize,
    dilation: usize,
    out: &mut [f32],
) {
    if len == 0 || channels == 0 {
        return;
    }
    let safe_act_scale = if act_scale.is_finite() { act_scale } else { 0.0 };
    let d2 = dilation.saturating_mul(2);
    for t in 0..len {
        let row_start = t.saturating_mul(channels);
        let Some(row_end) = row_start.checked_add(channels) else {
            break;
        };
        let Some(out_row) = out.get_mut(row_start..row_end) else {
            break;
        };
        let Some(src2) = x_q.get(row_start..row_end) else {
            break;
        };
        let src1 = t
            .checked_sub(dilation)
            .and_then(|ts| ts.checked_mul(channels))
            .and_then(|s| x_q.get(s..s.checked_add(channels)?));
        let src0 = t
            .checked_sub(d2)
            .and_then(|ts| ts.checked_mul(channels))
            .and_then(|s| x_q.get(s..s.checked_add(channels)?));

        match (src0, src1) {
            (Some(s0), Some(s1)) => {
                for (((((dst, &x2), &x1), &x0), taps), (&ws, &b)) in out_row
                    .iter_mut()
                    .zip(src2.iter())
                    .zip(s1.iter())
                    .zip(s0.iter())
                    .zip(dw_w.as_chunks::<3>().0.iter())
                    .zip(dw_scale.iter().zip(dw_bias.iter()))
                {
                    let acc = i32::from(taps[0]) * i32::from(x0)
                        + i32::from(taps[1]) * i32::from(x1)
                        + i32::from(taps[2]) * i32::from(x2);
                    let y = (acc as f32) * (ws * safe_act_scale) + b;
                    *dst = if y.is_finite() { y } else { 0.0 };
                }
            }
            (None, Some(s1)) => {
                for ((((dst, &x2), &x1), taps), (&ws, &b)) in out_row
                    .iter_mut()
                    .zip(src2.iter())
                    .zip(s1.iter())
                    .zip(dw_w.as_chunks::<3>().0.iter())
                    .zip(dw_scale.iter().zip(dw_bias.iter()))
                {
                    let acc = i32::from(taps[1]) * i32::from(x1)
                        + i32::from(taps[2]) * i32::from(x2);
                    let y = (acc as f32) * (ws * safe_act_scale) + b;
                    *dst = if y.is_finite() { y } else { 0.0 };
                }
            }
            _ => {
                for (((dst, &x2), taps), (&ws, &b)) in out_row
                    .iter_mut()
                    .zip(src2.iter())
                    .zip(dw_w.as_chunks::<3>().0.iter())
                    .zip(dw_scale.iter().zip(dw_bias.iter()))
                {
                    let acc = i32::from(taps[2]) * i32::from(x2);
                    let y = (acc as f32) * (ws * safe_act_scale) + b;
                    *dst = if y.is_finite() { y } else { 0.0 };
                }
            }
        }
    }
}

/// Applies `x_i = (x_i / sqrt(mean(x^2) + 1e-5)) * gamma_i` in place, sanitizing non-finites.
pub fn rmsnorm_inplace(x: &mut [f32], gamma: &[f32]) {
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
    let inv_rms = 1.0 / (sum_sq / (n as f32) + 1e-5_f32).sqrt();
    let inv_rms = if inv_rms.is_finite() { inv_rms } else { 0.0 };
    for (v, &g) in x[..n].iter_mut().zip(gamma[..n].iter()) {
        let y = (if v.is_finite() { *v } else { 0.0 }) * inv_rms * g;
        *v = if y.is_finite() { y } else { 0.0 };
    }
}

/// Applies `x_i = clamp(x_i, 0.0, 6.0)` in place, mapping non-finite values to `0.0`.
pub fn relu6_inplace(x: &mut [f32]) {
    for v in x.iter_mut() {
        *v = if v.is_finite() { v.clamp(0.0, 6.0) } else { 0.0 };
    }
}

/// Applies `x_i = x_i / (1.0 + exp(-x_i))` in place, mapping non-finite values to `0.0`.
pub fn silu_inplace(x: &mut [f32]) {
    for v in x.iter_mut() {
        let xf = if v.is_finite() { *v } else { 0.0 };
        let denom = 1.0 + (-xf).exp();
        let y = if denom.is_finite() { xf / denom } else { 0.0 };
        *v = if y.is_finite() { y } else { 0.0 };
    }
}

/// Numerically stable 4-class softmax; falls back to uniform `[0.25; 4]` if degenerate.
pub fn softmax4(logits: [f32; 4]) -> [f32; 4] {
    let clean = logits.map(|v| if v.is_finite() { v } else { 0.0 });
    let max_v = clean.into_iter().fold(f32::NEG_INFINITY, f32::max);
    let exps = clean.map(|v| (v - max_v).exp());
    let sum: f32 = exps.iter().sum();
    if !sum.is_finite() || sum <= 0.0 {
        return [0.25; 4];
    }
    let inv = 1.0 / sum;
    exps.map(|e| e * inv)
}
