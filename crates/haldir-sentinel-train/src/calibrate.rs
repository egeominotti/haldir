//! Post-training temperature scaling folded directly into `cls_head` prior to INT8 quantization.
//!
//! Scaling `cls_head.w` and `cls_head.b` by `1 / T` (`T >= 1.0`) minimizes held-out validation
//! negative log-likelihood and dampens overconfident out-of-distribution logits with zero runtime
//! overhead and zero `.hmdl` format changes.

use haldir_sentinel_proto::arch::NUM_CLASSES;

use crate::dataset::DatasetSample;
use crate::nn_fwd::forward_sample;
use crate::nn_params::ModelParams;

const MIN_TEMP: f64 = 1.0;
const MAX_TEMP: f64 = 4.0;
const GRID_STEPS: usize = 60;
const GOLDEN_ITERS: usize = 24;

fn nll_at_temperature(entries: &[(usize, [f32; NUM_CLASSES])], temp: f64) -> f64 {
    if entries.is_empty() {
        return 0.0;
    }
    let inv_t = 1.0 / temp.max(1e-6);
    let mut sum = 0.0_f64;
    for &(label, logits) in entries {
        let mut scaled = [0.0_f64; NUM_CLASSES];
        let mut max_v = f64::NEG_INFINITY;
        for (dst, &l) in scaled.iter_mut().zip(logits.iter()) {
            let v = if l.is_finite() { f64::from(l) * inv_t } else { 0.0 };
            *dst = v;
            if v > max_v {
                max_v = v;
            }
        }
        let log_sum_exp = scaled.iter().map(|&v| (v - max_v).exp()).sum::<f64>().ln();
        sum -= scaled[label.min(NUM_CLASSES - 1)] - max_v - log_sum_exp;
    }
    sum / (entries.len() as f64)
}

/// Fits optimal scalar temperature `T in [1.0, 4.0]` minimizing held-out validation NLL.
/// Returns `(temperature, nll_before, nll_after)`.
pub(crate) fn fit_temperature(params: &ModelParams, val_set: &[DatasetSample]) -> (f32, f32, f32) {
    if val_set.is_empty() {
        return (1.0, 0.0, 0.0);
    }
    let entries: Vec<(usize, [f32; NUM_CLASSES])> = val_set
        .iter()
        .map(|s| {
            let cache = forward_sample(params, s, 0.0, 0);
            (usize::from(s.label.as_u8()), cache.logits)
        })
        .collect();
    let nll_before = nll_at_temperature(&entries, 1.0);

    let step = (MAX_TEMP - MIN_TEMP) / (GRID_STEPS as f64);
    let mut best_t = 1.0_f64;
    let mut best_nll = nll_before;
    for i in 1..=GRID_STEPS {
        let cand = MIN_TEMP + (i as f64) * step;
        let nll = nll_at_temperature(&entries, cand);
        if nll + 1e-9 < best_nll {
            best_nll = nll;
            best_t = cand;
        }
    }

    let mut lo = (best_t - step).max(MIN_TEMP);
    let mut hi = (best_t + step).min(MAX_TEMP);
    let inv_phi = (5.0_f64.sqrt() - 1.0) * 0.5;
    for _ in 0..GOLDEN_ITERS {
        let c = hi - (hi - lo) * inv_phi;
        let d = lo + (hi - lo) * inv_phi;
        let fc = nll_at_temperature(&entries, c);
        let fd = nll_at_temperature(&entries, d);
        if fc <= fd {
            hi = d;
            if fc < best_nll {
                best_nll = fc;
                best_t = c;
            }
        } else {
            lo = c;
            if fd < best_nll {
                best_nll = fd;
                best_t = d;
            }
        }
    }
    if best_nll >= nll_before - 1e-6 {
        return (1.0, nll_before as f32, nll_before as f32);
    }
    (best_t as f32, nll_before as f32, best_nll as f32)
}

/// Folds `1 / temperature` directly into `cls_head` weights and bias prior to quantization.
pub(crate) fn apply_temperature_to_params(params: &ModelParams, temperature: f32) -> ModelParams {
    let mut scaled = params.clone();
    if temperature.is_finite() && temperature > 1.0 + 1e-6 {
        let inv_t = 1.0_f32 / temperature;
        for w in &mut scaled.cls_head.w {
            *w *= inv_t;
        }
        for b in &mut scaled.cls_head.b {
            *b *= inv_t;
        }
    }
    scaled
}
