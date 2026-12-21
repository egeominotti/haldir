//! AdamW optimizer with cosine learning-rate decay and global L2 gradient clipping.

use crate::nn_params::{LEARNED_TENSOR_COUNT, ModelParams};

const BETA1: f32 = 0.9;
const BETA2: f32 = 0.999;
const EPS: f32 = 1e-8;
const MAX_GRAD_NORM: f64 = 5.0;

/// Stateful AdamW optimizer matching `ModelParams`.
#[derive(Debug, Clone)]
pub struct AdamW {
    m: ModelParams,
    v: ModelParams,
    step: u64,
    weight_decay: f32,
}

impl AdamW {
    pub fn new(weight_decay: f32) -> Self {
        Self {
            m: ModelParams::zeros(),
            v: ModelParams::zeros(),
            step: 0,
            weight_decay: if weight_decay.is_finite() { weight_decay.max(0.0) } else { 0.0 },
        }
    }

    /// Clips `grads` to global L2 norm `MAX_GRAD_NORM` and applies one AdamW step.
    pub fn step(&mut self, params: &mut ModelParams, grads: &mut ModelParams, lr: f32) {
        let norm = grads.l2_norm_sq().sqrt();
        if norm.is_finite() && norm > MAX_GRAD_NORM {
            grads.scale_assign((MAX_GRAD_NORM / norm) as f32);
        }
        self.step = self.step.saturating_add(1);
        let t = self.step as i32;
        let bc1 = 1.0_f32 - BETA1.powi(t);
        let bc2 = 1.0_f32 - BETA2.powi(t);
        let one_minus_b1 = 1.0_f32 - BETA1;
        let one_minus_b2 = 1.0_f32 - BETA2;

        for idx in 0..LEARNED_TENSOR_COUNT {
            let decay = if ModelParams::is_decay_tensor(idx) {
                self.weight_decay
            } else {
                0.0
            };
            let p_slice = params.tensor_slice_mut(idx);
            let g_slice = grads.tensor_slice(idx);
            let m_slice = self.m.tensor_slice_mut(idx);
            let v_slice = self.v.tensor_slice_mut(idx);
            for (((p, &g), m), v) in p_slice
                .iter_mut()
                .zip(g_slice.iter())
                .zip(m_slice.iter_mut())
                .zip(v_slice.iter_mut())
            {
                let gf = if g.is_finite() { g } else { 0.0 };
                *m = BETA1 * *m + one_minus_b1 * gf;
                *v = BETA2 * *v + one_minus_b2 * (gf * gf);
                let m_hat = *m / bc1;
                let v_hat = *v / bc2;
                let update = m_hat / (v_hat.sqrt() + EPS);
                *p -= lr * (update + decay * *p);
            }
        }
    }
}

/// Cosine learning-rate schedule decaying from `base_lr` down to `5%` of `base_lr`.
pub fn cosine_lr(base_lr: f32, step: usize, total_steps: usize) -> f32 {
    if total_steps <= 1 {
        return base_lr;
    }
    let progress = (step as f32 / (total_steps - 1) as f32).clamp(0.0, 1.0);
    let min_lr = base_lr * 0.05;
    min_lr + 0.5 * (base_lr - min_lr) * (1.0 + (std::f32::consts::PI * progress).cos())
}
