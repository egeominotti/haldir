//! `f32` trainable parameter containers for `DualHeadDilatedConvMlpV1` (2,098,548 params, 38 tensors).

use haldir_sentinel_proto::arch::{
    AE_LATENT_DIM, AE_TARGET_DIM, CONV_CHANNELS, CONV_KERNEL, EVENT_FEATURES,
    EXPECTED_PARAM_COUNT, NUM_CLASSES, POOLED_DIM, TRUNK1_DIM, TRUNK2_DIM, TRUNK3_DIM,
};
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

pub const LEARNED_TENSOR_COUNT: usize = 38;

/// Dense linear layer weights `[out_dim, in_dim]` and bias `[out_dim]`.
#[derive(Debug, Clone)]
pub struct LinearParams {
    pub in_dim: usize,
    pub out_dim: usize,
    pub w: Vec<f32>,
    pub b: Vec<f32>,
}

impl LinearParams {
    pub fn zeros(in_dim: usize, out_dim: usize) -> Self {
        Self {
            in_dim,
            out_dim,
            w: vec![0.0; out_dim * in_dim],
            b: vec![0.0; out_dim],
        }
    }

    pub fn xavier_init(in_dim: usize, out_dim: usize, rng: &mut ChaCha8Rng) -> Self {
        let bound = (6.0_f32 / (in_dim + out_dim) as f32).sqrt();
        let w = (0..out_dim * in_dim).map(|_| uniform(rng, -bound, bound)).collect();
        Self {
            in_dim,
            out_dim,
            w,
            b: vec![0.0; out_dim],
        }
    }
}

/// Depthwise-separable dilated Conv1D residual block parameters.
#[derive(Debug, Clone)]
pub struct ConvBlockParams {
    pub dw_w: Vec<f32>,
    pub dw_b: Vec<f32>,
    pub pw: LinearParams,
    pub norm: Vec<f32>,
}

impl ConvBlockParams {
    pub fn zeros() -> Self {
        Self {
            dw_w: vec![0.0; CONV_CHANNELS * CONV_KERNEL],
            dw_b: vec![0.0; CONV_CHANNELS],
            pw: LinearParams::zeros(CONV_CHANNELS, CONV_CHANNELS),
            norm: vec![0.0; CONV_CHANNELS],
        }
    }

    pub fn init(rng: &mut ChaCha8Rng) -> Self {
        let dw_bound = (1.0_f32 / CONV_KERNEL as f32).sqrt() * 0.5;
        Self {
            dw_w: (0..CONV_CHANNELS * CONV_KERNEL)
                .map(|_| uniform(rng, -dw_bound, dw_bound))
                .collect(),
            dw_b: vec![0.0; CONV_CHANNELS],
            pw: LinearParams::xavier_init(CONV_CHANNELS, CONV_CHANNELS, rng),
            norm: vec![1.0; CONV_CHANNELS],
        }
    }
}

/// Full trainable `f32` parameter (or gradient / optimizer state) tree.
#[derive(Debug, Clone)]
pub struct ModelParams {
    pub in_proj: LinearParams,
    pub in_proj_norm: Vec<f32>,
    pub blocks: [ConvBlockParams; 4],
    pub trunk1: LinearParams,
    pub trunk1_norm: Vec<f32>,
    pub trunk2: LinearParams,
    pub trunk2_norm: Vec<f32>,
    pub trunk3: LinearParams,
    pub trunk3_norm: Vec<f32>,
    pub cls_head: LinearParams,
    pub ae_enc: LinearParams,
    pub ae_dec: LinearParams,
}

fn uniform(rng: &mut ChaCha8Rng, lo: f32, hi: f32) -> f32 {
    let u = (rng.next_u64() >> 40) as f32 / ((1u32 << 24) as f32);
    lo + (hi - lo) * u
}

impl ModelParams {
    /// Allocates all 38 learned tensors filled with `0.0` (used for gradients and Adam moments).
    pub fn zeros() -> Self {
        Self {
            in_proj: LinearParams::zeros(EVENT_FEATURES, CONV_CHANNELS),
            in_proj_norm: vec![0.0; CONV_CHANNELS],
            blocks: [
                ConvBlockParams::zeros(),
                ConvBlockParams::zeros(),
                ConvBlockParams::zeros(),
                ConvBlockParams::zeros(),
            ],
            trunk1: LinearParams::zeros(POOLED_DIM, TRUNK1_DIM),
            trunk1_norm: vec![0.0; TRUNK1_DIM],
            trunk2: LinearParams::zeros(TRUNK1_DIM, TRUNK2_DIM),
            trunk2_norm: vec![0.0; TRUNK2_DIM],
            trunk3: LinearParams::zeros(TRUNK2_DIM, TRUNK3_DIM),
            trunk3_norm: vec![0.0; TRUNK3_DIM],
            cls_head: LinearParams::zeros(TRUNK3_DIM, NUM_CLASSES),
            ae_enc: LinearParams::zeros(TRUNK3_DIM, AE_LATENT_DIM),
            ae_dec: LinearParams::zeros(AE_LATENT_DIM, AE_TARGET_DIM),
        }
    }

    /// Deterministically initializes weights with Xavier uniform, norm gammas = 1.0, biases = 0.0.
    pub fn init_seeded(seed: u64) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        Self {
            in_proj: LinearParams::xavier_init(EVENT_FEATURES, CONV_CHANNELS, &mut rng),
            in_proj_norm: vec![1.0; CONV_CHANNELS],
            blocks: [
                ConvBlockParams::init(&mut rng),
                ConvBlockParams::init(&mut rng),
                ConvBlockParams::init(&mut rng),
                ConvBlockParams::init(&mut rng),
            ],
            trunk1: LinearParams::xavier_init(POOLED_DIM, TRUNK1_DIM, &mut rng),
            trunk1_norm: vec![1.0; TRUNK1_DIM],
            trunk2: LinearParams::xavier_init(TRUNK1_DIM, TRUNK2_DIM, &mut rng),
            trunk2_norm: vec![1.0; TRUNK2_DIM],
            trunk3: LinearParams::xavier_init(TRUNK2_DIM, TRUNK3_DIM, &mut rng),
            trunk3_norm: vec![1.0; TRUNK3_DIM],
            cls_head: LinearParams::xavier_init(TRUNK3_DIM, NUM_CLASSES, &mut rng),
            ae_enc: LinearParams::xavier_init(TRUNK3_DIM, AE_LATENT_DIM, &mut rng),
            ae_dec: LinearParams::xavier_init(AE_LATENT_DIM, AE_TARGET_DIM, &mut rng),
        }
    }

    pub const fn tensor_count(&self) -> usize {
        LEARNED_TENSOR_COUNT
    }

    pub fn param_count(&self) -> usize {
        (0..LEARNED_TENSOR_COUNT).map(|i| self.tensor_slice(i).len()).sum()
    }

    pub fn zero_fill(&mut self) {
        for i in 0..LEARNED_TENSOR_COUNT {
            self.tensor_slice_mut(i).fill(0.0);
        }
    }

    pub fn add_assign(&mut self, rhs: &Self) {
        for i in 0..LEARNED_TENSOR_COUNT {
            for (d, &s) in self.tensor_slice_mut(i).iter_mut().zip(rhs.tensor_slice(i).iter()) {
                *d += s;
            }
        }
    }

    pub fn scale_assign(&mut self, factor: f32) {
        for i in 0..LEARNED_TENSOR_COUNT {
            for d in self.tensor_slice_mut(i).iter_mut() {
                *d *= factor;
            }
        }
    }

    pub fn l2_norm_sq(&self) -> f64 {
        let mut sum = 0.0_f64;
        for i in 0..LEARNED_TENSOR_COUNT {
            for &v in self.tensor_slice(i) {
                let vf = f64::from(v);
                sum += vf * vf;
            }
        }
        sum
    }

    /// Returns `true` for 2D weight matrices (subject to AdamW weight decay).
    pub const fn is_decay_tensor(idx: usize) -> bool {
        matches!(
            idx,
            0 | 3 | 5 | 8 | 10 | 13 | 15 | 18 | 20 | 23 | 26 | 29 | 32 | 34 | 36
        )
    }

    pub fn tensor_slice(&self, idx: usize) -> &[f32] {
        match idx {
            0 => &self.in_proj.w,
            1 => &self.in_proj.b,
            2 => &self.in_proj_norm,
            3..=22 => {
                let b = (idx - 3) / 5;
                match (idx - 3) % 5 {
                    0 => &self.blocks[b].dw_w,
                    1 => &self.blocks[b].dw_b,
                    2 => &self.blocks[b].pw.w,
                    3 => &self.blocks[b].pw.b,
                    _ => &self.blocks[b].norm,
                }
            }
            23 => &self.trunk1.w,
            24 => &self.trunk1.b,
            25 => &self.trunk1_norm,
            26 => &self.trunk2.w,
            27 => &self.trunk2.b,
            28 => &self.trunk2_norm,
            29 => &self.trunk3.w,
            30 => &self.trunk3.b,
            31 => &self.trunk3_norm,
            32 => &self.cls_head.w,
            33 => &self.cls_head.b,
            34 => &self.ae_enc.w,
            35 => &self.ae_enc.b,
            36 => &self.ae_dec.w,
            _ => &self.ae_dec.b,
        }
    }

    pub fn tensor_slice_mut(&mut self, idx: usize) -> &mut [f32] {
        match idx {
            0 => &mut self.in_proj.w,
            1 => &mut self.in_proj.b,
            2 => &mut self.in_proj_norm,
            3..=22 => {
                let b = (idx - 3) / 5;
                match (idx - 3) % 5 {
                    0 => &mut self.blocks[b].dw_w,
                    1 => &mut self.blocks[b].dw_b,
                    2 => &mut self.blocks[b].pw.w,
                    3 => &mut self.blocks[b].pw.b,
                    _ => &mut self.blocks[b].norm,
                }
            }
            23 => &mut self.trunk1.w,
            24 => &mut self.trunk1.b,
            25 => &mut self.trunk1_norm,
            26 => &mut self.trunk2.w,
            27 => &mut self.trunk2.b,
            28 => &mut self.trunk2_norm,
            29 => &mut self.trunk3.w,
            30 => &mut self.trunk3.b,
            31 => &mut self.trunk3_norm,
            32 => &mut self.cls_head.w,
            33 => &mut self.cls_head.b,
            34 => &mut self.ae_enc.w,
            35 => &mut self.ae_enc.b,
            36 => &mut self.ae_dec.w,
            _ => &mut self.ae_dec.b,
        }
    }
}

const _: () = assert!(
    EVENT_FEATURES * CONV_CHANNELS
        + CONV_CHANNELS * 2
        + 4 * (CONV_CHANNELS * CONV_KERNEL + CONV_CHANNELS * 3 + CONV_CHANNELS * CONV_CHANNELS)
        + POOLED_DIM * TRUNK1_DIM
        + TRUNK1_DIM * 2
        + TRUNK1_DIM * TRUNK2_DIM
        + TRUNK2_DIM * 2
        + TRUNK2_DIM * TRUNK3_DIM
        + TRUNK3_DIM * 2
        + TRUNK3_DIM * NUM_CLASSES
        + NUM_CLASSES
        + TRUNK3_DIM * AE_LATENT_DIM
        + AE_LATENT_DIM
        + AE_LATENT_DIM * AE_TARGET_DIM
        + AE_TARGET_DIM
        == EXPECTED_PARAM_COUNT
);
