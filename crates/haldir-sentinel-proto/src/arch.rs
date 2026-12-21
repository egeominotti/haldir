//! Exact `DualHeadDilatedConvMlpV1` architecture constants and `.hmdl` tensor schema.

use crate::hmdl_format::HmdlDtype;

pub const WINDOW_LEN: usize = 32;
pub const EVENT_FEATURES: usize = 32;
pub const STATIC_FEATURES: usize = 24;
pub const SUMMARY_FEATURES: usize = 16;
pub const CONV_CHANNELS: usize = 128;
pub const CONV_KERNEL: usize = 3;
pub const CONV_DILATIONS: [usize; 4] = [1, 2, 4, 8];
pub const POOLED_DIM: usize = 400;
pub const TRUNK1_DIM: usize = 1024;
pub const TRUNK2_DIM: usize = 1024;
pub const TRUNK3_DIM: usize = 512;
pub const NUM_CLASSES: usize = 4;
pub const AE_LATENT_DIM: usize = 64;
pub const AE_TARGET_DIM: usize = 48;
pub const MAX_TENSORS: usize = 64;

/// Learned model parameter count (excludes per-channel quantization `scale` metadata tensors).
pub const EXPECTED_PARAM_COUNT: usize = 2_098_548;

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TensorId {
    InProjWeight = 0,
    InProjScale = 1,
    InProjBias = 2,
    InProjNorm = 3,
    B0DwWeight = 4,
    B0DwScale = 5,
    B0DwBias = 6,
    B0PwWeight = 7,
    B0PwScale = 8,
    B0PwBias = 9,
    B0Norm = 10,
    B1DwWeight = 11,
    B1DwScale = 12,
    B1DwBias = 13,
    B1PwWeight = 14,
    B1PwScale = 15,
    B1PwBias = 16,
    B1Norm = 17,
    B2DwWeight = 18,
    B2DwScale = 19,
    B2DwBias = 20,
    B2PwWeight = 21,
    B2PwScale = 22,
    B2PwBias = 23,
    B2Norm = 24,
    B3DwWeight = 25,
    B3DwScale = 26,
    B3DwBias = 27,
    B3PwWeight = 28,
    B3PwScale = 29,
    B3PwBias = 30,
    B3Norm = 31,
    Trunk1Weight = 32,
    Trunk1Scale = 33,
    Trunk1Bias = 34,
    Trunk1Norm = 35,
    Trunk2Weight = 36,
    Trunk2Scale = 37,
    Trunk2Bias = 38,
    Trunk2Norm = 39,
    Trunk3Weight = 40,
    Trunk3Scale = 41,
    Trunk3Bias = 42,
    Trunk3Norm = 43,
    ClsHeadWeight = 44,
    ClsHeadScale = 45,
    ClsHeadBias = 46,
    AeEncWeight = 47,
    AeEncScale = 48,
    AeEncBias = 49,
    AeDecWeight = 50,
    AeDecScale = 51,
    AeDecBias = 52,
}

impl TensorId {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::InProjWeight),
            1 => Some(Self::InProjScale),
            2 => Some(Self::InProjBias),
            3 => Some(Self::InProjNorm),
            4 => Some(Self::B0DwWeight),
            5 => Some(Self::B0DwScale),
            6 => Some(Self::B0DwBias),
            7 => Some(Self::B0PwWeight),
            8 => Some(Self::B0PwScale),
            9 => Some(Self::B0PwBias),
            10 => Some(Self::B0Norm),
            11 => Some(Self::B1DwWeight),
            12 => Some(Self::B1DwScale),
            13 => Some(Self::B1DwBias),
            14 => Some(Self::B1PwWeight),
            15 => Some(Self::B1PwScale),
            16 => Some(Self::B1PwBias),
            17 => Some(Self::B1Norm),
            18 => Some(Self::B2DwWeight),
            19 => Some(Self::B2DwScale),
            20 => Some(Self::B2DwBias),
            21 => Some(Self::B2PwWeight),
            22 => Some(Self::B2PwScale),
            23 => Some(Self::B2PwBias),
            24 => Some(Self::B2Norm),
            25 => Some(Self::B3DwWeight),
            26 => Some(Self::B3DwScale),
            27 => Some(Self::B3DwBias),
            28 => Some(Self::B3PwWeight),
            29 => Some(Self::B3PwScale),
            30 => Some(Self::B3PwBias),
            31 => Some(Self::B3Norm),
            32 => Some(Self::Trunk1Weight),
            33 => Some(Self::Trunk1Scale),
            34 => Some(Self::Trunk1Bias),
            35 => Some(Self::Trunk1Norm),
            36 => Some(Self::Trunk2Weight),
            37 => Some(Self::Trunk2Scale),
            38 => Some(Self::Trunk2Bias),
            39 => Some(Self::Trunk2Norm),
            40 => Some(Self::Trunk3Weight),
            41 => Some(Self::Trunk3Scale),
            42 => Some(Self::Trunk3Bias),
            43 => Some(Self::Trunk3Norm),
            44 => Some(Self::ClsHeadWeight),
            45 => Some(Self::ClsHeadScale),
            46 => Some(Self::ClsHeadBias),
            47 => Some(Self::AeEncWeight),
            48 => Some(Self::AeEncScale),
            49 => Some(Self::AeEncBias),
            50 => Some(Self::AeDecWeight),
            51 => Some(Self::AeDecScale),
            52 => Some(Self::AeDecBias),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TensorSpec {
    pub id: TensorId,
    pub dtype: HmdlDtype,
    pub ndims: u8,
    pub dims: [u32; 4],
    pub is_learned_param: bool,
}

impl TensorSpec {
    /// Returns exact element count using checked multiplication, validating `ndims in 1..=4`
    /// and ensuring unused trailing dimensions are zero.
    pub const fn elem_count(&self) -> Option<usize> {
        let ndims = self.ndims as usize;
        if ndims == 0 || ndims > 4 {
            return None;
        }
        let mut prod = 1usize;
        let mut i = 0usize;
        while i < 4 {
            if i < ndims {
                let d = self.dims[i] as usize;
                if d == 0 {
                    return None;
                }
                match prod.checked_mul(d) {
                    Some(next) => prod = next,
                    None => return None,
                }
            } else if self.dims[i] != 0 {
                return None;
            }
            i += 1;
        }
        Some(prod)
    }

    pub const fn byte_len(&self) -> Option<usize> {
        match self.elem_count() {
            Some(elems) => elems.checked_mul(self.dtype.byte_size()),
            None => None,
        }
    }
}

const fn spec_1d(id: TensorId, dtype: HmdlDtype, d0: u32, is_learned_param: bool) -> TensorSpec {
    TensorSpec {
        id,
        dtype,
        ndims: 1,
        dims: [d0, 0, 0, 0],
        is_learned_param,
    }
}

const fn spec_2d(id: TensorId, dtype: HmdlDtype, d0: u32, d1: u32) -> TensorSpec {
    TensorSpec {
        id,
        dtype,
        ndims: 2,
        dims: [d0, d1, 0, 0],
        is_learned_param: true,
    }
}

/// Canonical tensor directory specification for `DualHeadDilatedConvMlpV1` (53 tensors).
pub const TENSOR_SPECS: [TensorSpec; 53] = [
    // in_proj: 4,352 learned params
    spec_2d(TensorId::InProjWeight, HmdlDtype::I8, CONV_CHANNELS as u32, EVENT_FEATURES as u32),
    spec_1d(TensorId::InProjScale, HmdlDtype::F32, CONV_CHANNELS as u32, false),
    spec_1d(TensorId::InProjBias, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    spec_1d(TensorId::InProjNorm, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    // b0 (d=1): 17,152 learned params
    spec_2d(TensorId::B0DwWeight, HmdlDtype::I8, CONV_CHANNELS as u32, CONV_KERNEL as u32),
    spec_1d(TensorId::B0DwScale, HmdlDtype::F32, CONV_CHANNELS as u32, false),
    spec_1d(TensorId::B0DwBias, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    spec_2d(TensorId::B0PwWeight, HmdlDtype::I8, CONV_CHANNELS as u32, CONV_CHANNELS as u32),
    spec_1d(TensorId::B0PwScale, HmdlDtype::F32, CONV_CHANNELS as u32, false),
    spec_1d(TensorId::B0PwBias, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    spec_1d(TensorId::B0Norm, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    // b1 (d=2): 17,152 learned params
    spec_2d(TensorId::B1DwWeight, HmdlDtype::I8, CONV_CHANNELS as u32, CONV_KERNEL as u32),
    spec_1d(TensorId::B1DwScale, HmdlDtype::F32, CONV_CHANNELS as u32, false),
    spec_1d(TensorId::B1DwBias, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    spec_2d(TensorId::B1PwWeight, HmdlDtype::I8, CONV_CHANNELS as u32, CONV_CHANNELS as u32),
    spec_1d(TensorId::B1PwScale, HmdlDtype::F32, CONV_CHANNELS as u32, false),
    spec_1d(TensorId::B1PwBias, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    spec_1d(TensorId::B1Norm, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    // b2 (d=4): 17,152 learned params
    spec_2d(TensorId::B2DwWeight, HmdlDtype::I8, CONV_CHANNELS as u32, CONV_KERNEL as u32),
    spec_1d(TensorId::B2DwScale, HmdlDtype::F32, CONV_CHANNELS as u32, false),
    spec_1d(TensorId::B2DwBias, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    spec_2d(TensorId::B2PwWeight, HmdlDtype::I8, CONV_CHANNELS as u32, CONV_CHANNELS as u32),
    spec_1d(TensorId::B2PwScale, HmdlDtype::F32, CONV_CHANNELS as u32, false),
    spec_1d(TensorId::B2PwBias, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    spec_1d(TensorId::B2Norm, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    // b3 (d=8): 17,152 learned params
    spec_2d(TensorId::B3DwWeight, HmdlDtype::I8, CONV_CHANNELS as u32, CONV_KERNEL as u32),
    spec_1d(TensorId::B3DwScale, HmdlDtype::F32, CONV_CHANNELS as u32, false),
    spec_1d(TensorId::B3DwBias, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    spec_2d(TensorId::B3PwWeight, HmdlDtype::I8, CONV_CHANNELS as u32, CONV_CHANNELS as u32),
    spec_1d(TensorId::B3PwScale, HmdlDtype::F32, CONV_CHANNELS as u32, false),
    spec_1d(TensorId::B3PwBias, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    spec_1d(TensorId::B3Norm, HmdlDtype::F32, CONV_CHANNELS as u32, true),
    // trunk1: 411,648 learned params
    spec_2d(TensorId::Trunk1Weight, HmdlDtype::I8, TRUNK1_DIM as u32, POOLED_DIM as u32),
    spec_1d(TensorId::Trunk1Scale, HmdlDtype::F32, TRUNK1_DIM as u32, false),
    spec_1d(TensorId::Trunk1Bias, HmdlDtype::F32, TRUNK1_DIM as u32, true),
    spec_1d(TensorId::Trunk1Norm, HmdlDtype::F32, TRUNK1_DIM as u32, true),
    // trunk2: 1,050,624 learned params
    spec_2d(TensorId::Trunk2Weight, HmdlDtype::I8, TRUNK2_DIM as u32, TRUNK1_DIM as u32),
    spec_1d(TensorId::Trunk2Scale, HmdlDtype::F32, TRUNK2_DIM as u32, false),
    spec_1d(TensorId::Trunk2Bias, HmdlDtype::F32, TRUNK2_DIM as u32, true),
    spec_1d(TensorId::Trunk2Norm, HmdlDtype::F32, TRUNK2_DIM as u32, true),
    // trunk3: 525,312 learned params
    spec_2d(TensorId::Trunk3Weight, HmdlDtype::I8, TRUNK3_DIM as u32, TRUNK2_DIM as u32),
    spec_1d(TensorId::Trunk3Scale, HmdlDtype::F32, TRUNK3_DIM as u32, false),
    spec_1d(TensorId::Trunk3Bias, HmdlDtype::F32, TRUNK3_DIM as u32, true),
    spec_1d(TensorId::Trunk3Norm, HmdlDtype::F32, TRUNK3_DIM as u32, true),
    // cls_head: 2,052 learned params
    spec_2d(TensorId::ClsHeadWeight, HmdlDtype::I8, NUM_CLASSES as u32, TRUNK3_DIM as u32),
    spec_1d(TensorId::ClsHeadScale, HmdlDtype::F32, NUM_CLASSES as u32, false),
    spec_1d(TensorId::ClsHeadBias, HmdlDtype::F32, NUM_CLASSES as u32, true),
    // ae_enc: 32,832 learned params
    spec_2d(TensorId::AeEncWeight, HmdlDtype::I8, AE_LATENT_DIM as u32, TRUNK3_DIM as u32),
    spec_1d(TensorId::AeEncScale, HmdlDtype::F32, AE_LATENT_DIM as u32, false),
    spec_1d(TensorId::AeEncBias, HmdlDtype::F32, AE_LATENT_DIM as u32, true),
    // ae_dec: 3,120 learned params
    spec_2d(TensorId::AeDecWeight, HmdlDtype::I8, AE_TARGET_DIM as u32, AE_LATENT_DIM as u32),
    spec_1d(TensorId::AeDecScale, HmdlDtype::F32, AE_TARGET_DIM as u32, false),
    spec_1d(TensorId::AeDecBias, HmdlDtype::F32, AE_TARGET_DIM as u32, true),
];
