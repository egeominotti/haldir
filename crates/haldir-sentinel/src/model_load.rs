//! Tensor unpacking helpers converting a [`VerifiedHmdl`] into typed owned weights.

use haldir_sentinel_proto::arch::{TENSOR_SPECS, TensorId};
use haldir_sentinel_proto::hmdl_format::{HmdlDtype, HmdlFormatError, HmdlParsedEnvelope, parse_hmdl_envelope};

use crate::hmdl::{HmdlLoadError, VerifiedHmdl, is_scale_tensor};

#[derive(Debug, Clone)]
pub(crate) struct LinearI8 {
    pub(crate) w: Vec<i8>,
    pub(crate) scale: Vec<f32>,
    pub(crate) bias: Vec<f32>,
}

#[derive(Debug, Clone)]
pub(crate) struct ConvBlockI8 {
    pub(crate) dw_w: Vec<i8>,
    pub(crate) dw_scale: Vec<f32>,
    pub(crate) dw_bias: Vec<f32>,
    pub(crate) pw: LinearI8,
    pub(crate) norm: Vec<f32>,
}

#[derive(Debug, Clone)]
pub(crate) struct ModelWeights {
    pub(crate) in_proj: LinearI8,
    pub(crate) in_proj_norm: Vec<f32>,
    pub(crate) blocks: [ConvBlockI8; 4],
    pub(crate) trunk1: LinearI8,
    pub(crate) trunk1_norm: Vec<f32>,
    pub(crate) trunk2: LinearI8,
    pub(crate) trunk2_norm: Vec<f32>,
    pub(crate) trunk3: LinearI8,
    pub(crate) trunk3_norm: Vec<f32>,
    pub(crate) cls_head: LinearI8,
    pub(crate) ae_enc: LinearI8,
    pub(crate) ae_dec: LinearI8,
}

fn checked_tensor_bytes<'a>(
    env: &HmdlParsedEnvelope<'a>,
    id: TensorId,
    expected_dtype: HmdlDtype,
) -> Result<&'a [u8], HmdlLoadError> {
    let spec = TENSOR_SPECS
        .get(usize::from(id.as_u16()))
        .ok_or(HmdlLoadError::TensorMissing(id))?;
    if spec.dtype != expected_dtype {
        return Err(HmdlLoadError::Format(HmdlFormatError::InvalidTensorDtype));
    }
    let expected = spec
        .byte_len()
        .ok_or(HmdlLoadError::Format(HmdlFormatError::ArithmeticOverflow))?;
    let raw = env
        .tensor_bytes(id)
        .ok_or(HmdlLoadError::TensorMissing(id))?;
    if raw.len() != expected {
        return Err(HmdlLoadError::TensorLengthMismatch {
            tensor: id,
            expected,
            actual: raw.len(),
        });
    }
    Ok(raw)
}

fn read_i8(env: &HmdlParsedEnvelope<'_>, id: TensorId) -> Result<Vec<i8>, HmdlLoadError> {
    let raw = checked_tensor_bytes(env, id, HmdlDtype::I8)?;
    Ok(raw.iter().map(|&b| b as i8).collect())
}

fn read_f32(env: &HmdlParsedEnvelope<'_>, id: TensorId) -> Result<Vec<f32>, HmdlLoadError> {
    let raw = checked_tensor_bytes(env, id, HmdlDtype::F32)?;
    let check_scale = is_scale_tensor(id);
    let mut out = Vec::with_capacity(raw.len() / 4);
    for (index, &arr) in raw.as_chunks::<4>().0.iter().enumerate() {
        let val = f32::from_le_bytes(arr);
        if !val.is_finite() {
            return Err(HmdlLoadError::NonFiniteFloat { tensor: id, index });
        }
        if check_scale && val < 0.0 {
            return Err(HmdlLoadError::NegativeScale { tensor: id, index });
        }
        out.push(val);
    }
    Ok(out)
}

fn load_linear(
    env: &HmdlParsedEnvelope<'_>,
    w_id: TensorId,
    s_id: TensorId,
    b_id: TensorId,
) -> Result<LinearI8, HmdlLoadError> {
    Ok(LinearI8 {
        w: read_i8(env, w_id)?,
        scale: read_f32(env, s_id)?,
        bias: read_f32(env, b_id)?,
    })
}

fn load_block(
    env: &HmdlParsedEnvelope<'_>,
    ids: (
        TensorId,
        TensorId,
        TensorId,
        TensorId,
        TensorId,
        TensorId,
        TensorId,
    ),
) -> Result<ConvBlockI8, HmdlLoadError> {
    Ok(ConvBlockI8 {
        dw_w: read_i8(env, ids.0)?,
        dw_scale: read_f32(env, ids.1)?,
        dw_bias: read_f32(env, ids.2)?,
        pw: load_linear(env, ids.3, ids.4, ids.5)?,
        norm: read_f32(env, ids.6)?,
    })
}

pub(crate) fn unpack_weights(verified: &VerifiedHmdl) -> Result<ModelWeights, HmdlLoadError> {
    let env = parse_hmdl_envelope(verified.bytes()).map_err(HmdlLoadError::Format)?;
    Ok(ModelWeights {
        in_proj: load_linear(
            &env,
            TensorId::InProjWeight,
            TensorId::InProjScale,
            TensorId::InProjBias,
        )?,
        in_proj_norm: read_f32(&env, TensorId::InProjNorm)?,
        blocks: [
            load_block(
                &env,
                (
                    TensorId::B0DwWeight,
                    TensorId::B0DwScale,
                    TensorId::B0DwBias,
                    TensorId::B0PwWeight,
                    TensorId::B0PwScale,
                    TensorId::B0PwBias,
                    TensorId::B0Norm,
                ),
            )?,
            load_block(
                &env,
                (
                    TensorId::B1DwWeight,
                    TensorId::B1DwScale,
                    TensorId::B1DwBias,
                    TensorId::B1PwWeight,
                    TensorId::B1PwScale,
                    TensorId::B1PwBias,
                    TensorId::B1Norm,
                ),
            )?,
            load_block(
                &env,
                (
                    TensorId::B2DwWeight,
                    TensorId::B2DwScale,
                    TensorId::B2DwBias,
                    TensorId::B2PwWeight,
                    TensorId::B2PwScale,
                    TensorId::B2PwBias,
                    TensorId::B2Norm,
                ),
            )?,
            load_block(
                &env,
                (
                    TensorId::B3DwWeight,
                    TensorId::B3DwScale,
                    TensorId::B3DwBias,
                    TensorId::B3PwWeight,
                    TensorId::B3PwScale,
                    TensorId::B3PwBias,
                    TensorId::B3Norm,
                ),
            )?,
        ],
        trunk1: load_linear(
            &env,
            TensorId::Trunk1Weight,
            TensorId::Trunk1Scale,
            TensorId::Trunk1Bias,
        )?,
        trunk1_norm: read_f32(&env, TensorId::Trunk1Norm)?,
        trunk2: load_linear(
            &env,
            TensorId::Trunk2Weight,
            TensorId::Trunk2Scale,
            TensorId::Trunk2Bias,
        )?,
        trunk2_norm: read_f32(&env, TensorId::Trunk2Norm)?,
        trunk3: load_linear(
            &env,
            TensorId::Trunk3Weight,
            TensorId::Trunk3Scale,
            TensorId::Trunk3Bias,
        )?,
        trunk3_norm: read_f32(&env, TensorId::Trunk3Norm)?,
        cls_head: load_linear(
            &env,
            TensorId::ClsHeadWeight,
            TensorId::ClsHeadScale,
            TensorId::ClsHeadBias,
        )?,
        ae_enc: load_linear(
            &env,
            TensorId::AeEncWeight,
            TensorId::AeEncScale,
            TensorId::AeEncBias,
        )?,
        ae_dec: load_linear(
            &env,
            TensorId::AeDecWeight,
            TensorId::AeDecScale,
            TensorId::AeDecBias,
        )?,
    })
}
