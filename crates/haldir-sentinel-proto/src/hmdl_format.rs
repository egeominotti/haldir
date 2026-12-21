//! Zero-trust `.hmdl` v1 binary model format types, header parser, and envelope validator.

use subtle::ConstantTimeEq;

use crate::arch::{TENSOR_SPECS, TensorId};

pub use crate::hmdl_codec::{append_hmdl_signature, serialize_hmdl_unsigned};
pub(crate) use crate::hmdl_codec::{
    align_up, read_arr, read_u16, read_u32, read_u64, validate_header_fields,
    validate_ranges_and_padding,
};

pub const HMDL_MAGIC: [u8; 4] = *b"HMDL";
pub const HMDL_VERSION: u16 = 1;
pub const HMDL_ARCH_V1: u16 = 1;
pub const HMDL_FLAG_INT8_PER_CHANNEL: u32 = 1 << 0;
pub const HMDL_HEADER_LEN: usize = 112;
pub const HMDL_HEADER_PREFIX_LEN: usize = 80;
pub const HMDL_TENSOR_DESC_LEN: usize = 40;
pub const HMDL_TENSOR_ALIGN: usize = 16;
pub const ML_DSA_65_SIG_LEN: usize = 3309;
pub const MAX_HMDL_BYTES: usize = 32 * 1024 * 1024;
pub const HMDL_SIG_DOMAIN: &[u8] = b"haldir-hmdl-v1";

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HmdlDtype {
    I8 = 1,
    F32 = 2,
}

impl HmdlDtype {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::I8),
            2 => Some(Self::F32),
            _ => None,
        }
    }

    pub const fn byte_size(self) -> usize {
        match self {
            Self::I8 => 1,
            Self::F32 => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmdlFormatError {
    TooSmall,
    TooLarge,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedArch,
    InvalidFlags,
    InvalidWindowConfig,
    InvalidThresholds,
    NonZeroReserved,
    ParamCountMismatch,
    TensorCountMismatch,
    LengthMismatch,
    DigestMismatch,
    InvalidTensorId,
    DuplicateTensorId,
    MissingTensor,
    InvalidTensorDtype,
    InvalidTensorShape,
    UnalignedTensorOffset,
    TensorOutOfBounds,
    OverlappingTensors,
    NonZeroPadding,
    InvalidInputTensorLength,
    ArithmeticOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HmdlHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub arch_id: u16,
    pub flags: u32,
    pub created_unix_secs: u64,
    pub param_count: u32,
    pub tensor_count: u32,
    pub payload_len: u64,
    pub model_id: [u8; 16],
    pub tarpit_prob_q16: u16,
    pub shadow_prob_q16: u16,
    pub anomaly_mse_q16: u32,
    pub min_window_events: u8,
    pub eval_stride: u8,
    pub reserved: [u8; 18],
    pub payload_blake3: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HmdlTensorDesc {
    pub id: TensorId,
    pub dtype: HmdlDtype,
    pub ndims: u8,
    pub dims: [u32; 4],
    pub data_offset: u64,
    pub data_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HmdlParsedEnvelope<'a> {
    pub header: HmdlHeader,
    pub descriptors: Vec<HmdlTensorDesc>,
    pub tensor_data: &'a [u8],
    pub signature: &'a [u8],
}

impl<'a> HmdlParsedEnvelope<'a> {
    pub fn tensor_bytes(&self, id: TensorId) -> Option<&'a [u8]> {
        let desc = self.descriptors.iter().find(|d| d.id == id)?;
        let start = usize::try_from(desc.data_offset).ok()?;
        let len = usize::try_from(desc.data_len).ok()?;
        let end = start.checked_add(len)?;
        self.tensor_data.get(start..end)
    }
}

/// Computes `BLAKE3(header[0..80] || body[0..payload_len])`.
pub fn compute_payload_blake3(
    header_prefix: &[u8; HMDL_HEADER_PREFIX_LEN],
    body: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(header_prefix);
    hasher.update(body);
    *hasher.finalize().as_bytes()
}

/// Parses and validates only the 112-byte header and splits `(body, ml_dsa_65_sig)` with
/// zero heap allocation so callers can verify `ML-DSA-65` before reading tensor descriptors.
pub fn parse_hmdl_header_and_sig(
    bytes: &[u8],
) -> Result<(HmdlHeader, &[u8], &[u8]), HmdlFormatError> {
    if bytes.len() > MAX_HMDL_BYTES {
        return Err(HmdlFormatError::TooLarge);
    }
    let min_len = HMDL_HEADER_LEN
        .checked_add(ML_DSA_65_SIG_LEN)
        .ok_or(HmdlFormatError::ArithmeticOverflow)?;
    if bytes.len() < min_len {
        return Err(HmdlFormatError::TooSmall);
    }
    let header = HmdlHeader {
        magic: read_arr::<4>(bytes, 0)?,
        version: read_u16(bytes, 4)?,
        arch_id: read_u16(bytes, 6)?,
        flags: read_u32(bytes, 8)?,
        created_unix_secs: read_u64(bytes, 12)?,
        param_count: read_u32(bytes, 20)?,
        tensor_count: read_u32(bytes, 24)?,
        payload_len: read_u64(bytes, 28)?,
        model_id: read_arr::<16>(bytes, 36)?,
        tarpit_prob_q16: read_u16(bytes, 52)?,
        shadow_prob_q16: read_u16(bytes, 54)?,
        anomaly_mse_q16: read_u32(bytes, 56)?,
        min_window_events: *bytes.get(60).ok_or(HmdlFormatError::TooSmall)?,
        eval_stride: *bytes.get(61).ok_or(HmdlFormatError::TooSmall)?,
        reserved: read_arr::<18>(bytes, 62)?,
        payload_blake3: read_arr::<32>(bytes, 80)?,
    };
    validate_header_fields(&header)?;
    let payload_len =
        usize::try_from(header.payload_len).map_err(|_| HmdlFormatError::LengthMismatch)?;
    let body_end = HMDL_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(HmdlFormatError::LengthMismatch)?;
    let expected_total = body_end
        .checked_add(ML_DSA_65_SIG_LEN)
        .ok_or(HmdlFormatError::LengthMismatch)?;
    if expected_total != bytes.len() {
        return Err(HmdlFormatError::LengthMismatch);
    }
    let body = bytes
        .get(HMDL_HEADER_LEN..body_end)
        .ok_or(HmdlFormatError::LengthMismatch)?;
    let sig = bytes
        .get(body_end..expected_total)
        .ok_or(HmdlFormatError::LengthMismatch)?;
    Ok((header, body, sig))
}

/// Fully validates header, constant-time BLAKE3 payload digest, tensor directory,
/// shapes, 16-byte alignment, zero padding, and non-overlapping tensor ranges.
pub fn parse_hmdl_envelope(bytes: &[u8]) -> Result<HmdlParsedEnvelope<'_>, HmdlFormatError> {
    let (header, body, signature) = parse_hmdl_header_and_sig(bytes)?;
    let prefix = read_arr::<HMDL_HEADER_PREFIX_LEN>(bytes, 0)?;
    if !bool::from(compute_payload_blake3(&prefix, body).ct_eq(&header.payload_blake3)) {
        return Err(HmdlFormatError::DigestMismatch);
    }
    let dir_len = TENSOR_SPECS
        .len()
        .checked_mul(HMDL_TENSOR_DESC_LEN)
        .ok_or(HmdlFormatError::ArithmeticOverflow)?;
    let data_start = align_up(dir_len, HMDL_TENSOR_ALIGN)?;
    if body.len() < data_start {
        return Err(HmdlFormatError::LengthMismatch);
    }
    if body
        .get(dir_len..data_start)
        .ok_or(HmdlFormatError::LengthMismatch)?
        .iter()
        .any(|&b| b != 0)
    {
        return Err(HmdlFormatError::NonZeroPadding);
    }
    let tensor_data = body
        .get(data_start..)
        .ok_or(HmdlFormatError::LengthMismatch)?;
    let mut descriptors = Vec::with_capacity(TENSOR_SPECS.len());
    let mut ranges = [(0usize, 0usize); TENSOR_SPECS.len()];
    let mut seen_mask = 0u64;
    for (idx, range_slot) in ranges.iter_mut().enumerate() {
        let off = idx
            .checked_mul(HMDL_TENSOR_DESC_LEN)
            .ok_or(HmdlFormatError::ArithmeticOverflow)?;
        let id = TensorId::from_u16(read_u16(body, off)?).ok_or(HmdlFormatError::InvalidTensorId)?;
        let bit = 1u64 << usize::from(id.as_u16());
        if seen_mask & bit != 0 {
            return Err(HmdlFormatError::DuplicateTensorId);
        }
        seen_mask |= bit;
        let spec = TENSOR_SPECS
            .get(usize::from(id.as_u16()))
            .ok_or(HmdlFormatError::InvalidTensorId)?;
        let dtype = HmdlDtype::from_u8(*body.get(off + 2).ok_or(HmdlFormatError::TooSmall)?)
            .ok_or(HmdlFormatError::InvalidTensorDtype)?;
        if dtype != spec.dtype {
            return Err(HmdlFormatError::InvalidTensorDtype);
        }
        let ndims = *body.get(off + 3).ok_or(HmdlFormatError::TooSmall)?;
        let dims = [
            read_u32(body, off + 4)?,
            read_u32(body, off + 8)?,
            read_u32(body, off + 12)?,
            read_u32(body, off + 16)?,
        ];
        if ndims != spec.ndims || dims != spec.dims {
            return Err(HmdlFormatError::InvalidTensorShape);
        }
        let data_offset = read_u64(body, off + 20)?;
        let data_len = read_u64(body, off + 28)?;
        if read_u32(body, off + 36)? != 0 {
            return Err(HmdlFormatError::NonZeroReserved);
        }
        if data_len != spec.byte_len().ok_or(HmdlFormatError::ArithmeticOverflow)? as u64 {
            return Err(HmdlFormatError::InvalidTensorShape);
        }
        if data_offset % (HMDL_TENSOR_ALIGN as u64) != 0 {
            return Err(HmdlFormatError::UnalignedTensorOffset);
        }
        let start = usize::try_from(data_offset).map_err(|_| HmdlFormatError::TensorOutOfBounds)?;
        let len = usize::try_from(data_len).map_err(|_| HmdlFormatError::TensorOutOfBounds)?;
        let end = start.checked_add(len).ok_or(HmdlFormatError::TensorOutOfBounds)?;
        if end > tensor_data.len() {
            return Err(HmdlFormatError::TensorOutOfBounds);
        }
        *range_slot = (start, end);
        descriptors.push(HmdlTensorDesc {
            id,
            dtype,
            ndims,
            dims,
            data_offset,
            data_len,
        });
    }
    if seen_mask != (1u64 << TENSOR_SPECS.len()) - 1 {
        return Err(HmdlFormatError::MissingTensor);
    }
    validate_ranges_and_padding(&mut ranges, tensor_data)?;
    Ok(HmdlParsedEnvelope {
        header,
        descriptors,
        tensor_data,
        signature,
    })
}
