//! Serialization and shared low-level bounds helpers for `.hmdl` v1 envelopes.

use crate::arch::{EXPECTED_PARAM_COUNT, TENSOR_SPECS, TensorId, WINDOW_LEN};
use crate::hmdl_format::{
    HMDL_ARCH_V1, HMDL_FLAG_INT8_PER_CHANNEL, HMDL_HEADER_LEN, HMDL_HEADER_PREFIX_LEN,
    HMDL_MAGIC, HMDL_TENSOR_ALIGN, HMDL_TENSOR_DESC_LEN, HMDL_VERSION, HmdlFormatError,
    HmdlHeader, MAX_HMDL_BYTES, ML_DSA_65_SIG_LEN, compute_payload_blake3,
};

pub(crate) fn read_arr<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N], HmdlFormatError> {
    b.get(off..off + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(HmdlFormatError::TooSmall)
}

pub(crate) fn read_u16(b: &[u8], off: usize) -> Result<u16, HmdlFormatError> {
    read_arr::<2>(b, off).map(u16::from_le_bytes)
}

pub(crate) fn read_u32(b: &[u8], off: usize) -> Result<u32, HmdlFormatError> {
    read_arr::<4>(b, off).map(u32::from_le_bytes)
}

pub(crate) fn read_u64(b: &[u8], off: usize) -> Result<u64, HmdlFormatError> {
    read_arr::<8>(b, off).map(u64::from_le_bytes)
}

pub(crate) fn align_up(val: usize, align: usize) -> Result<usize, HmdlFormatError> {
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem)
            .ok_or(HmdlFormatError::ArithmeticOverflow)
    }
}

impl HmdlHeader {
    /// What the operator has to configure for this model: `haldir` compares verdicts with its own
    /// `sentinel.tarpit_threshold`, never with the value calibrated in the header.
    pub fn tarpit_threshold_advice(&self) -> String {
        // Rounded up, so that following the advice is never laxer than the calibration.
        let e4 = (u32::from(self.tarpit_prob_q16) * 10_000).div_ceil(65_535);
        // `haldir` accepts no threshold above 0.999.
        if e4 > 9_990 {
            return "no sentinel.tarpit_threshold meets the false-positive target of this model: \
                    keep sentinel.mode = \"shadow\""
                .to_owned();
        }
        format!(
            "this model is calibrated for sentinel.tarpit_threshold = 0.{e4:04}: set at least \
             that in haldir.toml, it is not read from the model"
        )
    }
}

pub(crate) fn validate_header_fields(header: &HmdlHeader) -> Result<(), HmdlFormatError> {
    if header.magic != HMDL_MAGIC {
        return Err(HmdlFormatError::InvalidMagic);
    }
    if header.version != HMDL_VERSION {
        return Err(HmdlFormatError::UnsupportedVersion);
    }
    if header.arch_id != HMDL_ARCH_V1 {
        return Err(HmdlFormatError::UnsupportedArch);
    }
    if header.flags != HMDL_FLAG_INT8_PER_CHANNEL {
        return Err(HmdlFormatError::InvalidFlags);
    }
    if header.eval_stride == 0 || usize::from(header.eval_stride) > WINDOW_LEN {
        return Err(HmdlFormatError::InvalidWindowConfig);
    }
    if header.min_window_events < 4 || usize::from(header.min_window_events) > WINDOW_LEN {
        return Err(HmdlFormatError::InvalidWindowConfig);
    }
    if header.tarpit_prob_q16 == 0 || header.shadow_prob_q16 > header.tarpit_prob_q16 {
        return Err(HmdlFormatError::InvalidThresholds);
    }
    if header.reserved != [0u8; 18] {
        return Err(HmdlFormatError::NonZeroReserved);
    }
    if header.param_count != EXPECTED_PARAM_COUNT as u32 {
        return Err(HmdlFormatError::ParamCountMismatch);
    }
    if header.tensor_count != TENSOR_SPECS.len() as u32 {
        return Err(HmdlFormatError::TensorCountMismatch);
    }
    Ok(())
}

pub(crate) fn validate_ranges_and_padding(
    ranges: &mut [(usize, usize)],
    tensor_data: &[u8],
) -> Result<(), HmdlFormatError> {
    ranges.sort_unstable_by_key(|r| r.0);
    let mut cursor = 0usize;
    for &(start, end) in ranges.iter() {
        if start < cursor {
            return Err(HmdlFormatError::OverlappingTensors);
        }
        if tensor_data
            .get(cursor..start)
            .ok_or(HmdlFormatError::TensorOutOfBounds)?
            .iter()
            .any(|&b| b != 0)
        {
            return Err(HmdlFormatError::NonZeroPadding);
        }
        cursor = end;
    }
    if tensor_data
        .get(cursor..)
        .ok_or(HmdlFormatError::TensorOutOfBounds)?
        .iter()
        .any(|&b| b != 0)
    {
        return Err(HmdlFormatError::NonZeroPadding);
    }
    Ok(())
}

fn encode_header_prefix(h: &HmdlHeader, payload_len: u64) -> [u8; HMDL_HEADER_PREFIX_LEN] {
    let mut out = [0u8; HMDL_HEADER_PREFIX_LEN];
    out[0..4].copy_from_slice(&h.magic);
    out[4..6].copy_from_slice(&h.version.to_le_bytes());
    out[6..8].copy_from_slice(&h.arch_id.to_le_bytes());
    out[8..12].copy_from_slice(&h.flags.to_le_bytes());
    out[12..20].copy_from_slice(&h.created_unix_secs.to_le_bytes());
    out[20..24].copy_from_slice(&h.param_count.to_le_bytes());
    out[24..28].copy_from_slice(&h.tensor_count.to_le_bytes());
    out[28..36].copy_from_slice(&payload_len.to_le_bytes());
    out[36..52].copy_from_slice(&h.model_id);
    out[52..54].copy_from_slice(&h.tarpit_prob_q16.to_le_bytes());
    out[54..56].copy_from_slice(&h.shadow_prob_q16.to_le_bytes());
    out[56..60].copy_from_slice(&h.anomaly_mse_q16.to_le_bytes());
    out[60] = h.min_window_events;
    out[61] = h.eval_stride;
    out[62..80].copy_from_slice(&h.reserved);
    out
}

/// Serializes canonical header + 16-byte-aligned tensor directory/data and fills `payload_len`
/// and `payload_blake3`. Append an `ML-DSA-65` signature via [`append_hmdl_signature`].
pub fn serialize_hmdl_unsigned(
    header: &HmdlHeader,
    tensors: &[(TensorId, &[u8])],
) -> Result<Vec<u8>, HmdlFormatError> {
    validate_header_fields(header)?;
    let mut ordered: [Option<&[u8]>; TENSOR_SPECS.len()] = [None; TENSOR_SPECS.len()];
    for &(id, data) in tensors {
        let idx = usize::from(id.as_u16());
        let slot = ordered.get_mut(idx).ok_or(HmdlFormatError::InvalidTensorId)?;
        if slot.is_some() {
            return Err(HmdlFormatError::DuplicateTensorId);
        }
        let expected = TENSOR_SPECS
            .get(idx)
            .and_then(|s| s.byte_len())
            .ok_or(HmdlFormatError::ArithmeticOverflow)?;
        if data.len() != expected {
            return Err(HmdlFormatError::InvalidInputTensorLength);
        }
        *slot = Some(data);
    }
    let dir_len = TENSOR_SPECS
        .len()
        .checked_mul(HMDL_TENSOR_DESC_LEN)
        .ok_or(HmdlFormatError::ArithmeticOverflow)?;
    let data_start = align_up(dir_len, HMDL_TENSOR_ALIGN)?;
    let mut data_len_total = 0usize;
    let mut offsets = [0u64; TENSOR_SPECS.len()];
    for (idx, (spec, off_slot)) in TENSOR_SPECS.iter().zip(offsets.iter_mut()).enumerate() {
        if ordered.get(idx).copied().flatten().is_none() {
            return Err(HmdlFormatError::MissingTensor);
        }
        *off_slot = data_len_total as u64;
        let blen = spec.byte_len().ok_or(HmdlFormatError::ArithmeticOverflow)?;
        let next = data_len_total
            .checked_add(blen)
            .ok_or(HmdlFormatError::ArithmeticOverflow)?;
        data_len_total = align_up(next, HMDL_TENSOR_ALIGN)?;
    }
    let payload_len = data_start
        .checked_add(data_len_total)
        .ok_or(HmdlFormatError::ArithmeticOverflow)?;
    let total_with_sig = HMDL_HEADER_LEN
        .checked_add(payload_len)
        .and_then(|v| v.checked_add(ML_DSA_65_SIG_LEN))
        .ok_or(HmdlFormatError::ArithmeticOverflow)?;
    if total_with_sig > MAX_HMDL_BYTES {
        return Err(HmdlFormatError::TooLarge);
    }
    let mut body = vec![0u8; payload_len];
    for (idx, spec) in TENSOR_SPECS.iter().enumerate() {
        let doff = idx * HMDL_TENSOR_DESC_LEN;
        let blen = spec.byte_len().ok_or(HmdlFormatError::ArithmeticOverflow)?;
        body[doff..doff + 2].copy_from_slice(&spec.id.as_u16().to_le_bytes());
        body[doff + 2] = spec.dtype.as_u8();
        body[doff + 3] = spec.ndims;
        for (d_i, &d) in spec.dims.iter().enumerate() {
            body[doff + 4 + d_i * 4..doff + 8 + d_i * 4].copy_from_slice(&d.to_le_bytes());
        }
        body[doff + 20..doff + 28].copy_from_slice(&offsets[idx].to_le_bytes());
        body[doff + 28..doff + 36].copy_from_slice(&(blen as u64).to_le_bytes());
        let src = ordered
            .get(idx)
            .copied()
            .flatten()
            .ok_or(HmdlFormatError::MissingTensor)?;
        let dst_start = data_start
            .checked_add(offsets[idx] as usize)
            .ok_or(HmdlFormatError::ArithmeticOverflow)?;
        body[dst_start..dst_start + blen].copy_from_slice(src);
    }
    let prefix = encode_header_prefix(header, payload_len as u64);
    let digest = compute_payload_blake3(&prefix, &body);
    let mut out = Vec::with_capacity(HMDL_HEADER_LEN + payload_len);
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&digest);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Appends the 3,309-byte `ML-DSA-65` trailer to an unsigned `.hmdl` buffer after verifying
/// its length matches `header.payload_len` and stays within [`MAX_HMDL_BYTES`].
pub fn append_hmdl_signature(
    mut unsigned: Vec<u8>,
    signature: &[u8; ML_DSA_65_SIG_LEN],
) -> Result<Vec<u8>, HmdlFormatError> {
    if unsigned.len() < HMDL_HEADER_LEN {
        return Err(HmdlFormatError::TooSmall);
    }
    let payload_len = usize::try_from(read_u64(&unsigned, 28)?)
        .map_err(|_| HmdlFormatError::LengthMismatch)?;
    let expected_unsigned = HMDL_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(HmdlFormatError::LengthMismatch)?;
    if unsigned.len() != expected_unsigned {
        return Err(HmdlFormatError::LengthMismatch);
    }
    let final_len = expected_unsigned
        .checked_add(ML_DSA_65_SIG_LEN)
        .ok_or(HmdlFormatError::TooLarge)?;
    if final_len > MAX_HMDL_BYTES {
        return Err(HmdlFormatError::TooLarge);
    }
    unsigned.extend_from_slice(signature);
    Ok(unsigned)
}
