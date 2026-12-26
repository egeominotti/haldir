//! `ML-DSA-65` keygen (`0600` `.sk` + `.pk`), signed `.hmdl` v1 writer, and verifier.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use fips204::ml_dsa_65::{self, PK_LEN, PrivateKey, PublicKey, SIG_LEN, SK_LEN};
use fips204::traits::{SerDes, Signer, Verifier};
use haldir_sentinel_proto::arch::{EXPECTED_PARAM_COUNT, TENSOR_SPECS, TensorId, WINDOW_LEN};
use haldir_sentinel_proto::hmdl_format::{
    HMDL_ARCH_V1, HMDL_FLAG_INT8_PER_CHANNEL, HMDL_HEADER_LEN, HMDL_MAGIC, HMDL_SIG_DOMAIN,
    HMDL_VERSION, HmdlDtype, HmdlFormatError, HmdlHeader, MAX_HMDL_BYTES, ML_DSA_65_SIG_LEN,
    append_hmdl_signature, parse_hmdl_envelope, parse_hmdl_header_and_sig, serialize_hmdl_unsigned,
};

use crate::error::TrainError;
use crate::quantize::{CalibrationMetrics, QuantizedModel};

const _: () = assert!(SIG_LEN == ML_DSA_65_SIG_LEN);
const SIG_MSG_LEN: usize = HMDL_SIG_DOMAIN.len() + HMDL_HEADER_LEN;
pub const PK_FILE_NAME: &str = "sentinel-model-mldsa65.pk";
pub const SK_FILE_NAME: &str = "sentinel-model-mldsa65.sk";

fn check_regular_file(path: &Path, reject_world_writable: bool) -> Result<fs::Metadata, TrainError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(TrainError::SymlinkRejected(path.to_path_buf()));
    }
    if !meta.file_type().is_file() {
        return Err(TrainError::NotRegularFile(path.to_path_buf()));
    }
    #[cfg(unix)]
    if reject_world_writable && (meta.permissions().mode() & 0o002 != 0) {
        return Err(TrainError::WorldWritable(path.to_path_buf()));
    }
    Ok(meta)
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), TrainError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts.open(&tmp)?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()?;
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    drop(file);
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Generates a fresh FIPS 204 `ML-DSA-65` signing keypair (`sentinel-model-mldsa65.{pk,sk}`).
/// The secret key file is created with mode `0600` on Unix. Fails if either file already exists: a
/// replaced signing key cannot be recovered.
pub fn keygen_to_dir(out_dir: &Path) -> Result<(PathBuf, PathBuf), TrainError> {
    fs::create_dir_all(out_dir)?;
    let pk_path = out_dir.join(PK_FILE_NAME);
    let sk_path = out_dir.join(SK_FILE_NAME);
    for path in [&pk_path, &sk_path] {
        if fs::symlink_metadata(path).is_ok() {
            return Err(TrainError::InvalidArg(format!(
                "{} already exists; choose another --out-dir, or move the old key pair away first",
                path.display()
            )));
        }
    }
    let (pk, sk) = ml_dsa_65::try_keygen().map_err(|e| TrainError::KeyGen(e.to_owned()))?;
    write_atomic(&pk_path, &pk.into_bytes(), 0o644)?;
    write_atomic(&sk_path, &sk.into_bytes(), 0o600)?;
    Ok((pk_path, sk_path))
}

/// Validates `min_window_events in 4..=32` and `eval_stride in 1..=32`.
pub fn validate_window_header_args(
    min_window_events: u8,
    eval_stride: u8,
) -> Result<(), TrainError> {
    if !(4..=WINDOW_LEN as u8).contains(&min_window_events) {
        return Err(TrainError::InvalidArg(format!(
            "min_window_events must be in 4..={WINDOW_LEN}, got {min_window_events}"
        )));
    }
    if !(1..=WINDOW_LEN as u8).contains(&eval_stride) {
        return Err(TrainError::InvalidArg(format!(
            "eval_stride must be in 1..={WINDOW_LEN}, got {eval_stride}"
        )));
    }
    Ok(())
}

/// Fail-closed preflight check confirming `path` is a regular 4,032-byte `ML-DSA-65` secret key.
pub fn validate_sk_file(path: &Path) -> Result<(), TrainError> {
    let _ = read_sk_file(path)?;
    Ok(())
}

fn read_sk_file(path: &Path) -> Result<PrivateKey, TrainError> {
    let meta = check_regular_file(path, true)?;
    if meta.len() != SK_LEN as u64 {
        return Err(TrainError::InvalidKey {
            path: path.to_path_buf(),
            reason: format!("expected {SK_LEN} bytes, got {}", meta.len()),
        });
    }
    let mut buf = Vec::with_capacity(SK_LEN + 1);
    File::open(path)?.take((SK_LEN + 1) as u64).read_to_end(&mut buf)?;
    let arr: [u8; SK_LEN] = buf.as_slice().try_into().map_err(|_| TrainError::InvalidKey {
        path: path.to_path_buf(),
        reason: format!("expected {SK_LEN} bytes, got {}", buf.len()),
    })?;
    PrivateKey::try_from_bytes(arr).map_err(|e| TrainError::InvalidKey {
        path: path.to_path_buf(),
        reason: e.to_owned(),
    })
}

fn is_scale_tensor(id: TensorId) -> bool {
    matches!(
        id,
        TensorId::InProjScale
            | TensorId::B0DwScale
            | TensorId::B0PwScale
            | TensorId::B1DwScale
            | TensorId::B1PwScale
            | TensorId::B2DwScale
            | TensorId::B2PwScale
            | TensorId::B3DwScale
            | TensorId::B3PwScale
            | TensorId::Trunk1Scale
            | TensorId::Trunk2Scale
            | TensorId::Trunk3Scale
            | TensorId::ClsHeadScale
            | TensorId::AeEncScale
            | TensorId::AeDecScale
    )
}

/// Serializes, BLAKE3-digests, signs with `ML-DSA-65`, and atomically writes a `.hmdl` v1 model.
pub fn write_signed_hmdl(
    quantized: &QuantizedModel,
    metrics: &CalibrationMetrics,
    sk_path: &Path,
    out_path: &Path,
    min_window_events: u8,
    eval_stride: u8,
    created_unix_secs: u64,
) -> Result<HmdlHeader, TrainError> {
    validate_window_header_args(min_window_events, eval_stride)?;
    let sk = read_sk_file(sk_path)?;
    let tensors = quantized.to_tensor_bytes();
    let mut id_hasher = blake3::Hasher::new();
    id_hasher.update(&created_unix_secs.to_le_bytes());
    id_hasher.update(&metrics.tarpit_prob_q16.to_le_bytes());
    id_hasher.update(&metrics.shadow_prob_q16.to_le_bytes());
    id_hasher.update(&metrics.anomaly_mse_q16.to_le_bytes());
    for (_, data) in &tensors {
        id_hasher.update(data);
    }
    let id_digest = id_hasher.finalize();
    let mut model_id = [0u8; 16];
    model_id.copy_from_slice(&id_digest.as_bytes()[..16]);

    let header = HmdlHeader {
        magic: HMDL_MAGIC,
        version: HMDL_VERSION,
        arch_id: HMDL_ARCH_V1,
        flags: HMDL_FLAG_INT8_PER_CHANNEL,
        created_unix_secs,
        param_count: EXPECTED_PARAM_COUNT as u32,
        tensor_count: TENSOR_SPECS.len() as u32,
        payload_len: 0,
        model_id,
        tarpit_prob_q16: metrics.tarpit_prob_q16,
        shadow_prob_q16: metrics.shadow_prob_q16,
        anomaly_mse_q16: metrics.anomaly_mse_q16,
        min_window_events,
        eval_stride,
        reserved: [0u8; 18],
        payload_blake3: [0u8; 32],
    };

    let refs: Vec<(TensorId, &[u8])> = tensors.iter().map(|(id, b)| (*id, b.as_slice())).collect();
    let unsigned = serialize_hmdl_unsigned(&header, &refs).map_err(TrainError::HmdlFormat)?;
    let mut msg = [0u8; SIG_MSG_LEN];
    msg[..HMDL_SIG_DOMAIN.len()].copy_from_slice(HMDL_SIG_DOMAIN);
    msg[HMDL_SIG_DOMAIN.len()..].copy_from_slice(&unsigned[..HMDL_HEADER_LEN]);
    let sig = sk.try_sign(&msg, &[]).map_err(|e| TrainError::Sign(e.to_owned()))?;
    let signed = append_hmdl_signature(unsigned, &sig).map_err(TrainError::HmdlFormat)?;
    write_atomic(out_path, &signed, 0o644)?;
    let (parsed_hdr, _, _) = parse_hmdl_header_and_sig(&signed).map_err(TrainError::HmdlFormat)?;
    Ok(parsed_hdr)
}

/// Fail-closed verifier for `.hmdl` v1 artifacts using raw 1,952-byte `ML-DSA-65` `.pk`.
pub fn verify_hmdl_file(model_path: &Path, pk_path: &Path) -> Result<HmdlHeader, TrainError> {
    let pk_meta = check_regular_file(pk_path, true)?;
    if pk_meta.len() != PK_LEN as u64 {
        return Err(TrainError::InvalidKey {
            path: pk_path.to_path_buf(),
            reason: format!("expected {PK_LEN} bytes, got {}", pk_meta.len()),
        });
    }
    let mut pk_buf = Vec::with_capacity(PK_LEN + 1);
    File::open(pk_path)?.take((PK_LEN + 1) as u64).read_to_end(&mut pk_buf)?;
    let pk_arr: [u8; PK_LEN] = pk_buf.as_slice().try_into().map_err(|_| TrainError::InvalidKey {
        path: pk_path.to_path_buf(),
        reason: format!("expected {PK_LEN} bytes, got {}", pk_buf.len()),
    })?;
    let pk = PublicKey::try_from_bytes(pk_arr).map_err(|e| TrainError::InvalidKey {
        path: pk_path.to_path_buf(),
        reason: e.to_owned(),
    })?;

    let m_meta = check_regular_file(model_path, true)?;
    if m_meta.len() > MAX_HMDL_BYTES as u64 {
        return Err(TrainError::ModelTooLarge);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(m_meta.len()).unwrap_or(0));
    File::open(model_path)?
        .take((MAX_HMDL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_HMDL_BYTES {
        return Err(TrainError::ModelTooLarge);
    }

    let (header, _body, sig_slice) =
        parse_hmdl_header_and_sig(&bytes).map_err(TrainError::HmdlFormat)?;
    let sig_arr: [u8; SIG_LEN] = sig_slice
        .try_into()
        .map_err(|_| TrainError::HmdlFormat(HmdlFormatError::LengthMismatch))?;
    let mut msg = [0u8; SIG_MSG_LEN];
    msg[..HMDL_SIG_DOMAIN.len()].copy_from_slice(HMDL_SIG_DOMAIN);
    msg[HMDL_SIG_DOMAIN.len()..].copy_from_slice(&bytes[..HMDL_HEADER_LEN]);
    if !pk.verify(&msg, &sig_arr, &[]) {
        return Err(TrainError::SignatureInvalid);
    }

    let env = parse_hmdl_envelope(&bytes).map_err(TrainError::HmdlFormat)?;
    for spec in &TENSOR_SPECS {
        if spec.dtype != HmdlDtype::F32 {
            continue;
        }
        let raw = env
            .tensor_bytes(spec.id)
            .ok_or(TrainError::HmdlFormat(HmdlFormatError::MissingTensor))?;
        let check_scale = is_scale_tensor(spec.id);
        for (index, &arr) in raw.as_chunks::<4>().0.iter().enumerate() {
            let val = f32::from_le_bytes(arr);
            if !val.is_finite() {
                return Err(TrainError::NonFiniteTensor {
                    tensor: format!("{:?}", spec.id),
                    index,
                });
            }
            if check_scale && val < 0.0 {
                return Err(TrainError::NegativeScale {
                    tensor: format!("{:?}", spec.id),
                    index,
                });
            }
        }
    }
    Ok(header)
}
