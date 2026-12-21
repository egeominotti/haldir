//! Fail-closed `.hmdl` v1 file loader and NIST FIPS 204 `ML-DSA-65` verifier.
//!
//! Signed message format: `HMDL_SIG_DOMAIN || header[0..112]` with empty FIPS 204 context (`&[]`).

use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use fips204::ml_dsa_65::{PK_LEN, PublicKey, SIG_LEN};
use fips204::traits::{SerDes, Verifier};
use haldir_sentinel_proto::arch::{TENSOR_SPECS, TensorId};
use haldir_sentinel_proto::hmdl_format::{
    HMDL_HEADER_LEN, HMDL_SIG_DOMAIN, HmdlDtype, HmdlFormatError, HmdlHeader, HmdlParsedEnvelope,
    MAX_HMDL_BYTES, ML_DSA_65_SIG_LEN, parse_hmdl_envelope, parse_hmdl_header_and_sig,
};

const _: () = assert!(SIG_LEN == ML_DSA_65_SIG_LEN);
const SIG_MSG_LEN: usize = HMDL_SIG_DOMAIN.len() + HMDL_HEADER_LEN;

/// Errors returned while validating `.pk` / `.hmdl` files or verifying model integrity.
#[derive(Debug)]
pub enum HmdlLoadError {
    Io(std::io::Error),
    SymlinkRejected,
    NotRegularFile,
    WorldWritable,
    FileChangedDuringRead,
    InvalidPublicKeyLength(usize),
    InvalidPublicKey,
    ModelTooLarge,
    Format(HmdlFormatError),
    SignatureInvalid,
    NonFiniteFloat { tensor: TensorId, index: usize },
    NegativeScale { tensor: TensorId, index: usize },
    TensorMissing(TensorId),
    TensorLengthMismatch { tensor: TensorId, expected: usize, actual: usize },
}

impl From<std::io::Error> for HmdlLoadError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl fmt::Display for HmdlLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "i/o error: {err}"),
            Self::SymlinkRejected => f.write_str("symlink rejected"),
            Self::NotRegularFile => f.write_str("path is not a regular file"),
            Self::WorldWritable => f.write_str("file must not be world-writable"),
            Self::FileChangedDuringRead => f.write_str("file changed during read"),
            Self::InvalidPublicKeyLength(got) => {
                write!(f, "invalid ML-DSA-65 public key length: expected {PK_LEN}, got {got}")
            }
            Self::InvalidPublicKey => f.write_str("invalid ML-DSA-65 public key encoding"),
            Self::ModelTooLarge => write!(f, "model exceeds max size of {MAX_HMDL_BYTES} bytes"),
            Self::Format(err) => write!(f, "invalid .hmdl format: {err:?}"),
            Self::SignatureInvalid => f.write_str("ML-DSA-65 signature verification failed"),
            Self::NonFiniteFloat { tensor, index } => {
                write!(f, "non-finite f32 in tensor {tensor:?} at index {index}")
            }
            Self::NegativeScale { tensor, index } => {
                write!(f, "negative scale in tensor {tensor:?} at index {index}")
            }
            Self::TensorMissing(tensor) => write!(f, "missing tensor {tensor:?}"),
            Self::TensorLengthMismatch {
                tensor,
                expected,
                actual,
            } => write!(
                f,
                "tensor {tensor:?} length mismatch: expected {expected}, got {actual}"
            ),
        }
    }
}

impl Error for HmdlLoadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// Capability token proving `.hmdl` header, `ML-DSA-65` signature, BLAKE3 digest,
/// tensor layout, and float finiteness/scale invariants all passed verification.
#[derive(Debug, Clone)]
pub struct VerifiedHmdl {
    header: HmdlHeader,
    bytes: Vec<u8>,
}

impl VerifiedHmdl {
    /// Returns the verified 112-byte `.hmdl` header metadata.
    pub fn header(&self) -> &HmdlHeader {
        &self.header
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub(crate) fn is_scale_tensor(id: TensorId) -> bool {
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

fn check_metadata(meta: &fs::Metadata) -> Result<(), HmdlLoadError> {
    if meta.file_type().is_symlink() {
        return Err(HmdlLoadError::SymlinkRejected);
    }
    if !meta.file_type().is_file() {
        return Err(HmdlLoadError::NotRegularFile);
    }
    #[cfg(unix)]
    if meta.permissions().mode() & 0o002 != 0 {
        return Err(HmdlLoadError::WorldWritable);
    }
    Ok(())
}

fn open_checked_regular(path: &Path) -> Result<(File, fs::Metadata), HmdlLoadError> {
    let pre = fs::symlink_metadata(path)?;
    check_metadata(&pre)?;
    let file = File::open(path)?;
    let post = file.metadata()?;
    check_metadata(&post)?;
    #[cfg(unix)]
    if pre.dev() != post.dev() || pre.ino() != post.ino() {
        return Err(HmdlLoadError::FileChangedDuringRead);
    }
    Ok((file, post))
}

fn read_pk_file(path: &Path) -> Result<[u8; PK_LEN], HmdlLoadError> {
    let (file, meta) = open_checked_regular(path)?;
    let expected = PK_LEN as u64;
    if meta.len() != expected {
        let got = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        return Err(HmdlLoadError::InvalidPublicKeyLength(got));
    }
    let mut buf = Vec::with_capacity(PK_LEN + 1);
    file.take(expected + 1).read_to_end(&mut buf)?;
    <[u8; PK_LEN]>::try_from(buf.as_slice())
        .map_err(|_| HmdlLoadError::InvalidPublicKeyLength(buf.len()))
}

fn read_model_file(path: &Path) -> Result<Vec<u8>, HmdlLoadError> {
    let (file, meta) = open_checked_regular(path)?;
    let max_bytes = MAX_HMDL_BYTES as u64;
    if meta.len() > max_bytes {
        return Err(HmdlLoadError::ModelTooLarge);
    }
    let cap = usize::try_from(meta.len()).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() > MAX_HMDL_BYTES {
        return Err(HmdlLoadError::ModelTooLarge);
    }
    Ok(buf)
}

fn validate_f32_tensors(env: &HmdlParsedEnvelope<'_>) -> Result<(), HmdlLoadError> {
    for spec in &TENSOR_SPECS {
        if spec.dtype != HmdlDtype::F32 {
            continue;
        }
        let raw = env
            .tensor_bytes(spec.id)
            .ok_or(HmdlLoadError::TensorMissing(spec.id))?;
        let check_scale = is_scale_tensor(spec.id);
        for (index, &arr) in raw.as_chunks::<4>().0.iter().enumerate() {
            let val = f32::from_le_bytes(arr);
            if !val.is_finite() {
                return Err(HmdlLoadError::NonFiniteFloat {
                    tensor: spec.id,
                    index,
                });
            }
            if check_scale && val < 0.0 {
                return Err(HmdlLoadError::NegativeScale {
                    tensor: spec.id,
                    index,
                });
            }
        }
    }
    Ok(())
}

fn verify_hmdl_inner(bytes: &[u8], pk: &[u8]) -> Result<HmdlHeader, HmdlLoadError> {
    let pk_arr = <[u8; PK_LEN]>::try_from(pk)
        .map_err(|_| HmdlLoadError::InvalidPublicKeyLength(pk.len()))?;
    // 1. Validate header and exact total length with zero tensor allocation.
    let (header, _body, sig_slice) =
        parse_hmdl_header_and_sig(bytes).map_err(HmdlLoadError::Format)?;
    // 2. Verify ML-DSA-65 signature over domain || header[0..112] BEFORE parsing tensors.
    let header_bytes = bytes
        .get(..HMDL_HEADER_LEN)
        .ok_or(HmdlLoadError::Format(HmdlFormatError::TooSmall))?;
    let sig_arr = <[u8; SIG_LEN]>::try_from(sig_slice)
        .map_err(|_| HmdlLoadError::Format(HmdlFormatError::LengthMismatch))?;
    let public_key =
        PublicKey::try_from_bytes(pk_arr).map_err(|_| HmdlLoadError::InvalidPublicKey)?;
    let mut msg = [0u8; SIG_MSG_LEN];
    msg[..HMDL_SIG_DOMAIN.len()].copy_from_slice(HMDL_SIG_DOMAIN);
    msg[HMDL_SIG_DOMAIN.len()..].copy_from_slice(header_bytes);
    if !public_key.verify(&msg, &sig_arr, &[]) {
        return Err(HmdlLoadError::SignatureInvalid);
    }
    // 3. Verify constant-time BLAKE3 digest and exact 53-tensor directory/padding layout.
    let env = parse_hmdl_envelope(bytes).map_err(HmdlLoadError::Format)?;
    // 4. Reject any NaN/Inf float or negative quantization scale fail-closed.
    validate_f32_tensors(&env)?;
    Ok(header)
}

/// Verifies raw `.hmdl` bytes against a raw 1,952-byte `ML-DSA-65` public key.
pub fn verify_hmdl_bytes(bytes: &[u8], pk: &[u8]) -> Result<VerifiedHmdl, HmdlLoadError> {
    let header = verify_hmdl_inner(bytes, pk)?;
    Ok(VerifiedHmdl {
        header,
        bytes: bytes.to_vec(),
    })
}

/// Safely loads and verifies a `.hmdl` model and raw 1,952-byte `.pk` file from disk.
pub fn load_verified_hmdl(model_path: &Path, pk_path: &Path) -> Result<VerifiedHmdl, HmdlLoadError> {
    let pk = read_pk_file(pk_path)?;
    let bytes = read_model_file(model_path)?;
    let header = verify_hmdl_inner(&bytes, &pk)?;
    Ok(VerifiedHmdl { header, bytes })
}
