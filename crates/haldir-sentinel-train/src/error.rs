//! Typed errors for `haldir-sentinel-train`.

use std::path::PathBuf;

use haldir_sentinel_proto::hmdl_format::HmdlFormatError;
use thiserror::Error;

/// Errors produced by dataset I/O, Caddy extraction, training, export, or verification.
#[derive(Debug, Error)]
pub enum TrainError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("csprng error: {0}")]
    Rng(String),
    #[error("invalid .hds dataset: {0}")]
    DatasetFormat(String),
    #[error("empty dataset: {0}")]
    EmptyDataset(&'static str),
    #[error("invalid training argument: {0}")]
    InvalidArg(String),
    #[error("non-finite loss encountered at epoch {epoch}")]
    NonFiniteLoss { epoch: usize },
    #[error("ML-DSA-65 key generation failed: {0}")]
    KeyGen(String),
    #[error("invalid ML-DSA-65 key at {}: {reason}", path.display())]
    InvalidKey { path: PathBuf, reason: String },
    #[error("ML-DSA-65 signing failed: {0}")]
    Sign(String),
    #[error("ML-DSA-65 signature verification failed")]
    SignatureInvalid,
    #[error("symlink rejected: {}", .0.display())]
    SymlinkRejected(PathBuf),
    #[error("not a regular file: {}", .0.display())]
    NotRegularFile(PathBuf),
    #[error("world-writable file rejected: {}", .0.display())]
    WorldWritable(PathBuf),
    #[error("file changed during read: {}", .0.display())]
    FileChangedDuringRead(PathBuf),
    #[error("model exceeds maximum size")]
    ModelTooLarge,
    #[error("invalid .hmdl format: {0:?}")]
    HmdlFormat(HmdlFormatError),
    #[error("non-finite f32 in tensor {tensor} at index {index}")]
    NonFiniteTensor { tensor: String, index: usize },
    #[error("negative quantization scale in tensor {tensor} at index {index}")]
    NegativeScale { tensor: String, index: usize },
}
