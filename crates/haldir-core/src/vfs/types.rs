use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum mutable overlay entries (files, directories, and base tombstones) per session.
pub const MAX_VFS_INODES: usize = 256;
/// Maximum byte length of a single file stored in the mutable overlay (64 KiB).
pub const MAX_VFS_FILE_BYTES: usize = 65_536;
/// Maximum aggregate byte length of all mutable overlay files and of the names of new entries (1 MiB).
pub const MAX_VFS_OVERLAY_BYTES: usize = 1_048_576;
/// Maximum directory depth allowed for any normalized VFS path.
pub const MAX_VFS_PATH_DEPTH: usize = 16;
/// Longest name of one file or directory, as on Linux (`NAME_MAX`).
pub const MAX_VFS_NAME_BYTES: usize = 255;
/// Longest path, as on Linux (`PATH_MAX`). No path within the two limits above is longer.
pub const MAX_VFS_PATH_BYTES: usize = 4096;

/// Serializable mutation record persisted by `haldir-storage` and returned by `haldir-llm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum VfsDelta {
    WriteFile { path: String, content: String },
    Mkdir { path: String },
    Remove { path: String },
    /// Of all changes before it, in the same order: the time in seconds since 1970.
    Times { at: Vec<u64> },
}

/// Quota or path validation error returned when mutating [`VirtualFs`](super::VirtualFs).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VfsQuotaError {
    #[error("inode quota exceeded (max {max})")]
    InodeLimitExceeded { max: usize },
    #[error("file size quota exceeded: {len} bytes (max {max})")]
    FileTooLarge { len: usize, max: usize },
    #[error("total overlay byte quota exceeded: {total} bytes (max {max})")]
    OverlayTooLarge { total: usize, max: usize },
    #[error("path depth quota exceeded: {depth} (max {max})")]
    PathDepthExceeded { depth: usize, max: usize },
    #[error("name too long: {len} bytes (max {max})")]
    NameTooLong { len: usize, max: usize },
    #[error("invalid path: {path}")]
    InvalidPath { path: String },
    #[error("invalid operation on path: {path}")]
    InvalidOperation { path: String },
}

pub(super) const NO_SUCH_FILE: &str = "No such file or directory";
pub(super) const NOT_A_DIRECTORY: &str = "Not a directory";
pub(super) const IS_A_DIRECTORY: &str = "Is a directory";
pub(super) const PERMISSION_DENIED: &str = "Permission denied";

impl VfsQuotaError {
    /// The text a Linux command prints for this failure. Shell output must use it instead of
    /// `Display`, whose wording exists in no other system and would give the honeypot away.
    pub(super) const fn errno_text(&self) -> &'static str {
        match self {
            Self::InodeLimitExceeded { .. }
            | Self::FileTooLarge { .. }
            | Self::OverlayTooLarge { .. } => "Disk quota exceeded",
            Self::PathDepthExceeded { .. } | Self::NameTooLong { .. } => "File name too long",
            Self::InvalidPath { .. } => NO_SUCH_FILE,
            Self::InvalidOperation { .. } => NOT_A_DIRECTORY,
        }
    }
}

/// Output produced by a Tier 0 deterministic shell builtin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

/// Result of routing a shell command through [`VirtualFs::execute_builtin`](super::VirtualFs::execute_builtin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuiltinResult {
    Handled(ShellOutput),
    NeedsLlm,
}

/// Pure checked quota validator for overlay file writes.
///
/// Returns `Ok((next_inodes, next_overlay_bytes))` only when every VFS cap is satisfied
/// without integer overflow or underflow.
pub const fn validate_overlay_write(
    inodes: usize,
    old_file_bytes: usize,
    new_file_bytes: usize,
    current_overlay_bytes: usize,
    depth: usize,
    is_new_inode: bool,
) -> Result<(usize, usize), VfsQuotaError> {
    if depth > MAX_VFS_PATH_DEPTH {
        return Err(VfsQuotaError::PathDepthExceeded {
            depth,
            max: MAX_VFS_PATH_DEPTH,
        });
    }
    if new_file_bytes > MAX_VFS_FILE_BYTES {
        return Err(VfsQuotaError::FileTooLarge {
            len: new_file_bytes,
            max: MAX_VFS_FILE_BYTES,
        });
    }
    let next_inodes = if is_new_inode {
        let Some(next) = inodes.checked_add(1) else {
            return Err(VfsQuotaError::InodeLimitExceeded {
                max: MAX_VFS_INODES,
            });
        };
        if next > MAX_VFS_INODES {
            return Err(VfsQuotaError::InodeLimitExceeded {
                max: MAX_VFS_INODES,
            });
        }
        next
    } else {
        if inodes > MAX_VFS_INODES {
            return Err(VfsQuotaError::InodeLimitExceeded {
                max: MAX_VFS_INODES,
            });
        }
        inodes
    };
    let Some(base_bytes) = current_overlay_bytes.checked_sub(old_file_bytes) else {
        return Err(VfsQuotaError::OverlayTooLarge {
            total: current_overlay_bytes,
            max: MAX_VFS_OVERLAY_BYTES,
        });
    };
    let Some(next_bytes) = base_bytes.checked_add(new_file_bytes) else {
        return Err(VfsQuotaError::OverlayTooLarge {
            total: usize::MAX,
            max: MAX_VFS_OVERLAY_BYTES,
        });
    };
    if next_bytes > MAX_VFS_OVERLAY_BYTES {
        return Err(VfsQuotaError::OverlayTooLarge {
            total: next_bytes,
            max: MAX_VFS_OVERLAY_BYTES,
        });
    }
    Ok((next_inodes, next_bytes))
}
