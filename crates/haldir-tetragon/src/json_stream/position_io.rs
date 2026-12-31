//! Atomic checkpoint persistence, symlink-safe loading, and rotated-file ordering.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::warn;

use super::io::file_identity;

const MAX_RECORD_BYTES: u64 = 1_024;
const MAX_TEMP_ATTEMPTS: usize = 4;
const MAX_ROTATED_FILES: usize = 16;
const COMPRESSED: [&str; 4] = [".gz", ".zst", ".xz", ".bz2"];

/// Content of the position file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Position {
    /// End of the last complete line read; 0 if no line has been read yet.
    pub offset: u64,
    /// Hash of the up to `TAIL_BYTES` bytes before `offset`.
    pub tail: String,
    /// Everything written before this moment has been read.
    pub read_until_ms: u64,
}

fn unique_temp_path(path: &Path) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let mut hasher = blake3::Hasher::new();
    hasher.update(&pid.to_le_bytes());
    hasher.update(&seq.to_le_bytes());
    hasher.update(&nanos.to_le_bytes());
    hasher.update(path.as_os_str().as_encoded_bytes());
    let tag = hasher.finalize().to_hex();
    let short = tag.as_str().get(..16).unwrap_or("0");
    dir.join(format!(".haldir-pos.{pid}.{seq}.{short}.tmp"))
}

/// Atomically writes `position` to `path` via an exclusive (`O_CREAT | O_EXCL`), `0600` sibling
/// temp file and `rename`, cleaning up the temp file on any failure.
pub(super) async fn write_position_atomic(path: &Path, position: &Position) -> std::io::Result<()> {
    let json = serde_json::to_vec(position).map_err(std::io::Error::from)?;
    let mut last_err = None;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let tmp = unique_temp_path(path);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = match opts.open(&tmp).await {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => return Err(err),
        };
        let written = async {
            file.write_all(&json).await?;
            file.flush().await?;
            let _ = file.sync_all().await;
            Ok::<(), std::io::Error>(())
        }
        .await;
        drop(file);
        if let Err(err) = written {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(err);
        }
        if let Err(err) = tokio::fs::rename(&tmp, path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(err);
        }
        return Ok(());
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique position temp file",
        )
    }))
}

/// Loads `Position` only if `path` is a regular file (never following symlinks or FIFOs) and its
/// identity matches before and after `open`.
pub(super) async fn read_position(path: &Path) -> Option<Position> {
    let pre_meta = match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!(error = %err, path = %path.display(), "Tetragon log position not readable, reading recent events only");
            return None;
        }
    };
    if !pre_meta.is_file() {
        warn!(path = %path.display(), "Tetragon log position is not a regular file, reading recent events only");
        return None;
    }
    let file = match File::open(path).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!(error = %err, path = %path.display(), "Tetragon log position not readable, reading recent events only");
            return None;
        }
    };
    let post_meta = match file.metadata().await {
        Ok(meta) => meta,
        Err(err) => {
            warn!(error = %err, path = %path.display(), "Tetragon log position metadata unreadable, reading recent events only");
            return None;
        }
    };
    if !post_meta.is_file() || file_identity(&post_meta) != file_identity(&pre_meta) {
        warn!(path = %path.display(), "Tetragon log position changed during open or is not a regular file, reading recent events only");
        return None;
    }
    let mut raw = Vec::new();
    let read = file.take(MAX_RECORD_BYTES).read_to_end(&mut raw).await;
    let parsed = read.map_err(serde_json::Error::io).and_then(|_| serde_json::from_slice(&raw));
    match parsed {
        Ok(position) => Some(position),
        Err(err) => {
            warn!(error = %err, path = %path.display(), "Tetragon log position damaged, reading recent events only");
            None
        }
    }
}

/// Pure dot-numeric rotation suffix (`.1`, `.2`, `.10`), excluding 8+ digit date stamps.
fn numeric_rotation_suffix(name: &str, stem: &str, other: &str) -> Option<u64> {
    let rest = other.strip_prefix(name).or_else(|| other.strip_prefix(stem))?;
    let digits = rest.strip_prefix('.')?;
    if !digits.is_empty() && digits.len() < 8 && digits.bytes().all(|b| b.is_ascii_digit()) {
        digits.parse::<u64>().ok()
    } else {
        None
    }
}

/// Total-order sort key (oldest to newest) for rotated log files. On equal `modified_ms`, pure
/// numeric rotation suffixes (`.10`, `.2`, `.1`) sort descending numerically while date-stamped
/// suffixes remain ascending.
fn rotated_sort_key(
    modified: u64,
    name: &str,
    stem: &str,
    other: &str,
    path: PathBuf,
) -> (u64, u8, u64, PathBuf) {
    match numeric_rotation_suffix(name, stem, other) {
        Some(num) => (modified, 1, u64::MAX - num, path),
        None => (modified, 0, 0, path),
    }
}

/// `.1`, `-20260102`, `-2026-01-02T03-04-05.000.log`; not `-operator.log`, which is another log.
fn is_rotation_suffix(rest: &str) -> bool {
    rest.strip_prefix(['.', '-', '_'])
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

fn modified_ms(meta: &std::fs::Metadata) -> u64 {
    let modified = meta.modified().ok().and_then(|at| at.duration_since(UNIX_EPOCH).ok());
    modified.map_or(0, |at| u64::try_from(at.as_millis()).unwrap_or(u64::MAX))
}

/// The files that were `log` after the reader left `left` and before `current`, oldest first.
pub(super) async fn rotated_since(log: &Path, current: &File, left: Option<File>) -> Vec<File> {
    let mut unread = Vec::new();
    let Some(left) = left else { return unread };
    let Ok(left) = left.metadata().await else { return unread };
    for (modified, file) in rotated_files(log, Some(current)).await {
        if file.metadata().await.is_ok_and(|meta| file_identity(&meta) == file_identity(&left)) {
            unread.clear();
        } else if modified >= modified_ms(&left) {
            unread.push(file); // Judged by time, as `left` may be gone: compressed or deleted.
        }
    }
    unread
}

/// The newest [`MAX_ROTATED_FILES`] uncompressed files rotated from `log`, with their modification
/// times, oldest first.
pub(super) async fn rotated_files(log: &Path, current: Option<&File>) -> Vec<(u64, File)> {
    let (Some(dir), Some(name)) = (log.parent(), log.file_name().and_then(|n| n.to_str())) else {
        return Vec::new();
    };
    let stem = log.file_stem().and_then(|s| s.to_str()).unwrap_or(name);
    let current_id = match current {
        Some(file) => file.metadata().await.ok().as_ref().and_then(file_identity),
        None => None,
    };
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        Err(err) => {
            warn!(error = %err, dir = %dir.display(), "cannot look for rotated Tetragon logs");
            return Vec::new();
        }
    };
    let mut found = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let file_name = entry.file_name();
        let Some(other) = file_name.to_str() else { continue };
        let is_rotated = [name, stem]
            .iter()
            .any(|base| other.strip_prefix(base).is_some_and(is_rotation_suffix))
            && !COMPRESSED.iter().any(|ext| other.ends_with(ext));
        // `DirEntry::metadata` does not follow symbolic links.
        if is_rotated
            && let Ok(meta) = entry.metadata().await
            && meta.is_file()
            && (current_id.is_none() || file_identity(&meta) != current_id)
        {
            let modified = modified_ms(&meta);
            let key = rotated_sort_key(modified, name, stem, other, entry.path());
            found.push((key, modified));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    let excess = found.len().saturating_sub(MAX_ROTATED_FILES);
    let mut files = Vec::new();
    for ((_, _, _, path), modified_ms) in found.drain(..).skip(excess) {
        match File::open(&path).await {
            Ok(file) => files.push((modified_ms, file)),
            Err(err) => warn!(error = %err, path = %path.display(), "cannot read rotated Tetragon log"),
        }
    }
    files
}
