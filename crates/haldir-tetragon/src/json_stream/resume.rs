//! Where to go on reading a Tetragon log after a restart.
//!
//! The position is found again by the bytes in front of it, not by inode: that also works for a
//! copy made by `copytruncate`, and is not fooled by a new file that got a recycled inode.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use tracing::warn;

use super::io::file_identity;

const MINUTE_MS: u64 = 60_000;
/// Unread events older than this are not acted upon: the longest ban by default
/// (`classifier.max_ttl_secs`) would be over.
pub(super) const MAX_UNREAD_AGE_MS: u64 = 24 * 60 * MINUTE_MS;
/// How far back to read when nothing is known about the last run.
const UNKNOWN_START_AGE_MS: u64 = 10 * MINUTE_MS;
/// Tetragon may write an event some time after the moment it gives as its `time`.
const LATE_WRITE_MS: u64 = MINUTE_MS;

const SAVE_INTERVAL: Duration = Duration::from_secs(1);
const TAIL_BYTES: u64 = 512;
const MAX_RECORD_BYTES: u64 = 1_024;
const MAX_ROTATED_FILES: usize = 16;
const COMPRESSED: [&str; 4] = [".gz", ".zst", ".xz", ".bz2"];

/// Content of the position file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Position {
    /// End of the last complete line read; 0 if no line has been read yet.
    offset: u64,
    /// Hash of the up to [`TAIL_BYTES`] bytes before `offset`.
    tail: String,
    /// Everything written before this moment has been read.
    read_until_ms: u64,
}

/// An open log file and what to read of it.
pub(super) struct Segment {
    pub file: File,
    pub offset: u64,
    /// Events with an earlier `time` are skipped.
    pub not_before_ms: u64,
}

/// What to read before following the log: rotated files, oldest first, then the log itself.
#[derive(Default)]
pub(super) struct Plan {
    pub rotated: Vec<Segment>,
    pub current: Option<Segment>,
}

/// Keeps the position file up to date. Without a path it does nothing.
pub(super) struct Checkpoint {
    path: Option<PathBuf>,
    position: Position,
    known: bool,
    saved: Option<(Instant, u64)>,
    failing: bool,
}

impl Checkpoint {
    pub(super) async fn load(path: Option<PathBuf>) -> Self {
        let loaded = match &path {
            Some(path) => read_position(path).await,
            None => None,
        };
        Self {
            path,
            known: loaded.is_some(),
            position: loaded.unwrap_or_default(),
            saved: None,
            failing: false,
        }
    }

    /// Opens the log and the rotated files that may hold unread events. Fails if there is a log but
    /// it cannot be opened: call again then, as without a plan its old events would be acted upon.
    pub(super) async fn plan(&mut self, log: &Path, now_ms: u64) -> std::io::Result<Plan> {
        let position = &self.position;
        let oldest = now_ms.saturating_sub(MAX_UNREAD_AGE_MS);
        // Never in the future, whatever the clock said in the last run.
        let unread_from = if self.known {
            position.read_until_ms.min(now_ms).saturating_sub(LATE_WRITE_MS).max(oldest)
        } else {
            now_ms.saturating_sub(UNKNOWN_START_AGE_MS)
        };

        // The log is opened first: if it is rotated right now it is recognised in the listing.
        let mut current = match File::open(log).await {
            Ok(file) => Some(file),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        let mut plan = Plan::default();
        if let Some(file) = &mut current
            && position.ends_in(file).await
        {
            plan.current = segment(current, position.offset, oldest);
            return Ok(plan);
        }
        let mut rotated = rotated_files(log, current.as_ref()).await;
        let mut resumed = None;
        for (idx, (_, file)) in rotated.iter_mut().enumerate().rev() {
            if position.ends_in(file).await {
                resumed = Some(idx);
                break;
            }
        }
        if self.known && resumed.is_none() && position.offset > 0 {
            warn!(
                log = %log.display(),
                "last read position not found in the Tetragon log or its rotated files: events written since the last run may be missing"
            );
        }
        for (idx, (modified_ms, file)) in rotated.into_iter().enumerate() {
            let (offset, not_before_ms) = match resumed {
                Some(at) if idx < at => continue,
                Some(at) if idx == at => (position.offset, oldest),
                Some(_) => (0, unread_from),
                None if modified_ms < unread_from => continue,
                None => (0, unread_from),
            };
            plan.rotated.extend(segment(Some(file), offset, not_before_ms));
        }
        plan.current = segment(current, 0, unread_from);
        self.position.read_until_ms = unread_from;
        Ok(plan)
    }

    /// Records that everything written before `now_ms` has been read.
    pub(super) const fn caught_up(&mut self, now_ms: u64) {
        self.position.read_until_ms = now_ms;
    }

    /// Saves that `file` was read up to `line_end`, at most once per [`SAVE_INTERVAL`] unless
    /// `force`d. `read_pos` is where reading continues. As long as no line of a new file has been
    /// read, the position stays in the previous one, which is then found among the rotated files.
    pub(super) async fn save(&mut self, file: &mut File, line_end: u64, read_pos: u64, force: bool) {
        if self.path.is_none() {
            return;
        }
        if !force && let Some((at, offset)) = self.saved {
            let unchanged = line_end == 0 || line_end == offset;
            if unchanged || at.elapsed() < SAVE_INTERVAL {
                return;
            }
        }
        if line_end > 0 {
            let tail = tail_hash(file, line_end).await;
            if file.seek(SeekFrom::Start(read_pos)).await.is_err() {
                return;
            }
            // Fails if the file has just been truncated: the last good position stays.
            if let Some(tail) = tail {
                self.position.offset = line_end;
                self.position.tail = tail;
            }
        }
        self.write().await;
        self.saved = Some((Instant::now(), line_end));
    }

    /// Writes the position as it is.
    pub(super) async fn write(&mut self) {
        let Some(path) = &self.path else { return };
        // Replaced as a whole and not synced: after a power loss an unreadable file is ignored.
        let tmp = path.with_extension("tmp");
        let result = match serde_json::to_vec(&self.position) {
            Ok(json) => match tokio::fs::write(&tmp, json).await {
                Ok(()) => tokio::fs::rename(&tmp, path).await,
                Err(err) => Err(err),
            },
            Err(err) => Err(err.into()),
        };
        if let Err(err) = &result
            && !self.failing
        {
            warn!(error = %err, path = %path.display(), "Tetragon log position not saved: a restart may read events again");
        }
        self.failing = result.is_err();
    }
}

impl Position {
    /// Whether this position was taken in `file` (or in the file it is a copy of).
    async fn ends_in(&self, file: &mut File) -> bool {
        self.offset > 0 && tail_hash(file, self.offset).await.is_some_and(|tail| tail == self.tail)
    }
}

fn segment(file: Option<File>, offset: u64, not_before_ms: u64) -> Option<Segment> {
    file.map(|file| Segment { file, offset, not_before_ms })
}

async fn read_position(path: &Path) -> Option<Position> {
    let file = match File::open(path).await {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!(error = %err, path = %path.display(), "Tetragon log position not readable, reading recent events only");
            return None;
        }
    };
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

/// Hash of the bytes in front of `end`, or `None` if the file is shorter. Moves the read position.
async fn tail_hash(file: &mut File, end: u64) -> Option<String> {
    let len = end.min(TAIL_BYTES);
    let mut tail = vec![0; usize::try_from(len).ok()?];
    file.seek(SeekFrom::Start(end - len)).await.ok()?;
    file.read_exact(&mut tail).await.ok()?;
    Some(blake3::hash(&tail).to_hex().to_string())
}

/// `.1`, `-20260102`, `-2026-01-02T03-04-05.000.log`; not `-operator.log`, which is another log.
fn is_rotation_suffix(rest: &str) -> bool {
    rest.strip_prefix(['.', '-', '_']).is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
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
async fn rotated_files(log: &Path, current: Option<&File>) -> Vec<(u64, File)> {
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
        let is_rotated = file_name.to_str().is_some_and(|other| {
            [name, stem].iter().any(|base| other.strip_prefix(base).is_some_and(is_rotation_suffix))
                && !COMPRESSED.iter().any(|ext| other.ends_with(ext))
        });
        // `DirEntry::metadata` does not follow symbolic links.
        if is_rotated
            && let Ok(meta) = entry.metadata().await
            && meta.is_file()
            && (current_id.is_none() || file_identity(&meta) != current_id)
        {
            found.push((modified_ms(&meta), entry.path()));
        }
    }
    found.sort();
    let excess = found.len().saturating_sub(MAX_ROTATED_FILES);
    let mut files = Vec::new();
    for (modified_ms, path) in found.drain(..).skip(excess) {
        match File::open(&path).await {
            Ok(file) => files.push((modified_ms, file)),
            Err(err) => warn!(error = %err, path = %path.display(), "cannot read rotated Tetragon log"),
        }
    }
    files
}
