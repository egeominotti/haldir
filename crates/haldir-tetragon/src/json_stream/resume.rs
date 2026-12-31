//! Where to go on reading a Tetragon log after a restart.
//!
//! The position is found again by the bytes in front of it, not by inode: that also works for a
//! copy made by `copytruncate`, and is not fooled by a new file that got a recycled inode.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use tracing::warn;

use super::io::file_identity;
use super::position_io::{Position, read_position, rotated_files, write_position_atomic};
pub(super) use super::position_io::rotated_since;

const MINUTE_MS: u64 = 60_000;
/// Unread events older than this are not acted upon: the longest ban by default
/// (`classifier.max_ttl_secs`) would be over.
pub(super) const MAX_UNREAD_AGE_MS: u64 = 24 * 60 * MINUTE_MS;
/// How far back to read when nothing is known about the last run.
const UNKNOWN_START_AGE_MS: u64 = 10 * MINUTE_MS;
/// Tetragon may write an event some time after the moment it gives as its `time`.
const LATE_WRITE_MS: u64 = MINUTE_MS;

const SAVE_INTERVAL: Duration = Duration::from_secs(1);
/// Persist advancing `read_until_ms` periodically even when no new log lines arrive.
const READ_UNTIL_FLUSH_MS: u64 = 10_000;
const TAIL_BYTES: u64 = 512;

struct SavedState {
    at: Instant,
    offset: u64,
    tail: String,
    read_until_ms: u64,
    file_id: Option<(u64, u64)>,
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
    saved: Option<SavedState>,
    dirty_file: bool,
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
            dirty_file: false,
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

    /// Marks that the reader switched to a new or truncated log file so the next complete line
    /// updates the tail hash even if it lands at the previous byte offset.
    pub(super) const fn file_changed(&mut self) {
        self.dirty_file = true;
    }

    /// Saves that `file` was read up to `line_end`, at most once per [`SAVE_INTERVAL`] unless
    /// `force`d. `read_pos` is where reading continues. As long as no line of a new file has been
    /// read, the position stays in the previous one, which is then found among the rotated files.
    pub(super) async fn save(&mut self, file: &mut File, line_end: u64, read_pos: u64, force: bool) {
        if self.path.is_none() {
            return;
        }
        let file_id = file.metadata().await.ok().as_ref().and_then(file_identity);
        let (pos_changed, read_until_stale) = match &self.saved {
            None => (line_end > 0, self.position.read_until_ms > 0),
            Some(saved) => {
                let pos = line_end > 0
                    && (self.dirty_file || line_end != saved.offset || file_id != saved.file_id);
                let read_until = self.position.read_until_ms > saved.read_until_ms
                    && (saved.read_until_ms == 0
                        || self.position.read_until_ms.saturating_sub(saved.read_until_ms)
                            >= READ_UNTIL_FLUSH_MS);
                (pos, read_until)
            }
        };
        if !force
            && let Some(saved) = &self.saved
            && ((!pos_changed && !read_until_stale) || saved.at.elapsed() < SAVE_INTERVAL)
        {
            return;
        }
        if line_end > 0 && (force || pos_changed || self.saved.is_none()) {
            let tail = tail_hash(file, line_end).await;
            if file.seek(SeekFrom::Start(read_pos)).await.is_err() {
                return;
            }
            // Fails if the file has just been truncated: the last good position stays.
            if let Some(tail) = tail {
                self.position.offset = line_end;
                self.position.tail = tail;
                self.dirty_file = false;
            }
        }
        let needs_write = force
            || self.saved.as_ref().is_none_or(|saved| {
                saved.offset != self.position.offset
                    || saved.tail != self.position.tail
                    || saved.read_until_ms != self.position.read_until_ms
            });
        if needs_write {
            self.write().await;
            if self.failing {
                if let Some(saved) = &mut self.saved {
                    saved.at = Instant::now();
                } else {
                    self.saved = Some(SavedState {
                        at: Instant::now(),
                        offset: 0,
                        tail: String::new(),
                        read_until_ms: 0,
                        file_id: None,
                    });
                }
                return;
            }
        }
        self.saved = Some(SavedState {
            at: Instant::now(),
            offset: self.position.offset,
            tail: self.position.tail.clone(),
            read_until_ms: self.position.read_until_ms,
            file_id,
        });
    }

    /// Writes the position as it is.
    pub(super) async fn write(&mut self) {
        let Some(path) = &self.path else { return };
        let result = write_position_atomic(path, &self.position).await;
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

/// Hash of the bytes in front of `end`, or `None` if the file is shorter. Moves the read position.
async fn tail_hash(file: &mut File, end: u64) -> Option<String> {
    let len = end.min(TAIL_BYTES);
    let mut tail = vec![0; usize::try_from(len).ok()?];
    file.seek(SeekFrom::Start(end - len)).await.ok()?;
    file.read_exact(&mut tail).await.ok()?;
    Some(blake3::hash(&tail).to_hex().to_string())
}
