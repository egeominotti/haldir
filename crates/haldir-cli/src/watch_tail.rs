//! Rotation-safe (Unix inode rename + copytruncate) bounded-line access-log tailer for `haldir watch`.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAX_WATCH_LINE_BYTES: usize = 16_384;

#[cfg(unix)]
type FileIdentity = (u64, u64);
#[cfg(not(unix))]
type FileIdentity = u64;

/// Tracks one access-log file across appends, Unix rename rotations, and copytruncate rotations.
pub(crate) struct TailCursor {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    identity: Option<FileIdentity>,
    offset: u64,
}

impl TailCursor {
    pub(crate) fn open(path: PathBuf, from_start: bool) -> Self {
        let mut cursor = Self {
            path,
            reader: None,
            identity: None,
            offset: 0,
        };
        cursor.try_reopen(from_start);
        cursor
    }

    /// Drains all currently available complete lines from the file, handling rotations transparently.
    pub(crate) fn poll_lines(&mut self, out: &mut Vec<String>) {
        self.check_rotation();
        let Some(reader) = self.reader.as_mut() else {
            return;
        };
        let mut raw = Vec::with_capacity(512);
        loop {
            raw.clear();
            let Ok(n) = read_bounded_line(reader, &mut raw, MAX_WATCH_LINE_BYTES) else {
                break;
            };
            if n == 0 {
                break;
            }
            self.offset = self.offset.saturating_add(n as u64);
            // Only process complete newline-terminated lines (avoid partial writes mid-flush).
            if raw.ends_with(b"\n") {
                let line = String::from_utf8_lossy(&raw).into_owned();
                out.push(line);
            } else {
                // Rewind incomplete trailing line so next poll reads it once flushed.
                self.offset = self.offset.saturating_sub(n as u64);
                let _ = reader.seek(SeekFrom::Start(self.offset));
                break;
            }
        }
    }

    fn check_rotation(&mut self) {
        let Ok(meta) = fs::metadata(&self.path) else {
            return;
        };
        let disk_id = file_identity(&meta);
        let disk_len = meta.len();

        if self.reader.is_none() {
            self.try_reopen(true);
            return;
        }
        if self.identity != Some(disk_id) {
            // Drain any remaining lines from the old rotated fd before switching to the new file.
            self.try_reopen(true);
            return;
        }
        if disk_len < self.offset {
            // Copytruncate rotation: rewind cleanly to byte 0.
            self.offset = 0;
            if let Some(r) = self.reader.as_mut() {
                let _ = r.seek(SeekFrom::Start(0));
            }
        }
    }

    fn try_reopen(&mut self, from_start: bool) {
        let Ok(mut file) = File::open(&self.path) else {
            self.reader = None;
            self.identity = None;
            return;
        };
        let Ok(meta) = file.metadata() else {
            self.reader = None;
            self.identity = None;
            return;
        };
        let start_pos = if from_start { 0 } else { meta.len() };
        if file.seek(SeekFrom::Start(start_pos)).is_err() {
            return;
        }
        self.offset = start_pos;
        self.identity = Some(file_identity(&meta));
        self.reader = Some(BufReader::new(file));
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

fn read_bounded_line(reader: &mut BufReader<File>, out: &mut Vec<u8>, cap: usize) -> std::io::Result<usize> {
    let mut total = 0usize;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            let keep = cap.saturating_sub(out.len()).min(take);
            if keep > 0 {
                out.extend_from_slice(&buf[..keep]);
            }
            if !out.ends_with(b"\n") && cap > 0 {
                out.push(b'\n');
            }
            reader.consume(take);
            total = total.saturating_add(take);
            return Ok(total);
        }
        let n = buf.len();
        let keep = cap.saturating_sub(out.len()).min(n);
        if keep > 0 {
            out.extend_from_slice(&buf[..keep]);
        }
        reader.consume(n);
        total = total.saturating_add(n);
        if total >= cap {
            // Skip remaining bytes of oversized line until '\n' or EOF.
            loop {
                let more = reader.fill_buf()?;
                if more.is_empty() {
                    return Ok(total);
                }
                if let Some(nl) = more.iter().position(|&b| b == b'\n') {
                    let take = nl + 1;
                    reader.consume(take);
                    total = total.saturating_add(take);
                    if !out.ends_with(b"\n") {
                        out.push(b'\n');
                    }
                    return Ok(total);
                }
                let m = more.len();
                reader.consume(m);
                total = total.saturating_add(m);
            }
        }
    }
}

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt as _;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn file_identity(meta: &fs::Metadata) -> FileIdentity {
    meta.len()
}
