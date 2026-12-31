use std::io::SeekFrom;
use std::path::Path;
use std::time::{Duration, Instant};

use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::watch;
use tracing::warn;

use super::io::{LineFeed, file_identity, wait_poll_or_shutdown};
use super::resume::{Checkpoint, MAX_UNREAD_AGE_MS, Plan, Segment, rotated_since};
use crate::sink::current_unix_ms;
use crate::{IngestStats, ObservationSink, TetragonError};

const READ_CHUNK_BYTES: usize = 8 * 1024;
const RETRY_DELAY: Duration = Duration::from_secs(1);
/// How long the log may be missing after it was read: a rotation takes a moment.
const ROTATION_GAP: Duration = Duration::from_secs(5);

/// Waits out I/O errors, such as missing permissions on a log just created: nothing restarts the
/// reader if it gives up. Warns once until [`Trouble::over`].
#[derive(Default)]
pub(super) struct Trouble(bool);

impl Trouble {
    fn report(&mut self, err: &std::io::Error, path: &Path) {
        if !std::mem::replace(&mut self.0, true) {
            warn!(error = %err, log = %path.display(), "Tetragon log not readable: no kernel events from it until it is, trying again");
        }
    }

    /// Returns whether to stop.
    pub(super) async fn wait(&mut self, err: &std::io::Error, path: &Path, shutdown: &mut watch::Receiver<bool>) -> bool {
        self.report(err, path);
        wait_poll_or_shutdown(RETRY_DELAY, shutdown).await
    }

    /// Returns whether there was any.
    const fn over(&mut self) -> bool {
        std::mem::replace(&mut self.0, false)
    }
}

enum Polled {
    Read { truncated: bool },
    End { replaced: bool },
}

/// Reads the files of `plan`, then follows the log at `path` through truncation and rotation until
/// `shutdown`, keeping `checkpoint` up to date.
pub(super) async fn follow<S: ObservationSink + ?Sized>(
    path: &Path,
    mut feed: LineFeed<'_, S>,
    plan: Plan,
    mut checkpoint: Checkpoint,
    poll_interval: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<IngestStats, TetragonError> {
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    // Kept open until the next file is, so that its inode is not used again meanwhile.
    let mut left: Option<File> = None;

    for segment in plan.rotated {
        let mut file = open_segment(segment, &mut feed).await?;
        read_rest(&mut file, &mut feed, &mut chunk, Some(shutdown)).await;
        checkpoint.save(&mut file, feed.line_end, feed.offset, true).await;
        if *shutdown.borrow() {
            return Ok(feed.stats);
        }
        left = plan.current.is_none().then_some(file);
    }

    let mut trouble = Trouble::default();
    let mut open: Option<File> = None;
    // Since when there is no log although there was one.
    let mut missing: Option<Instant> = None;
    let mut found = plan.current.is_some();
    if let Some(segment) = plan.current {
        open = Some(open_segment(segment, &mut feed).await?);
    }

    while !*shutdown.borrow() {
        let Some(file) = open.as_mut() else {
            match File::open(path).await {
                Ok(file) => {
                    if trouble.over() {
                        // Nobody knows for how long: it may start with events of days ago.
                        let oldest = current_unix_ms().saturating_sub(MAX_UNREAD_AGE_MS);
                        feed.not_before_ms = feed.not_before_ms.max(Some(oldest));
                    }
                    // Written and rotated away while the reader was busy with the last one.
                    for mut missed in rotated_since(path, &file, left.take()).await {
                        feed.restart_at(0);
                        read_rest(&mut missed, &mut feed, &mut chunk, Some(shutdown)).await;
                        checkpoint.save(&mut missed, feed.line_end, feed.offset, true).await;
                        if *shutdown.borrow() {
                            return Ok(feed.stats);
                        }
                    }
                    open = Some(file);
                    (found, missing) = (true, None);
                    feed.restart_at(0);
                    checkpoint.file_changed();
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if !found || missing.get_or_insert_with(Instant::now).elapsed() >= ROTATION_GAP {
                        trouble.report(&err, path);
                    }
                    if wait_poll_or_shutdown(poll_interval, shutdown).await {
                        break;
                    }
                }
                Err(err) => {
                    if trouble.wait(&err, path, shutdown).await {
                        break;
                    }
                }
            }
            continue;
        };

        let before_read = current_unix_ms();
        let replaced = match poll(file, path, &mut feed, &mut chunk).await {
            Ok(Polled::Read { truncated }) => {
                if truncated {
                    checkpoint.file_changed();
                }
                checkpoint.save(file, feed.line_end, feed.offset, false).await;
                continue;
            }
            Ok(Polled::End { replaced }) => {
                trouble.over();
                replaced
            }
            Err(err) => {
                if trouble.wait(&err, path, shutdown).await {
                    break;
                }
                // The same file again from where it was left, unless there is a new one by now.
                let _ = file.seek(SeekFrom::Start(feed.offset)).await;
                if !matches!(is_replaced(file, path).await, Ok(true)) {
                    continue;
                }
                true
            }
        };
        if replaced {
            // Drain any final bytes written to the rotated fd before switching.
            read_rest(file, &mut feed, &mut chunk, None).await;
            checkpoint.save(file, feed.line_end, feed.offset, true).await;
            left = open.take();
            continue;
        }
        if feed.not_before_ms.take().is_some() && feed.stats.events_skipped > 0 {
            warn!(
                skipped = feed.stats.events_skipped,
                "Tetragon events already in the log were too old to act upon"
            );
        }
        checkpoint.caught_up(before_read);
        checkpoint.save(file, feed.line_end, feed.offset, false).await;
        if wait_poll_or_shutdown(poll_interval, shutdown).await {
            break;
        }
    }

    match open.as_mut() {
        Some(file) => {
            // The stop may come between the last line and the end of the file.
            let now = current_unix_ms();
            if all_read(file, feed.offset, path).await {
                checkpoint.caught_up(now);
            }
            checkpoint.save(file, feed.line_end, feed.offset, true).await;
        }
        None => checkpoint.write().await,
    }
    Ok(feed.stats)
}

/// Reads the next part of `file`; at its end, finds out whether it still is the log at `path`.
async fn poll<S: ObservationSink + ?Sized>(
    file: &mut File,
    path: &Path,
    feed: &mut LineFeed<'_, S>,
    chunk: &mut [u8],
) -> std::io::Result<Polled> {
    let n = file.read(chunk).await?;
    if n > 0 {
        feed.feed(&chunk[..n]).await;
        return Ok(Polled::Read { truncated: false });
    }
    if file.metadata().await?.len() < feed.offset {
        file.seek(SeekFrom::Start(0)).await?;
        feed.restart_at(0);
        return Ok(Polled::Read { truncated: true });
    }
    Ok(Polled::End { replaced: is_replaced(file, path).await? })
}

async fn is_replaced(file: &File, path: &Path) -> std::io::Result<bool> {
    let Some(id) = file_identity(&file.metadata().await?) else { return Ok(false) };
    match tokio::fs::metadata(path).await {
        Ok(log) => Ok(file_identity(&log) != Some(id)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(err),
    }
}

/// Reads a rotated `file` to its end, or until `shutdown`.
async fn read_rest<S: ObservationSink + ?Sized>(
    file: &mut File,
    feed: &mut LineFeed<'_, S>,
    chunk: &mut [u8],
    shutdown: Option<&watch::Receiver<bool>>,
) {
    if let Err(err) = feed.drain(file, chunk, shutdown).await {
        warn!(error = %err, "rotated Tetragon log only read in part");
    }
}

/// Whether `file` ends at `offset` and is still the log at `path`, so that nothing is unread.
async fn all_read(file: &File, offset: u64, path: &Path) -> bool {
    let (Ok(open), Ok(log)) = (file.metadata().await, tokio::fs::metadata(path).await) else {
        return false;
    };
    let same = file_identity(&open).is_some_and(|id| file_identity(&log) == Some(id));
    same && open.len() == offset
}

async fn open_segment<S: ObservationSink + ?Sized>(
    segment: Segment,
    feed: &mut LineFeed<'_, S>,
) -> Result<File, TetragonError> {
    let Segment { mut file, offset, not_before_ms } = segment;
    file.seek(SeekFrom::Start(offset)).await?;
    feed.restart_at(offset);
    feed.not_before_ms = Some(not_before_ms);
    Ok(file)
}
