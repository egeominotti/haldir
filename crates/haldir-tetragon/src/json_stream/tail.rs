use std::io::SeekFrom;
use std::path::Path;
use std::time::Duration;

use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::watch;
use tracing::warn;

use super::io::{LineFeed, file_identity, wait_poll_or_shutdown};
use super::resume::{Checkpoint, Plan, Segment};
use crate::sink::current_unix_ms;
use crate::{IngestStats, ObservationSink, TetragonError};

const READ_CHUNK_BYTES: usize = 8 * 1024;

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

    for segment in plan.rotated {
        let mut file = open_segment(segment, &mut feed).await?;
        if let Err(err) = feed.drain(&mut file, &mut chunk, Some(shutdown)).await {
            warn!(error = %err, "rotated Tetragon log only read in part");
        }
        checkpoint.save(&mut file, feed.line_end, feed.offset, true).await;
        if *shutdown.borrow() {
            return Ok(feed.stats);
        }
    }

    let mut open: Option<File> = None;
    if let Some(segment) = plan.current {
        open = Some(open_segment(segment, &mut feed).await?);
    }

    while !*shutdown.borrow() {
        let Some(file) = open.as_mut() else {
            match File::open(path).await {
                Ok(file) => {
                    open = Some(file);
                    feed.restart_at(0);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if wait_poll_or_shutdown(poll_interval, shutdown).await {
                        break;
                    }
                }
                Err(err) => return Err(TetragonError::Io(err)),
            }
            continue;
        };

        let before_read = current_unix_ms();
        let n = file.read(&mut chunk).await?;
        if n > 0 {
            feed.feed(&chunk[..n]).await;
            checkpoint.save(file, feed.line_end, feed.offset, false).await;
            continue;
        }

        let meta = file.metadata().await?;
        if meta.len() < feed.offset {
            file.seek(SeekFrom::Start(0)).await?;
            feed.restart_at(0);
            continue;
        }
        if let Some(current_id) = file_identity(&meta) {
            let replaced = match tokio::fs::metadata(path).await {
                Ok(path_meta) => file_identity(&path_meta) != Some(current_id),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
                Err(err) => return Err(TetragonError::Io(err)),
            };
            if replaced {
                // Drain any final bytes written to the rotated fd before switching.
                feed.drain(file, &mut chunk, None).await?;
                checkpoint.save(file, feed.line_end, feed.offset, true).await;
                open = None;
                continue;
            }
        }
        if feed.not_before_ms.take().is_some() && feed.stats.events_skipped > 0 {
            warn!(
                skipped = feed.stats.events_skipped,
                "Tetragon events already in the log at start were too old to act upon"
            );
        }
        checkpoint.caught_up(before_read);
        checkpoint.save(file, feed.line_end, feed.offset, false).await;
        if wait_poll_or_shutdown(poll_interval, shutdown).await {
            break;
        }
    }

    match open.as_mut() {
        Some(file) => checkpoint.save(file, feed.line_end, feed.offset, true).await,
        None => checkpoint.write().await,
    }
    Ok(feed.stats)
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
