use std::time::Duration;

use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::sync::watch;
use tracing::warn;

use super::MAX_EVENT_LINE_BYTES;
use crate::{IngestStats, ObservationSink, TetragonError, TetragonFilterConfig, map_json_event_with_forensics};

#[cfg(unix)]
pub(super) fn file_identity(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
pub(super) fn file_identity(_meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

pub(super) async fn drain_until_newline<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<(), std::io::Error> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            reader.consume(pos.saturating_add(1));
            return Ok(());
        }
        let len = available.len();
        reader.consume(len);
    }
}

pub(super) async fn process_raw_line<S>(
    raw: &[u8],
    cfg: &TetragonFilterConfig,
    sink: &S,
    stats: &mut IngestStats,
) where
    S: ObservationSink + ?Sized,
{
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s.trim(),
        Err(err) => {
            stats.parse_errors = stats.parse_errors.saturating_add(1);
            warn!(error = %err, "invalid UTF-8 in Tetragon JSONL line");
            return;
        }
    };
    if text.is_empty() {
        return;
    }

    stats.events_seen = stats.events_seen.saturating_add(1);
    metrics::counter!("haldir_tetragon_events_total", "transport" => "json").increment(1);
    match map_json_event_with_forensics(text, cfg) {
        Ok(Some(mapped)) => match sink.handle_mapped(mapped).await {
            Ok(()) => {
                stats.observations_emitted = stats.observations_emitted.saturating_add(1);
            }
            Err(err) => {
                stats.sink_errors = stats.sink_errors.saturating_add(1);
                warn!(error = %err, "Tetragon observation sink failed");
            }
        },
        Ok(None) => {}
        Err(err) => {
            stats.parse_errors = stats.parse_errors.saturating_add(1);
            warn!(error = %err, "failed to parse Tetragon JSONL event");
        }
    }
}

pub(super) async fn wait_poll_or_shutdown(
    poll_interval: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        () = tokio::time::sleep(poll_interval) => *shutdown.borrow(),
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn drain_open_file<S>(
    file: &mut File,
    chunk: &mut [u8],
    offset: &mut u64,
    pending: &mut Vec<u8>,
    discarding_oversized: &mut bool,
    cfg: &TetragonFilterConfig,
    sink: &S,
    stats: &mut IngestStats,
) -> Result<(), TetragonError>
where
    S: ObservationSink + ?Sized,
{
    loop {
        let drained = file.read(chunk).await?;
        if drained == 0 {
            return Ok(());
        }
        *offset = offset.saturating_add(drained as u64);
        feed_chunk_bytes(&chunk[..drained], pending, discarding_oversized, cfg, sink, stats).await;
    }
}

pub(super) async fn feed_chunk_bytes<S>(
    mut slice: &[u8],
    pending: &mut Vec<u8>,
    discarding_oversized: &mut bool,
    cfg: &TetragonFilterConfig,
    sink: &S,
    stats: &mut IngestStats,
) where
    S: ObservationSink + ?Sized,
{
    while let Some(pos) = slice.iter().position(|&b| b == b'\n') {
        let segment = &slice[..pos];
        slice = &slice[pos.saturating_add(1)..];

        if *discarding_oversized {
            *discarding_oversized = false;
            pending.clear();
            continue;
        }

        if pending.len().saturating_add(segment.len()) > MAX_EVENT_LINE_BYTES {
            stats.parse_errors = stats.parse_errors.saturating_add(1);
            warn!(
                max_bytes = MAX_EVENT_LINE_BYTES,
                "discarded oversized Tetragon JSONL event line"
            );
            pending.clear();
            continue;
        }

        if pending.is_empty() {
            process_raw_line(segment, cfg, sink, stats).await;
        } else {
            pending.extend_from_slice(segment);
            process_raw_line(pending, cfg, sink, stats).await;
            pending.clear();
        }
    }

    if !slice.is_empty() && !*discarding_oversized {
        if pending.len().saturating_add(slice.len()) > MAX_EVENT_LINE_BYTES {
            stats.parse_errors = stats.parse_errors.saturating_add(1);
            warn!(
                max_bytes = MAX_EVENT_LINE_BYTES,
                "discarded oversized unterminated Tetragon JSONL line"
            );
            pending.clear();
            *discarding_oversized = true;
        } else {
            pending.extend_from_slice(slice);
        }
    }
}
