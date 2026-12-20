use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::sync::watch;
use tracing::warn;

use crate::{IngestStats, ObservationSink, TetragonFilterConfig, map_json_event_with_forensics};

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
