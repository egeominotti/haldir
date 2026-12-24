use std::time::Duration;

use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::sync::watch;
use tracing::warn;

use super::MAX_EVENT_LINE_BYTES;
use super::event_time::event_time_ms;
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

/// Splits the bytes of one file into lines and hands complete lines to the sink.
pub(super) struct LineFeed<'a, S: ?Sized> {
    cfg: &'a TetragonFilterConfig,
    sink: &'a S,
    pub stats: IngestStats,
    pending: Vec<u8>,
    discarding_oversized: bool,
    /// Bytes of the current file read so far.
    pub offset: u64,
    /// Offset after the last complete line.
    pub line_end: u64,
    /// While catching up after a start: events with an earlier `time` are skipped.
    pub not_before_ms: Option<u64>,
}

impl<'a, S: ObservationSink + ?Sized> LineFeed<'a, S> {
    pub(super) fn new(cfg: &'a TetragonFilterConfig, sink: &'a S) -> Self {
        Self {
            cfg,
            sink,
            stats: IngestStats::default(),
            pending: Vec::new(),
            discarding_oversized: false,
            offset: 0,
            line_end: 0,
            not_before_ms: None,
        }
    }

    /// Goes on at `offset`, the start of a line, of another file or of a truncated one.
    pub(super) fn restart_at(&mut self, offset: u64) {
        self.offset = offset;
        self.line_end = offset;
        self.pending.clear();
        self.discarding_oversized = false;
    }

    /// Reads `file` to its end, or until `shutdown`.
    pub(super) async fn drain(
        &mut self,
        file: &mut File,
        chunk: &mut [u8],
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<(), TetragonError> {
        while !shutdown.is_some_and(|rx| *rx.borrow()) {
            let drained = file.read(chunk).await?;
            if drained == 0 {
                break;
            }
            self.feed(&chunk[..drained]).await;
        }
        Ok(())
    }

    pub(super) async fn feed(&mut self, chunk: &[u8]) {
        if let Some(pos) = chunk.iter().rposition(|&b| b == b'\n') {
            self.line_end = self.offset.saturating_add(pos as u64).saturating_add(1);
        }
        self.offset = self.offset.saturating_add(chunk.len() as u64);

        let mut slice = chunk;
        while let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            let segment = &slice[..pos];
            slice = &slice[pos.saturating_add(1)..];

            if self.discarding_oversized {
                self.discarding_oversized = false;
                self.pending.clear();
                continue;
            }

            if self.pending.len().saturating_add(segment.len()) > MAX_EVENT_LINE_BYTES {
                self.stats.parse_errors = self.stats.parse_errors.saturating_add(1);
                warn!(
                    max_bytes = MAX_EVENT_LINE_BYTES,
                    "discarded oversized Tetragon JSONL event line"
                );
                self.pending.clear();
                continue;
            }

            if self.pending.is_empty() {
                self.line(segment).await;
            } else {
                self.pending.extend_from_slice(segment);
                let mut line = std::mem::take(&mut self.pending);
                self.line(&line).await;
                line.clear();
                self.pending = line;
            }
        }

        if !slice.is_empty() && !self.discarding_oversized {
            if self.pending.len().saturating_add(slice.len()) > MAX_EVENT_LINE_BYTES {
                self.stats.parse_errors = self.stats.parse_errors.saturating_add(1);
                warn!(
                    max_bytes = MAX_EVENT_LINE_BYTES,
                    "discarded oversized unterminated Tetragon JSONL line"
                );
                self.pending.clear();
                self.discarding_oversized = true;
            } else {
                self.pending.extend_from_slice(slice);
            }
        }
    }

    async fn line(&mut self, raw: &[u8]) {
        if let Some(limit) = self.not_before_ms
            && let Ok(text) = std::str::from_utf8(raw)
            && event_time_ms(text).is_some_and(|time| time < limit)
        {
            self.stats.events_skipped = self.stats.events_skipped.saturating_add(1);
            metrics::counter!("haldir_tetragon_events_skipped_total").increment(1);
            return;
        }
        process_raw_line(raw, self.cfg, self.sink, &mut self.stats).await;
    }
}
