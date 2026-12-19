use std::io::SeekFrom;
use std::path::Path;
use std::time::Duration;

use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncSeekExt, BufReader};
use tokio::sync::watch;
use tracing::warn;

use crate::{IngestStats, ObservationSink, TetragonError, TetragonFilterConfig, map_json_event};

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(50);
const READ_CHUNK_BYTES: usize = 8 * 1024;
const MAX_EVENT_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Streaming JSONL ingestor for Tetragon event logs (`tetra getevents -o json` or log files).
pub struct JsonStreamIngestor;

impl JsonStreamIngestor {
    /// Reads newline-delimited JSON events from any async reader until EOF.
    pub async fn read_async_reader<R, S>(
        reader: R,
        cfg: &TetragonFilterConfig,
        sink: &S,
    ) -> Result<IngestStats, TetragonError>
    where
        R: AsyncRead + Unpin,
        S: ObservationSink + ?Sized,
    {
        let mut buf_reader = BufReader::new(reader);
        let mut line = Vec::new();
        let mut stats = IngestStats::default();

        loop {
            line.clear();
            let mut oversized = false;
            loop {
                let remaining_cap = MAX_EVENT_LINE_BYTES.saturating_sub(line.len());
                if remaining_cap == 0 {
                    oversized = true;
                    break;
                }
                let available = buf_reader.fill_buf().await?;
                if available.is_empty() {
                    break;
                }
                let newline_pos = available.iter().position(|&b| b == b'\n');
                let take = newline_pos.map_or(available.len(), |pos| pos.saturating_add(1));
                let bounded = take.min(remaining_cap);
                line.extend_from_slice(&available[..bounded]);
                buf_reader.consume(bounded);
                if newline_pos.is_some() && bounded == take {
                    break;
                }
            }

            if oversized {
                stats.parse_errors = stats.parse_errors.saturating_add(1);
                warn!(
                    max_bytes = MAX_EVENT_LINE_BYTES,
                    "discarded oversized Tetragon JSONL event line"
                );
                drain_until_newline(&mut buf_reader).await?;
                continue;
            }

            if line.is_empty() {
                break;
            }

            process_raw_line(&line, cfg, sink, &mut stats).await;
        }

        Ok(stats)
    }

    /// Tails a growing Tetragon JSONL file with default EOF polling interval until `shutdown`
    /// receives `true` (or its sender is dropped).
    pub async fn tail_file<P, S>(
        path: P,
        cfg: &TetragonFilterConfig,
        sink: &S,
        shutdown: watch::Receiver<bool>,
    ) -> Result<IngestStats, TetragonError>
    where
        P: AsRef<Path>,
        S: ObservationSink + ?Sized,
    {
        Self::tail_file_with_interval(path, cfg, sink, DEFAULT_POLL_INTERVAL, shutdown).await
    }

    /// Tails a growing Tetragon JSONL file, buffering incomplete trailing lines across reads,
    /// handling truncation/rotation, and exiting cleanly on `shutdown`.
    pub async fn tail_file_with_interval<P, S>(
        path: P,
        cfg: &TetragonFilterConfig,
        sink: &S,
        poll_interval: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<IngestStats, TetragonError>
    where
        P: AsRef<Path>,
        S: ObservationSink + ?Sized,
    {
        let path = path.as_ref();
        let mut stats = IngestStats::default();
        let mut offset: u64 = 0;
        let mut open_id: Option<(u64, u64)> = None;
        let mut pending: Vec<u8> = Vec::new();
        let mut discarding_oversized = false;
        let mut chunk = vec![0u8; READ_CHUNK_BYTES];
        let mut file_opt: Option<File> = None;

        loop {
            if *shutdown.borrow() {
                break;
            }

            if file_opt.is_none() {
                match File::open(path).await {
                    Ok(file) => {
                        open_id = file_identity(&file.metadata().await?);
                        file_opt = Some(file);
                        offset = 0;
                        pending.clear();
                        discarding_oversized = false;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        if wait_poll_or_shutdown(poll_interval, &mut shutdown).await {
                            break;
                        }
                        continue;
                    }
                    Err(err) => return Err(TetragonError::Io(err)),
                }
            }

            let Some(file) = file_opt.as_mut() else {
                continue;
            };

            let meta_len = file.metadata().await?.len();
            if meta_len < offset {
                file.seek(SeekFrom::Start(0)).await?;
                offset = 0;
                pending.clear();
                discarding_oversized = false;
            }

            let n = file.read(&mut chunk).await?;
            if n == 0 {
                if let Some(current_id) = open_id {
                    match tokio::fs::metadata(path).await {
                        Ok(path_meta) => {
                            if file_identity(&path_meta) != Some(current_id) {
                                // File at `path` was replaced by rename-based log rotation.
                                file_opt = None;
                                open_id = None;
                                offset = 0;
                                pending.clear();
                                discarding_oversized = false;
                                continue;
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            file_opt = None;
                            open_id = None;
                            offset = 0;
                            pending.clear();
                            discarding_oversized = false;
                        }
                        Err(err) => return Err(TetragonError::Io(err)),
                    }
                }
                if wait_poll_or_shutdown(poll_interval, &mut shutdown).await {
                    break;
                }
                continue;
            }

            offset = offset.saturating_add(n as u64);
            let mut slice = &chunk[..n];
            while let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                let segment = &slice[..pos];
                slice = &slice[pos.saturating_add(1)..];

                if discarding_oversized {
                    discarding_oversized = false;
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

                pending.extend_from_slice(segment);
                process_raw_line(&pending, cfg, sink, &mut stats).await;
                pending.clear();
            }

            if !slice.is_empty() && !discarding_oversized {
                if pending.len().saturating_add(slice.len()) > MAX_EVENT_LINE_BYTES {
                    stats.parse_errors = stats.parse_errors.saturating_add(1);
                    warn!(
                        max_bytes = MAX_EVENT_LINE_BYTES,
                        "discarding oversized unterminated Tetragon JSONL line"
                    );
                    pending.clear();
                    discarding_oversized = true;
                } else {
                    pending.extend_from_slice(slice);
                }
            }
        }

        Ok(stats)
    }
}

#[cfg(unix)]
fn file_identity(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_identity(_meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

async fn drain_until_newline<R: AsyncRead + Unpin>(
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

async fn process_raw_line<S>(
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
    match map_json_event(text, cfg) {
        Ok(Some(obs)) => match sink.handle(obs).await {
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

async fn wait_poll_or_shutdown(
    poll_interval: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        () = tokio::time::sleep(poll_interval) => *shutdown.borrow(),
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}
