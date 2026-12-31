use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::sync::watch;
use tracing::warn;

use crate::sink::current_unix_ms;
use crate::{IngestStats, ObservationSink, TetragonError, TetragonFilterConfig};

mod event_time;
mod io;
mod position_io;
mod resume;
mod tail;

use io::{LineFeed, drain_until_newline, process_raw_line};
use resume::{Checkpoint, Plan};

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(50);
pub(super) const MAX_EVENT_LINE_BYTES: usize = 4 * 1024 * 1024;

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
        let checkpoint = Checkpoint::load(None).await;
        tail::follow(path.as_ref(), LineFeed::new(cfg, sink), Plan::default(), checkpoint, poll_interval, &mut shutdown).await
    }

    /// Like [`Self::tail_file`], but goes on where the previous run stopped, which
    /// `position_file` remembers.
    ///
    /// Events written in between are read, also if the log was rotated or truncated, unless they
    /// are more than a day old. If the position is missing or damaged, only events of the last
    /// ten minutes are read from what is already in the log. An event without a valid `time`
    /// counts as recent.
    pub async fn tail_file_resuming<P, S>(
        path: P,
        position_file: Option<PathBuf>,
        cfg: &TetragonFilterConfig,
        sink: &S,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<IngestStats, TetragonError>
    where
        P: AsRef<Path>,
        S: ObservationSink + ?Sized,
    {
        let path = path.as_ref();
        let mut checkpoint = Checkpoint::load(position_file).await;
        let mut trouble = tail::Trouble::default();
        let plan = loop {
            match checkpoint.plan(path, current_unix_ms()).await {
                Ok(plan) => break plan,
                Err(err) => {
                    if trouble.wait(&err, path, &mut shutdown).await {
                        return Ok(IngestStats::default());
                    }
                }
            }
        };
        tail::follow(path, LineFeed::new(cfg, sink), plan, checkpoint, DEFAULT_POLL_INTERVAL, &mut shutdown).await
    }
}
