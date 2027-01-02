//! Non-blocking hot-path handle and background writer lifecycle for Action|Reaction
//! compressed KV behavioral logging (`[observability] behavior_kv_*`).

use std::borrow::Cow;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

use haldir_core::{
    BehaviorReaction, BehaviorSurface, ObservabilityConfig, SinkSubmissionKind,
    behavior_sample_selected, derive_behavior_sid,
};
use tokio::sync::watch;
use tracing::warn;

use crate::behavior_writer::{BehaviorLogWriter, open_initial_behavior_writer};
use crate::state::HttpError;

const POLL_SLICE: Duration = Duration::from_millis(250);
const FLUSH_INTERVAL: Duration = Duration::from_secs(10);

/// Lightweight zero-PII Action|Reaction event enqueued from the HTTP hot path.
#[derive(Debug, Clone)]
pub struct BehaviorRawEvent {
    pub ts_ms: u64,
    pub actor_ip: [u8; 16],
    pub session_fp: [u8; 16],
    pub surface: BehaviorSurface,
    pub method: &'static str,
    pub path_hash: u32,
    pub ua_hash: u32,
    pub static_features: [i16; 24],
    pub flags: u32,
    pub ja4: Option<[u8; 36]>,
    pub submission: SinkSubmissionKind,
    pub reaction: BehaviorReaction,
    pub reason: Cow<'static, str>,
    pub bait_injected: bool,
    pub sink_stage: Option<&'static str>,
    pub status_code: Option<u16>,
    pub shadow_mode: bool,
    pub sentinel_conf_q16: Option<u16>,
    pub sentinel_anom_q16: Option<u32>,
}

/// Cheaply cloneable, non-blocking handle for emitting behavioral KV events (`+0 ms` hot path).
#[derive(Clone)]
pub struct BehaviorLogHandle {
    tx: SyncSender<BehaviorRawEvent>,
    node_secret: [u8; 32],
}

impl fmt::Debug for BehaviorLogHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BehaviorLogHandle").finish_non_exhaustive()
    }
}

impl BehaviorLogHandle {
    /// Attempts to enqueue `ev` without blocking.
    ///
    /// Clean `allow`/`allow_bait` turns honor session-consistent `allow_sample_bps`;
    /// all non-allow / trap / WAF / tarpit / sink / sentinel turns are always kept.
    #[inline]
    pub fn try_emit(&self, ev: BehaviorRawEvent, allow_sample_bps: u16) -> bool {
        if ev.reaction.is_benign_allow() && allow_sample_bps < 10_000 {
            let sid = derive_behavior_sid(&self.node_secret, &ev.actor_ip, &ev.session_fp);
            if !behavior_sample_selected(sid, allow_sample_bps) {
                metrics::counter!("haldir_behavior_kv_sampled_out_total").increment(1);
                return false;
            }
        }
        match self.tx.try_send(ev) {
            Ok(()) => true,
            Err(_) => {
                metrics::counter!("haldir_behavior_kv_dropped_total").increment(1);
                false
            }
        }
    }
}

/// Owned background consumer state handed to [`run_optional_behavior_writer`].
pub struct BehaviorLogWorker {
    rx: mpsc::Receiver<BehaviorRawEvent>,
    writer: BehaviorLogWriter,
}

/// Validates and opens the optional behavioral KV writer fail-closed at server bind time.
pub fn init_behavior_channel(
    cfg: &ObservabilityConfig,
    node_secret: [u8; 32],
) -> Result<(Option<BehaviorLogHandle>, Option<BehaviorLogWorker>), HttpError> {
    let Some(raw_path) = cfg.behavior_kv_path.as_deref().map(str::trim).filter(|s| !s.is_empty())
    else {
        return Ok((None, None));
    };
    let path = PathBuf::from(raw_path);
    let writer = open_initial_behavior_writer(
        path,
        cfg.behavior_kv_max_bytes,
        cfg.behavior_kv_max_backups,
        node_secret,
    )
    .map_err(HttpError::Io)?;
    let cap = cfg.behavior_kv_queue_capacity.max(64);
    let (tx, rx) = mpsc::sync_channel(cap);
    Ok((
        Some(BehaviorLogHandle { tx, node_secret }),
        Some(BehaviorLogWorker { rx, writer }),
    ))
}

/// Drives the optional compressed behavioral KV writer on a dedicated OS thread until
/// `shutdown_rx` signals `true`, draining all queued events and flushing cleanly on exit.
pub async fn run_optional_behavior_writer(
    worker: Option<BehaviorLogWorker>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    let Some(worker) = worker else {
        return Ok(());
    };
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let join = std::thread::Builder::new()
        .name("haldir-bkv".to_owned())
        .spawn(move || run_writer_loop(worker, &thread_stop))
        .map_err(HttpError::Io)?;

    while !*shutdown_rx.borrow() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }
    stop.store(true, Ordering::Release);
    let _ = tokio::task::spawn_blocking(move || {
        if join.join().is_err() {
            warn!("behavior KV writer thread panicked on shutdown");
        }
    })
    .await;
    Ok(())
}

fn run_writer_loop(mut worker: BehaviorLogWorker, stop: &AtomicBool) {
    let mut last_flush = Instant::now();
    loop {
        match worker.rx.recv_timeout(POLL_SLICE) {
            Ok(ev) => {
                worker.writer.push_event(ev);
                // Drain immediately available bursts up to batch flush threshold.
                while !worker.writer.batch_full() {
                    match worker.rx.try_recv() {
                        Ok(more) => worker.writer.push_event(more),
                        Err(_) => break,
                    }
                }
                if worker.writer.batch_full() || last_flush.elapsed() >= FLUSH_INTERVAL {
                    worker.writer.flush_pending();
                    last_flush = Instant::now();
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if worker.writer.has_pending() && last_flush.elapsed() >= FLUSH_INTERVAL {
                    worker.writer.flush_pending();
                    last_flush = Instant::now();
                }
                if stop.load(Ordering::Acquire) {
                    break;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if stop.load(Ordering::Acquire) {
            break;
        }
    }
    // Drain all remaining queued events and finalize the last gzip/plain chunk cleanly.
    while let Ok(ev) = worker.rx.try_recv() {
        worker.writer.push_event(ev);
        if worker.writer.batch_full() {
            worker.writer.flush_pending();
        }
    }
    worker.writer.flush_pending();
}
