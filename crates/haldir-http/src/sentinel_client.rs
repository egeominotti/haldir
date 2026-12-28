//! Asynchronous, non-blocking Unix Domain Socket client bridge for `haldir-sentinel`.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use haldir_core::{SentinelEventFrame, SentinelVerdictFrame};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
#[cfg(unix)]
use tokio::time::Instant;
#[cfg(unix)]
use tracing::{debug, warn};

#[cfg(unix)]
use crate::sentinel_io::{
    IO_TIMEOUT, PumpEnd, drain_dropped, pump_connection, wait_backoff_or_shutdown,
};

#[cfg(unix)]
const INITIAL_BACKOFF: Duration = Duration::from_millis(200);
#[cfg(unix)]
const MAX_BACKOFF: Duration = Duration::from_secs(5);
#[cfg(unix)]
const STABLE_CONN_RESET_AFTER: Duration = Duration::from_secs(1);

/// Callback invoked for each framed [`SentinelVerdictFrame`] read from the sidecar socket.
pub type VerdictHandler = Arc<dyn Fn(SentinelVerdictFrame) + Send + Sync>;

/// Cheaply cloneable, non-blocking hot-path handle for emitting [`SentinelEventFrame`]s.
///
/// When the sidecar is disconnected or the bounded channel is saturated, [`try_emit`](Self::try_emit)
/// drops the frame immediately with zero `.await` and increments `haldir_sentinel_events_dropped_total`.
#[derive(Clone)]
pub struct SentinelHandle {
    tx: mpsc::Sender<SentinelEventFrame>,
    connected: Arc<AtomicBool>,
}

impl fmt::Debug for SentinelHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentinelHandle")
            .field("connected", &self.is_connected())
            .finish_non_exhaustive()
    }
}

impl SentinelHandle {
    /// Creates a bounded event channel and its matching non-blocking [`SentinelHandle`].
    pub fn channel(queue_capacity: usize) -> (Self, mpsc::Receiver<SentinelEventFrame>) {
        let cap = queue_capacity.max(1);
        let (tx, rx) = mpsc::channel(cap);
        let handle = Self {
            tx,
            connected: Arc::new(AtomicBool::new(false)),
        };
        (handle, rx)
    }

    /// Returns `true` when the background bridge currently holds an active Unix socket session. A
    /// sidecar that left the last session unanswered has to answer a heartbeat first.
    #[inline]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Attempts to enqueue `frame` without blocking; drops immediately if disconnected or full.
    #[inline]
    pub fn try_emit(&self, frame: SentinelEventFrame) -> bool {
        if !self.is_connected() {
            metrics::counter!("haldir_sentinel_events_dropped_total").increment(1);
            return false;
        }
        match self.tx.try_send(frame) {
            Ok(()) => true,
            Err(_) => {
                metrics::counter!("haldir_sentinel_events_dropped_total").increment(1);
                false
            }
        }
    }

    pub(crate) fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::Release);
        metrics::gauge!("haldir_sentinel_connected").set(if connected { 1.0 } else { 0.0 });
    }
}

/// Initializes an optional bounded [`SentinelHandle`] channel when `sentinel.enabled` is true.
pub(crate) fn init_sentinel_channel(
    enabled: bool,
    queue_capacity: usize,
) -> (Option<SentinelHandle>, Option<mpsc::Receiver<SentinelEventFrame>>) {
    if !enabled {
        return (None, None);
    }
    let (handle, rx) = SentinelHandle::channel(queue_capacity);
    (Some(handle), Some(rx))
}

/// Spawns the background Unix Domain Socket reconnect/heartbeat/verdict loop on Tokio.
pub fn spawn_sentinel_bridge(
    handle: SentinelHandle,
    rx: mpsc::Receiver<SentinelEventFrame>,
    socket_path: PathBuf,
    on_verdict: VerdictHandler,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(run_sentinel_bridge(handle, rx, socket_path, on_verdict, shutdown_rx))
}

/// Runs the optional Sentinel bridge future to completion on graceful shutdown.
pub(crate) async fn run_optional_bridge(
    pair: Option<(SentinelHandle, mpsc::Receiver<SentinelEventFrame>, PathBuf)>,
    state: crate::state::HttpState,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), crate::state::HttpError> {
    if let Some((handle, rx, sock_path)) = pair {
        let on_verdict: VerdictHandler = Arc::new(move |verdict| {
            crate::sentinel_apply::apply_sentinel_verdict(&state, &verdict);
        });
        run_sentinel_bridge(handle, rx, sock_path, on_verdict, shutdown_rx).await;
    }
    Ok(())
}

/// Executes the reconnect loop until `shutdown_rx` becomes `true` or the sender channel closes.
pub async fn run_sentinel_bridge(
    handle: SentinelHandle,
    mut rx: mpsc::Receiver<SentinelEventFrame>,
    socket_path: PathBuf,
    on_verdict: VerdictHandler,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    handle.set_connected(false);
    #[cfg(not(unix))]
    {
        let _ = (socket_path, on_verdict);
        while !*shutdown_rx.borrow() {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                ev = rx.recv() => match ev {
                    Some(_) => metrics::counter!("haldir_sentinel_events_dropped_total").increment(1),
                    None => break,
                }
            }
        }
        handle.set_connected(false);
    }

    #[cfg(unix)]
    {
        let mut backoff = INITIAL_BACKOFF;
        // The kernel completes `connect` for a process that hangs as well.
        let mut silent = false;
        while !*shutdown_rx.borrow() {
            drain_dropped(&mut rx);
            let stream = match tokio::time::timeout(
                IO_TIMEOUT,
                tokio::net::UnixStream::connect(&socket_path),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    debug!(path = %socket_path.display(), error = %err, "sentinel socket unavailable; failing open");
                    if wait_backoff_or_shutdown(&mut rx, &mut shutdown_rx, backoff).await {
                        break;
                    }
                    backoff = (backoff.saturating_mul(2)).min(MAX_BACKOFF);
                    continue;
                }
                Err(_) => {
                    debug!(path = %socket_path.display(), "sentinel socket connect timed out; failing open");
                    if wait_backoff_or_shutdown(&mut rx, &mut shutdown_rx, backoff).await {
                        break;
                    }
                    backoff = (backoff.saturating_mul(2)).min(MAX_BACKOFF);
                    continue;
                }
            };

            let connected_at = Instant::now();
            handle.set_connected(!silent);
            debug!(path = %socket_path.display(), "connected to haldir-sentinel Unix socket");

            let end =
                pump_connection(stream, &handle, &mut rx, &on_verdict, &mut shutdown_rx).await;

            silent = end == PumpEnd::Silent;
            if silent && handle.is_connected() {
                warn!(path = %socket_path.display(), "haldir-sentinel does not answer although its socket is open: no behavioural verdicts until it does, trying again");
            }
            handle.set_connected(false);
            drain_dropped(&mut rx);
            if end == PumpEnd::Stop {
                break;
            }
            if connected_at.elapsed() >= STABLE_CONN_RESET_AFTER {
                backoff = INITIAL_BACKOFF;
            }
            if wait_backoff_or_shutdown(&mut rx, &mut shutdown_rx, backoff).await {
                break;
            }
            backoff = (backoff.saturating_mul(2)).min(MAX_BACKOFF);
        }
        handle.set_connected(false);
    }
}
