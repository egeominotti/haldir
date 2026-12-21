//! Optional lock-free IP-sharded multi-core worker pool (`--workers <N|auto>`).
//!
//! Routes events deterministically by `ip_or_v6_64(&actor_ip)` so both Level A `(ip, session_fp)`
//! and Level B `ip_or_v6_64` windows stay serialized on one shard with zero cross-thread locks.

#[cfg(unix)]
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::{Arc, mpsc};
use std::thread;

#[cfg(unix)]
use haldir_sentinel_proto::arch::{EVENT_FEATURES, SUMMARY_FEATURES, WINDOW_LEN};
#[cfg(unix)]
use haldir_sentinel_proto::wire::{SentinelEventFrame, VERDICT_FRAME_LEN};

#[cfg(unix)]
use crate::model::{ScratchBuf, SentinelModel};
#[cfg(unix)]
use crate::server_io::ServerError;
use crate::window::ip_or_v6_64;
#[cfg(unix)]
use crate::window::{MAX_IP_WINDOWS, MAX_SESSION_WINDOWS, WindowTracker};

pub const MAX_WORKERS: usize = 32;
pub const AUTO_WORKERS_CAP: usize = 16;

#[cfg(unix)]
const WORKER_QUEUE_CAP: usize = 512;

/// Parses `--workers <N|auto>`: `"auto"` clamps available cores to `1..=16`, integers allow `1..=32`.
pub fn parse_workers_arg(raw: &str) -> Result<usize, String> {
    if raw.eq_ignore_ascii_case("auto") {
        let cores = thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        return Ok(cores.clamp(1, AUTO_WORKERS_CAP));
    }
    let parsed = raw
        .parse::<usize>()
        .map_err(|_| format!("invalid --workers value: {raw}"))?;
    if !(1..=MAX_WORKERS).contains(&parsed) {
        return Err(format!("--workers must be in 1..={MAX_WORKERS} or 'auto', got {parsed}"));
    }
    Ok(parsed)
}

/// Maps `actor_ip` (IPv4-mapped or native IPv6 `/64` prefix) deterministically to `0..workers`.
pub fn shard_for_actor(actor_ip: &[u8; 16], workers: usize) -> usize {
    let n = workers.max(1);
    if n == 1 {
        return 0;
    }
    let key = ip_or_v6_64(actor_ip);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    (h as usize) % n
}

#[cfg(unix)]
pub(crate) struct WakeSignal {
    tx: UnixStream,
    pending: AtomicBool,
}

#[cfg(unix)]
impl WakeSignal {
    pub(crate) fn notify(&self) {
        if !self.pending.swap(true, Ordering::AcqRel) {
            let _ = (&self.tx).write(&[1u8]);
        }
    }

    pub(crate) fn clear_and_drain(&self, rx: &mut UnixStream) {
        let mut sink = [0u8; 64];
        loop {
            match rx.read(&mut sink) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        self.pending.store(false, Ordering::SeqCst);
    }
}

#[cfg(unix)]
pub(crate) enum WorkerMsg {
    Event { peer_id: u64, frame: SentinelEventFrame },
    Barrier { peer_id: u64, barrier_id: u64 },
}

#[cfg(unix)]
pub(crate) enum WorkerOut {
    Verdict { peer_id: u64, bytes: [u8; VERDICT_FRAME_LEN] },
    BarrierAck { peer_id: u64, barrier_id: u64 },
}

#[cfg(unix)]
pub(crate) struct WorkerPool {
    pub(crate) senders: Vec<mpsc::SyncSender<WorkerMsg>>,
    pub(crate) reply_rx: mpsc::Receiver<WorkerOut>,
    pub(crate) wake_rx: UnixStream,
    pub(crate) wake_signal: Arc<WakeSignal>,
    handles: Vec<thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl WorkerPool {
    pub(crate) fn spawn(
        workers: usize,
        model: Arc<SentinelModel>,
        secret: Arc<[u8]>,
        model_id_prefix: [u8; 4],
    ) -> Result<Self, ServerError> {
        let (wake_rx, wake_tx) = UnixStream::pair()?;
        wake_rx.set_nonblocking(true)?;
        wake_tx.set_nonblocking(true)?;
        let wake_signal = Arc::new(WakeSignal {
            tx: wake_tx,
            pending: AtomicBool::new(false),
        });
        let (reply_tx, reply_rx) = mpsc::channel::<WorkerOut>();
        let sess_cap = MAX_SESSION_WINDOWS.div_ceil(workers).max(128);
        let ip_cap = MAX_IP_WINDOWS.div_ceil(workers).max(64);
        let mut senders = Vec::with_capacity(workers);
        let mut handles = Vec::with_capacity(workers);

        for idx in 0..workers {
            let (tx, rx) = mpsc::sync_channel::<WorkerMsg>(WORKER_QUEUE_CAP);
            let m = Arc::clone(&model);
            let s = Arc::clone(&secret);
            let rtx = reply_tx.clone();
            let wake = Arc::clone(&wake_signal);
            let handle = thread::Builder::new()
                .name(format!("sentinel-w{idx}"))
                .spawn(move || {
                    worker_loop(rx, rtx, wake, m, s, model_id_prefix, sess_cap, ip_cap);
                })
                .map_err(ServerError::Io)?;
            senders.push(tx);
            handles.push(handle);
        }
        Ok(Self { senders, reply_rx, wake_rx, wake_signal, handles })
    }

    pub(crate) fn shutdown(mut self) {
        self.senders.clear();
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn worker_loop(
    rx: mpsc::Receiver<WorkerMsg>,
    reply_tx: mpsc::Sender<WorkerOut>,
    wake: Arc<WakeSignal>,
    model: Arc<SentinelModel>,
    secret: Arc<[u8]>,
    model_id_prefix: [u8; 4],
    sess_cap: usize,
    ip_cap: usize,
) {
    let mut tracker = WindowTracker::from_header_with_capacities(model.header(), sess_cap, ip_cap);
    let mut scratch = ScratchBuf::new();
    let mut seq_buf = Box::new([[0i16; EVENT_FEATURES]; WINDOW_LEN]);
    let mut summary_buf = [0.0f32; SUMMARY_FEATURES];
    let mut verdicts = [None, None];
    while let Ok(msg) = rx.recv() {
        match msg {
            WorkerMsg::Event { peer_id, frame } => {
                let count = tracker.process_event(
                    &frame,
                    &mut seq_buf,
                    &mut summary_buf,
                    |_scope, seq, len, summary| model.infer(&seq[..len], len, summary, &mut scratch),
                    &mut verdicts,
                );
                for unsigned in verdicts.iter().take(count).flatten() {
                    let bytes = unsigned.sign_into_frame(model_id_prefix, &secret).encode();
                    if reply_tx.send(WorkerOut::Verdict { peer_id, bytes }).is_err() {
                        return;
                    }
                    wake.notify();
                }
            }
            WorkerMsg::Barrier { peer_id, barrier_id } => {
                if reply_tx.send(WorkerOut::BarrierAck { peer_id, barrier_id }).is_err() {
                    return;
                }
                wake.notify();
            }
        }
    }
}
