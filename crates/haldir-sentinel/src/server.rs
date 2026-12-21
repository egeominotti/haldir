//! Non-blocking bounded multi-peer Unix Domain Socket server (`0660`, Linux `SO_PEERCRED`).

#[cfg(unix)]
use std::io::{ErrorKind, Read};
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::thread;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
use haldir_sentinel_proto::arch::{EVENT_FEATURES, SUMMARY_FEATURES, WINDOW_LEN};
#[cfg(unix)]
use haldir_sentinel_proto::wire::{
    EVENT_FRAME_LEN, FRAME_KIND_EVENT, FRAME_KIND_HEARTBEAT, HEARTBEAT_FRAME_LEN,
    SentinelEventFrame, SentinelHeartbeatFrame,
};

#[cfg(unix)]
use crate::model::{ScratchBuf, SentinelModel};
pub use crate::server_io::ServerError;
#[cfg(unix)]
use crate::server_io::{
    FRAME_HEADER_LEN, PeerSlot, PeerStep, bind_unix_socket, check_peercred, target_frame_len,
};
#[cfg(unix)]
use crate::window::WindowTracker;

pub const MAX_CONCURRENT_PEERS: usize = 8;
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(45);

#[cfg(unix)]
const ACTIVE_POLL_CAP: Duration = Duration::from_millis(2);

/// Runtime settings for [`run_unix_server`].
#[derive(Debug, Clone)]
pub struct SentinelServerConfig {
    pub socket_path: PathBuf,
    pub secret: Vec<u8>,
    pub allow_uid: Option<u32>,
    pub allow_gid: Option<u32>,
    pub io_timeout: Duration,
    pub idle_timeout: Duration,
    pub accept_poll_interval: Duration,
}

impl SentinelServerConfig {
    pub fn new(socket_path: PathBuf, secret: Vec<u8>) -> Self {
        Self {
            socket_path,
            secret,
            allow_uid: None,
            allow_gid: None,
            io_timeout: Duration::from_secs(5),
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            accept_poll_interval: Duration::from_millis(50),
        }
    }
}

#[cfg(unix)]
struct ServerState {
    tracker: WindowTracker,
    scratch: ScratchBuf,
    seq_buf: Box<[[i16; EVENT_FEATURES]; WINDOW_LEN]>,
    summary_buf: [f32; SUMMARY_FEATURES],
    model_id_prefix: [u8; 4],
}

#[cfg(unix)]
fn dispatch_frame(
    peer: &mut PeerSlot,
    frame_len: usize,
    cfg: &SentinelServerConfig,
    model: &SentinelModel,
    state: &mut ServerState,
    now: Instant,
) -> bool {
    let kind = peer.buf[3];
    match kind {
        FRAME_KIND_EVENT if frame_len == EVENT_FRAME_LEN => {
            let Ok(event) = SentinelEventFrame::decode(&peer.buf[..EVENT_FRAME_LEN]) else {
                return false;
            };
            let mut verdicts = [None, None];
            let count = state.tracker.process_event(
                &event,
                &mut state.seq_buf,
                &mut state.summary_buf,
                |_scope, seq, len, summary| {
                    model.infer(&seq[..len], len, summary, &mut state.scratch)
                },
                &mut verdicts,
            );
            for unsigned in verdicts.iter().take(count).flatten() {
                let signed = unsigned.sign_into_frame(state.model_id_prefix, &cfg.secret);
                if !peer.queue_bytes(&signed.encode(), now) {
                    return false;
                }
            }
            true
        }
        FRAME_KIND_HEARTBEAT if frame_len == HEARTBEAT_FRAME_LEN => {
            let Ok(hb) = SentinelHeartbeatFrame::decode(&peer.buf[..HEARTBEAT_FRAME_LEN]) else {
                return false;
            };
            peer.queue_bytes(&hb.encode(), now)
        }
        _ => false,
    }
}

#[cfg(unix)]
fn step_peer(
    peer: &mut PeerSlot,
    cfg: &SentinelServerConfig,
    model: &SentinelModel,
    state: &mut ServerState,
    io_timeout: Duration,
    idle_timeout: Duration,
    now: Instant,
) -> PeerStep {
    if peer.out_pos < peer.out_len {
        let res = peer.flush_out(io_timeout, now);
        if matches!(res, PeerStep::Close) || peer.out_pos < peer.out_len {
            return res;
        }
    }
    if peer.filled == 0 && now.duration_since(peer.last_active) >= idle_timeout {
        return PeerStep::Close;
    }
    if peer.filled > 0 && peer.frame_started.is_some_and(|t| now.duration_since(t) >= io_timeout) {
        return PeerStep::Close;
    }

    let mut progressed = false;
    loop {
        let target = if peer.filled < FRAME_HEADER_LEN {
            FRAME_HEADER_LEN
        } else {
            let Some(len) = target_frame_len(&peer.buf[..FRAME_HEADER_LEN]) else {
                return PeerStep::Close;
            };
            len
        };
        match peer.stream.read(&mut peer.buf[peer.filled..target]) {
            Ok(0) => return PeerStep::Close,
            Ok(n) => {
                peer.filled += n;
                peer.last_active = now;
                if peer.frame_started.is_none() {
                    peer.frame_started = Some(now);
                }
                progressed = true;
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return PeerStep::Keep(progressed);
            }
            Err(_) => return PeerStep::Close,
        }
        if peer.filled == FRAME_HEADER_LEN
            && target_frame_len(&peer.buf[..FRAME_HEADER_LEN]).is_none()
        {
            return PeerStep::Close;
        }
        if peer.filled == target && target > FRAME_HEADER_LEN {
            peer.filled = 0;
            peer.frame_started = None;
            if !dispatch_frame(peer, target, cfg, model, state, now) {
                return PeerStep::Close;
            }
            if peer.out_pos < peer.out_len {
                return match peer.flush_out(io_timeout, now) {
                    PeerStep::Close => PeerStep::Close,
                    PeerStep::Keep(_) => PeerStep::Keep(true),
                };
            }
            return PeerStep::Keep(true);
        }
    }
}

/// Runs the bounded non-blocking multi-peer Unix Domain Socket server until `shutdown` is set.
#[cfg(unix)]
pub fn run_unix_server(
    cfg: &SentinelServerConfig,
    model: &SentinelModel,
    shutdown: Arc<AtomicBool>,
) -> Result<(), ServerError> {
    if cfg.secret.is_empty() {
        return Err(ServerError::EmptySecret);
    }
    let model_id_prefix: [u8; 4] = model.header().model_id[..4]
        .try_into()
        .map_err(|_| ServerError::InvalidModelId)?;
    let (listener, _cleanup) = bind_unix_socket(&cfg.socket_path)?;
    let io_timeout = cfg.io_timeout.max(Duration::from_millis(1));
    let idle_timeout = cfg.idle_timeout.max(Duration::from_millis(1));
    let idle_poll = cfg.accept_poll_interval.max(Duration::from_millis(1));
    let active_poll = idle_poll.min(ACTIVE_POLL_CAP);
    let mut state = ServerState {
        tracker: WindowTracker::from_header(model.header()),
        scratch: ScratchBuf::new(),
        seq_buf: Box::new([[0i16; EVENT_FEATURES]; WINDOW_LEN]),
        summary_buf: [0.0f32; SUMMARY_FEATURES],
        model_id_prefix,
    };
    let mut peers: Vec<PeerSlot> = Vec::with_capacity(MAX_CONCURRENT_PEERS);

    while !shutdown.load(Ordering::Acquire) {
        let now = Instant::now();
        let mut made_progress = false;
        for _ in 0..MAX_CONCURRENT_PEERS {
            match listener.accept() {
                Ok((stream, _addr)) => {
                    if peers.len() >= MAX_CONCURRENT_PEERS {
                        continue;
                    }
                    if stream.set_nonblocking(true).is_err()
                        || !check_peercred(&stream, cfg.allow_uid, cfg.allow_gid)
                    {
                        continue;
                    }
                    peers.push(PeerSlot::new(stream, now));
                    made_progress = true;
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err)
                    if matches!(err.kind(), ErrorKind::Interrupted | ErrorKind::ConnectionAborted) => {}
                Err(err) => return Err(ServerError::Io(err)),
            }
        }
        let mut i = 0usize;
        while i < peers.len() {
            match step_peer(&mut peers[i], cfg, model, &mut state, io_timeout, idle_timeout, now) {
                PeerStep::Close => {
                    peers.swap_remove(i);
                }
                PeerStep::Keep(progressed) => {
                    made_progress |= progressed;
                    i += 1;
                }
            }
        }
        if !made_progress {
            thread::sleep(if peers.is_empty() { idle_poll } else { active_poll });
        }
    }
    Ok(())
}
