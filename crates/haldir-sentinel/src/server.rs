//! Non-blocking bounded multi-peer Unix Domain Socket server (`0660`, Linux `SO_PEERCRED`).

use std::fmt;
#[cfg(unix)]
use std::io::ErrorKind;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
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
    PeerSlot, PeerStep, ReadFrame, bind_unix_socket, check_peercred, wait_for_io,
};
#[cfg(unix)]
use crate::window::WindowTracker;
#[cfg(unix)]
use crate::server_multi::run_multi_worker_server;

pub const MAX_CONCURRENT_PEERS: usize = 8;
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(45);

/// Runtime settings for [`run_unix_server`].
#[derive(Clone)]
pub struct SentinelServerConfig {
    pub socket_path: PathBuf,
    pub secret: Vec<u8>,
    pub allow_uid: Option<u32>,
    pub allow_gid: Option<u32>,
    pub workers: usize,
    pub io_timeout: Duration,
    pub idle_timeout: Duration,
    pub accept_poll_interval: Duration,
}

impl fmt::Debug for SentinelServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentinelServerConfig")
            .field("socket_path", &self.socket_path)
            .field("secret", &"<redacted>")
            .field("allow_uid", &self.allow_uid)
            .field("allow_gid", &self.allow_gid)
            .field("workers", &self.workers)
            .field("io_timeout", &self.io_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("accept_poll_interval", &self.accept_poll_interval)
            .finish()
    }
}

impl SentinelServerConfig {
    pub fn new(socket_path: PathBuf, secret: Vec<u8>) -> Self {
        Self {
            socket_path,
            secret,
            allow_uid: None,
            allow_gid: None,
            workers: 1,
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
    start: usize,
    frame_len: usize,
    cfg: &SentinelServerConfig,
    model: &SentinelModel,
    state: &mut ServerState,
    now: Instant,
) -> bool {
    let frame_bytes = &peer.buf[start..start + frame_len];
    match frame_bytes[3] {
        FRAME_KIND_EVENT if frame_len == EVENT_FRAME_LEN => {
            let Ok(event) = SentinelEventFrame::decode(frame_bytes) else {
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
            let Ok(hb) = SentinelHeartbeatFrame::decode(frame_bytes) else {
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
    if peer.has_pending_out() {
        let res = peer.flush_out(io_timeout, now);
        if matches!(res, PeerStep::Close) || peer.has_pending_out() {
            return res;
        }
    }
    if peer.buffered_len() == 0 && now.duration_since(peer.last_active) >= idle_timeout {
        return PeerStep::Close;
    }
    if peer.buffered_len() > 0 && peer.frame_started.is_some_and(|t| now.duration_since(t) >= io_timeout) {
        return PeerStep::Close;
    }

    match peer.read_next_frame(now) {
        ReadFrame::Close => PeerStep::Close,
        ReadFrame::Pending(progressed) => PeerStep::Keep(progressed),
        ReadFrame::Complete(start, target) => {
            if !dispatch_frame(peer, start, target, cfg, model, state, now) {
                return PeerStep::Close;
            }
            if peer.has_pending_out() {
                return match peer.flush_out(io_timeout, now) {
                    PeerStep::Close => PeerStep::Close,
                    PeerStep::Keep(_) => PeerStep::Keep(true),
                };
            }
            PeerStep::Keep(true)
        }
    }
}

#[cfg(unix)]
fn peer_poll_interest(peer: &PeerSlot) -> (&std::os::unix::net::UnixStream, bool, bool) {
    let want_write = peer.has_pending_out();
    (&peer.stream, !want_write, want_write)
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
    if cfg.workers > 1 {
        return run_multi_worker_server(cfg, model, &listener, model_id_prefix, shutdown);
    }

    let io_timeout = cfg.io_timeout.max(Duration::from_millis(1));
    let idle_timeout = cfg.idle_timeout.max(Duration::from_millis(1));
    let poll_wait = cfg
        .accept_poll_interval
        .max(Duration::from_millis(1))
        .min(io_timeout)
        .min(idle_timeout);
    let mut state = ServerState {
        tracker: WindowTracker::from_header(model.header()),
        scratch: ScratchBuf::new(),
        seq_buf: Box::new([[0i16; EVENT_FEATURES]; WINDOW_LEN]),
        summary_buf: [0.0f32; SUMMARY_FEATURES],
        model_id_prefix,
    };
    let mut peers: Vec<PeerSlot> = Vec::with_capacity(MAX_CONCURRENT_PEERS);
    let mut next_peer_id = 1u64;

    while !shutdown.load(Ordering::Acquire) {
        let now = Instant::now();
        let mut made_progress = false;
        for _ in 0..MAX_CONCURRENT_PEERS {
            match listener.accept() {
                Ok((stream, _addr)) => {
                    if peers.len() >= MAX_CONCURRENT_PEERS
                        || stream.set_nonblocking(true).is_err()
                        || !check_peercred(&stream, cfg.allow_uid, cfg.allow_gid)
                    {
                        continue;
                    }
                    let id = next_peer_id;
                    next_peer_id = next_peer_id.wrapping_add(1);
                    peers.push(PeerSlot::new(id, stream, now));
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
            wait_for_io(
                &listener,
                peers.iter().map(peer_poll_interest),
                None,
                poll_wait,
            );
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    #[test]
    fn test_peer_poll_interest_gates_read_on_pending_outbound() {
        let (server_side, mut client_side) = UnixStream::pair().expect("pair");
        server_side.set_nonblocking(true).expect("nonblocking");
        let now = Instant::now();
        let mut slot = PeerSlot::new(1, server_side, now);

        let (_, want_read, want_write) = peer_poll_interest(&slot);
        assert!(want_read && !want_write, "idle peer must poll read only");

        assert!(slot.queue_bytes(b"pending-reply", now));
        client_side.write_all(b"inbound-bytes").expect("write inbound");
        let (_, want_read, want_write) = peer_poll_interest(&slot);
        assert!(
            !want_read && want_write,
            "peer with pending outbound bytes must not poll POLLIN (would busy-spin)"
        );
    }
}
