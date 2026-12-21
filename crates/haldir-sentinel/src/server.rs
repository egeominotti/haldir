//! Framed Unix Domain Socket server loop with `0660` permissions and Linux `SO_PEERCRED` auth.

#[cfg(unix)]
use std::io::{ErrorKind, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use haldir_sentinel_proto::arch::{EVENT_FEATURES, SUMMARY_FEATURES, WINDOW_LEN};
#[cfg(unix)]
use haldir_sentinel_proto::wire::{
    EVENT_FRAME_LEN, FRAME_KIND_EVENT, FRAME_KIND_HEARTBEAT, HEARTBEAT_FRAME_LEN,
    SentinelEventFrame, SentinelHeartbeatFrame, WIRE_MAGIC, WIRE_VERSION,
};

#[cfg(unix)]
use crate::model::{ScratchBuf, SentinelModel};
pub use crate::server_io::ServerError;
#[cfg(unix)]
use crate::server_io::{
    ReadStatus, SocketCleanupGuard, bind_unix_socket, check_peercred, read_exact_poll,
};
#[cfg(unix)]
use crate::window::WindowTracker;

#[cfg(unix)]
const FRAME_HEADER_LEN: usize = 4;
#[cfg(unix)]
const IDLE_POLL_SLICE: Duration = Duration::from_millis(200);

/// Runtime settings for [`run_unix_server`].
#[derive(Debug, Clone)]
pub struct SentinelServerConfig {
    pub socket_path: PathBuf,
    pub secret: Vec<u8>,
    pub allow_uid: Option<u32>,
    pub allow_gid: Option<u32>,
    pub io_timeout: Duration,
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
fn handle_peer(
    mut stream: UnixStream,
    cfg: &SentinelServerConfig,
    model: &SentinelModel,
    state: &mut ServerState,
    shutdown: &AtomicBool,
) {
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let io_timeout = cfg.io_timeout.max(Duration::from_millis(1));
    let read_slice = io_timeout.min(IDLE_POLL_SLICE);
    if stream.set_read_timeout(Some(read_slice)).is_err()
        || stream.set_write_timeout(Some(io_timeout)).is_err()
    {
        return;
    }
    if !check_peercred(&stream, cfg.allow_uid, cfg.allow_gid) {
        return;
    }

    let mut frame_buf = [0u8; EVENT_FRAME_LEN];
    let mut verdicts = [None, None];
    loop {
        match read_exact_poll(
            &mut stream,
            &mut frame_buf[..FRAME_HEADER_LEN],
            io_timeout,
            shutdown,
            true,
        ) {
            ReadStatus::Ok => {}
            ReadStatus::PeerClosed | ReadStatus::Shutdown => return,
        }
        let magic = u16::from_le_bytes([frame_buf[0], frame_buf[1]]);
        let ver = frame_buf[2];
        let kind = frame_buf[3];
        if magic != WIRE_MAGIC || ver != WIRE_VERSION {
            return;
        }
        match kind {
            FRAME_KIND_EVENT => {
                match read_exact_poll(
                    &mut stream,
                    &mut frame_buf[FRAME_HEADER_LEN..EVENT_FRAME_LEN],
                    io_timeout,
                    shutdown,
                    false,
                ) {
                    ReadStatus::Ok => {}
                    ReadStatus::PeerClosed | ReadStatus::Shutdown => return,
                }
                let Ok(event) = SentinelEventFrame::decode(&frame_buf[..EVENT_FRAME_LEN]) else {
                    return;
                };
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
                    if stream.write_all(&signed.encode()).is_err() {
                        return;
                    }
                }
            }
            FRAME_KIND_HEARTBEAT => {
                match read_exact_poll(
                    &mut stream,
                    &mut frame_buf[FRAME_HEADER_LEN..HEARTBEAT_FRAME_LEN],
                    io_timeout,
                    shutdown,
                    false,
                ) {
                    ReadStatus::Ok => {}
                    ReadStatus::PeerClosed | ReadStatus::Shutdown => return,
                }
                let Ok(hb) = SentinelHeartbeatFrame::decode(&frame_buf[..HEARTBEAT_FRAME_LEN])
                else {
                    return;
                };
                if stream.write_all(&hb.encode()).is_err() {
                    return;
                }
            }
            _ => return,
        }
    }
}

/// Runs the single-threaded framed Unix Domain Socket sidecar loop until `shutdown` becomes `true`.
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
    let listener = bind_unix_socket(&cfg.socket_path)?;
    let _cleanup = SocketCleanupGuard(cfg.socket_path.clone());
    let poll_interval = cfg.accept_poll_interval.max(Duration::from_millis(1));
    let mut state = ServerState {
        tracker: WindowTracker::from_header(model.header()),
        scratch: ScratchBuf::new(),
        seq_buf: Box::new([[0i16; EVENT_FEATURES]; WINDOW_LEN]),
        summary_buf: [0.0f32; SUMMARY_FEATURES],
        model_id_prefix,
    };

    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _addr)) => handle_peer(stream, cfg, model, &mut state, &shutdown),
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                thread::sleep(poll_interval);
            }
            Err(err)
                if matches!(err.kind(), ErrorKind::Interrupted | ErrorKind::ConnectionAborted) => {}
            Err(err) => return Err(ServerError::Io(err)),
        }
    }
    Ok(())
}
