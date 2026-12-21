//! Unix Domain Socket binding, cleanup guard, Linux `SO_PEERCRED`, and non-blocking peer slots.

use std::error::Error;
use std::fmt;
use std::io;
#[cfg(unix)]
use std::io::{ErrorKind, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use haldir_sentinel_proto::wire::{
    EVENT_FRAME_LEN, FRAME_KIND_EVENT, FRAME_KIND_HEARTBEAT, HEARTBEAT_FRAME_LEN,
    VERDICT_FRAME_LEN, WIRE_MAGIC, WIRE_VERSION,
};

#[cfg(unix)]
pub(crate) const FRAME_HEADER_LEN: usize = 4;
#[cfg(unix)]
const OUT_BUF_CAP: usize = VERDICT_FRAME_LEN * 2;

/// Errors returned during socket validation, binding, or server operation.
#[derive(Debug)]
pub enum ServerError {
    Io(io::Error),
    SocketPathNotSocket(PathBuf),
    EmptySecret,
    InvalidModelId,
}

impl From<io::Error> for ServerError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "unix socket i/o error: {err}"),
            Self::SocketPathNotSocket(path) => {
                write!(f, "refusing to overwrite non-socket path {}", path.display())
            }
            Self::EmptySecret => f.write_str("verdict MAC secret must not be empty"),
            Self::InvalidModelId => f.write_str("model header missing 4-byte model_id prefix"),
        }
    }
}

impl Error for ServerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(unix)]
pub(crate) struct SocketCleanupGuard(pub(crate) PathBuf);

#[cfg(unix)]
impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        let _ = cleanup_stale_socket(&self.0);
    }
}

#[cfg(unix)]
fn cleanup_stale_socket(path: &Path) -> Result<(), ServerError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(ServerError::SocketPathNotSocket(path.to_path_buf()));
            }
            std::fs::remove_file(path)?;
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ServerError::Io(err)),
    }
}

/// Binds a non-blocking `0660` Unix socket, arming [`SocketCleanupGuard`] immediately after
/// `bind` so any subsequent `chmod` or `set_nonblocking` error cleans up the socket file.
#[cfg(unix)]
pub(crate) fn bind_unix_socket(path: &Path) -> Result<(UnixListener, SocketCleanupGuard), ServerError> {
    cleanup_stale_socket(path)?;
    let listener = UnixListener::bind(path)?;
    let guard = SocketCleanupGuard(path.to_path_buf());
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    Ok((listener, guard))
}

#[cfg(target_os = "linux")]
pub(crate) fn check_peercred(
    stream: &UnixStream,
    allow_uid: Option<u32>,
    allow_gid: Option<u32>,
) -> bool {
    let Ok(cred) = rustix::net::sockopt::socket_peercred(stream) else {
        return false;
    };
    let peer_uid = cred.uid.as_raw();
    let peer_gid = cred.gid.as_raw();
    match (allow_uid, allow_gid) {
        (Some(u), Some(g)) => peer_uid == u || peer_gid == g,
        (Some(u), None) => peer_uid == u,
        (None, Some(g)) => peer_gid == g,
        (None, None) => {
            let self_uid = rustix::process::geteuid().as_raw();
            let self_gid = rustix::process::getegid().as_raw();
            peer_uid == self_uid || peer_gid == self_gid
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn check_peercred(
    _stream: &UnixStream,
    _allow_uid: Option<u32>,
    _allow_gid: Option<u32>,
) -> bool {
    // Non-Linux Unix hosts (e.g., macOS test runs) do not expose Linux SO_PEERCRED.
    true
}

#[cfg(unix)]
pub(crate) enum PeerStep {
    Keep(bool),
    Close,
}

#[cfg(unix)]
pub(crate) struct PeerSlot {
    pub(crate) stream: UnixStream,
    pub(crate) buf: [u8; EVENT_FRAME_LEN],
    pub(crate) filled: usize,
    pub(crate) last_active: Instant,
    pub(crate) frame_started: Option<Instant>,
    pub(crate) out_buf: [u8; OUT_BUF_CAP],
    pub(crate) out_pos: usize,
    pub(crate) out_len: usize,
    pub(crate) write_started: Option<Instant>,
}

#[cfg(unix)]
impl PeerSlot {
    pub(crate) fn new(stream: UnixStream, now: Instant) -> Self {
        Self {
            stream,
            buf: [0u8; EVENT_FRAME_LEN],
            filled: 0,
            last_active: now,
            frame_started: None,
            out_buf: [0u8; OUT_BUF_CAP],
            out_pos: 0,
            out_len: 0,
            write_started: None,
        }
    }

    pub(crate) fn flush_out(&mut self, io_timeout: Duration, now: Instant) -> PeerStep {
        let mut progressed = false;
        while self.out_pos < self.out_len {
            match self.stream.write(&self.out_buf[self.out_pos..self.out_len]) {
                Ok(0) => return PeerStep::Close,
                Ok(n) => {
                    self.out_pos += n;
                    self.last_active = now;
                    progressed = true;
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if self.write_started.is_some_and(|t| now.duration_since(t) >= io_timeout) {
                        return PeerStep::Close;
                    }
                    return PeerStep::Keep(progressed);
                }
                Err(_) => return PeerStep::Close,
            }
        }
        self.out_pos = 0;
        self.out_len = 0;
        self.write_started = None;
        PeerStep::Keep(progressed)
    }

    pub(crate) fn queue_bytes(&mut self, bytes: &[u8], now: Instant) -> bool {
        let Some(end) = self.out_len.checked_add(bytes.len()) else {
            return false;
        };
        let Some(dst) = self.out_buf.get_mut(self.out_len..end) else {
            return false;
        };
        dst.copy_from_slice(bytes);
        self.out_len = end;
        if self.write_started.is_none() {
            self.write_started = Some(now);
        }
        true
    }
}

#[cfg(unix)]
pub(crate) fn target_frame_len(header: &[u8]) -> Option<usize> {
    let magic = u16::from_le_bytes([*header.first()?, *header.get(1)?]);
    let ver = *header.get(2)?;
    let kind = *header.get(3)?;
    if magic != WIRE_MAGIC || ver != WIRE_VERSION {
        return None;
    }
    match kind {
        FRAME_KIND_EVENT => Some(EVENT_FRAME_LEN),
        FRAME_KIND_HEARTBEAT => Some(HEARTBEAT_FRAME_LEN),
        _ => None,
    }
}
