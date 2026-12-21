//! Unix Domain Socket binding, cleanup guard, Linux `SO_PEERCRED`, and bounded frame reads.

use std::error::Error;
use std::fmt;
use std::io;
#[cfg(unix)]
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant};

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

#[cfg(unix)]
pub(crate) fn bind_unix_socket(path: &Path) -> Result<UnixListener, ServerError> {
    cleanup_stale_socket(path)?;
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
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
pub(crate) enum ReadStatus {
    Ok,
    PeerClosed,
    Shutdown,
}

#[cfg(unix)]
pub(crate) fn read_exact_poll(
    stream: &mut UnixStream,
    buf: &mut [u8],
    io_timeout: Duration,
    shutdown: &AtomicBool,
    allow_idle_wait: bool,
) -> ReadStatus {
    let mut filled = 0usize;
    let mut deadline: Option<Instant> = if allow_idle_wait {
        None
    } else {
        Some(Instant::now() + io_timeout)
    };
    while filled < buf.len() {
        if shutdown.load(Ordering::Acquire) {
            return ReadStatus::Shutdown;
        }
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return ReadStatus::PeerClosed,
            Ok(n) => {
                filled += n;
                if deadline.is_none() {
                    deadline = Some(Instant::now() + io_timeout);
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if let Some(limit) = deadline
                    && Instant::now() >= limit
                {
                    return ReadStatus::PeerClosed;
                }
            }
            Err(_) => return ReadStatus::PeerClosed,
        }
    }
    ReadStatus::Ok
}
