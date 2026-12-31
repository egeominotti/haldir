//! Unix Domain Socket binding, cleanup guard, Linux `SO_PEERCRED`, non-blocking peer I/O, and poll.

use std::{error::Error, fmt, io, path::PathBuf};
#[cfg(unix)]
use std::{
    collections::VecDeque,
    fs::Permissions,
    io::{ErrorKind, Read, Write},
    os::unix::{fs::{FileTypeExt, MetadataExt, PermissionsExt}, net::{UnixListener, UnixStream}},
    path::Path,
    time::{Duration, Instant},
};

#[cfg(unix)]
use haldir_sentinel_proto::wire::{
    EVENT_FRAME_LEN, FRAME_KIND_EVENT, FRAME_KIND_HEARTBEAT, HEARTBEAT_FRAME_LEN, WIRE_MAGIC, WIRE_VERSION,
};

#[cfg(unix)]
pub(crate) const FRAME_HEADER_LEN: usize = 4;
#[cfg(unix)]
pub(crate) const MAX_PEER_OUT_BYTES: usize = 131_072;
#[cfg(unix)]
const PEER_READ_BUF_LEN: usize = 4_096;

/// Errors returned during socket validation, binding, or server operation.
#[derive(Debug)]
pub enum ServerError {
    Io(io::Error),
    SocketPathNotSocket(PathBuf),
    SocketInUse(PathBuf),
    EmptySecret,
    InvalidModelId,
}

impl From<io::Error> for ServerError {
    fn from(err: io::Error) -> Self { Self::Io(err) }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "unix socket i/o error: {err}"),
            Self::SocketPathNotSocket(p) => write!(f, "refusing to overwrite non-socket path {}", p.display()),
            Self::SocketInUse(p) => write!(f, "{} is in use by a running process, such as haldir-sentinel.service", p.display()),
            Self::EmptySecret => f.write_str("verdict MAC secret must not be empty"),
            Self::InvalidModelId => f.write_str("model header missing 4-byte model_id prefix"),
        }
    }
}

impl Error for ServerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self { Self::Io(err) => Some(err), _ => None }
    }
}

/// Removes the socket on drop, unless another process has put its own at the path meanwhile.
#[cfg(unix)]
pub(crate) struct SocketCleanupGuard { path: PathBuf, dev: u64, ino: u64 }

#[cfg(unix)]
impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == (self.dev, self.ino)) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Removes the socket that a killed process left at `path`, never the one of a running process.
#[cfg(unix)]
fn cleanup_stale_socket(path: &Path) -> Result<(), ServerError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_socket() => Err(ServerError::SocketPathNotSocket(path.to_path_buf())),
        Ok(_) if has_listener(path) => Err(ServerError::SocketInUse(path.to_path_buf())),
        Ok(_) => Ok(std::fs::remove_file(path)?),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ServerError::Io(err)),
    }
}

/// Whether a process listens at `path`. Only `ECONNREFUSED` / `ENOENT` prove a stale socket;
/// `EAGAIN`, `EACCES`, `EPERM`, `EPROTOTYPE`, etc. are treated as live so we never unlink them.
#[cfg(target_os = "linux")]
fn has_listener(path: &Path) -> bool {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
    let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
    let connected = SocketAddrUnix::new(path).and_then(|addr| {
        connect(socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None)?, &addr)
    });
    !matches!(connected, Err(rustix::io::Errno::CONNREFUSED | rustix::io::Errno::NOENT))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn has_listener(path: &Path) -> bool {
    !matches!(UnixStream::connect(path), Err(ref e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound))
}

#[cfg(target_os = "linux")]
static UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[cfg(target_os = "linux")]
struct UmaskGuard(rustix::fs::Mode);
#[cfg(target_os = "linux")]
impl Drop for UmaskGuard {
    fn drop(&mut self) { let _ = rustix::process::umask(self.0); }
}

/// Binds a non-blocking `0660` Unix socket and arms [`SocketCleanupGuard`] immediately after `bind`.
#[cfg(unix)]
pub(crate) fn bind_unix_socket(path: &Path) -> Result<(UnixListener, SocketCleanupGuard), ServerError> {
    cleanup_stale_socket(path)?;
    #[cfg(target_os = "linux")]
    let listener = {
        let _lock = UMASK_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let _umask = UmaskGuard(rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o007)));
        UnixListener::bind(path)?
    };
    #[cfg(all(unix, not(target_os = "linux")))]
    let listener = UnixListener::bind(path)?;
    let meta = std::fs::symlink_metadata(path)?;
    let guard = SocketCleanupGuard { path: path.to_path_buf(), dev: meta.dev(), ino: meta.ino() };
    std::fs::set_permissions(path, Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    Ok((listener, guard))
}

#[cfg(target_os = "linux")]
pub(crate) fn check_peercred(stream: &UnixStream, allow_uid: Option<u32>, allow_gid: Option<u32>) -> bool {
    let Ok(cred) = rustix::net::sockopt::socket_peercred(stream) else { return false; };
    let (peer_uid, peer_gid) = (cred.uid.as_raw(), cred.gid.as_raw());
    match (allow_uid, allow_gid) {
        (Some(u), Some(g)) => peer_uid == u || peer_gid == g,
        (Some(u), None) => peer_uid == u,
        (None, Some(g)) => peer_gid == g,
        (None, None) => {
            peer_uid == rustix::process::geteuid().as_raw()
                || peer_gid == rustix::process::getegid().as_raw()
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn check_peercred(_: &UnixStream, _: Option<u32>, _: Option<u32>) -> bool { true }

#[cfg(unix)]
pub(crate) enum PeerStep { Keep(bool), Close }

#[cfg(unix)]
pub(crate) enum ReadFrame { Complete(usize, usize), Pending(bool), Close }

#[cfg(unix)]
pub(crate) struct PeerSlot {
    pub(crate) id: u64,
    pub(crate) stream: UnixStream,
    pub(crate) buf: [u8; PEER_READ_BUF_LEN],
    rd_pos: usize,
    rd_len: usize,
    pub(crate) last_active: Instant,
    pub(crate) frame_started: Option<Instant>,
    pub(crate) out_buf: VecDeque<u8>,
    pub(crate) write_started: Option<Instant>,
}

#[cfg(unix)]
impl PeerSlot {
    pub(crate) fn new(id: u64, stream: UnixStream, now: Instant) -> Self {
        Self {
            id, stream, buf: [0u8; PEER_READ_BUF_LEN], rd_pos: 0, rd_len: 0, last_active: now,
            frame_started: None, out_buf: VecDeque::new(), write_started: None,
        }
    }

    pub(crate) fn buffered_len(&self) -> usize { self.rd_len - self.rd_pos }

    pub(crate) fn has_pending_out(&self) -> bool { !self.out_buf.is_empty() }

    pub(crate) fn flush_out(&mut self, io_timeout: Duration, now: Instant) -> PeerStep {
        let mut progressed = false;
        while !self.out_buf.is_empty() {
            let (head, _) = self.out_buf.as_slices();
            if head.is_empty() {
                self.out_buf.make_contiguous();
                continue;
            }
            match self.stream.write(head) {
                Ok(0) => return PeerStep::Close,
                Ok(n) => { self.out_buf.drain(..n); self.last_active = now; progressed = true; }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if self.write_started.is_some_and(|t| now.duration_since(t) >= io_timeout) {
                        return PeerStep::Close;
                    }
                    return PeerStep::Keep(progressed);
                }
                Err(_) => return PeerStep::Close,
            }
        }
        self.write_started = None;
        PeerStep::Keep(progressed)
    }

    pub(crate) fn queue_bytes(&mut self, bytes: &[u8], now: Instant) -> bool {
        if self.out_buf.len().saturating_add(bytes.len()) > MAX_PEER_OUT_BYTES {
            return false;
        }
        self.out_buf.extend(bytes);
        self.last_active = now;
        if self.write_started.is_none() { self.write_started = Some(now); }
        true
    }

    pub(crate) fn read_next_frame(&mut self, now: Instant) -> ReadFrame {
        let mut progressed = false;
        loop {
            let avail = self.rd_len - self.rd_pos;
            if avail >= FRAME_HEADER_LEN {
                let Some(target) = target_frame_len(&self.buf[self.rd_pos..self.rd_pos + FRAME_HEADER_LEN]) else {
                    return ReadFrame::Close;
                };
                if avail >= target {
                    let start = self.rd_pos;
                    self.rd_pos += target;
                    if self.rd_pos == self.rd_len {
                        (self.rd_pos, self.rd_len, self.frame_started) = (0, 0, None);
                    } else {
                        self.frame_started = Some(now);
                    }
                    return ReadFrame::Complete(start, target);
                }
            }
            if self.rd_pos > 0 && self.buf.len() - self.rd_len < EVENT_FRAME_LEN {
                self.buf.copy_within(self.rd_pos..self.rd_len, 0);
                self.rd_len -= self.rd_pos;
                self.rd_pos = 0;
            }
            match self.stream.read(&mut self.buf[self.rd_len..]) {
                Ok(0) => return ReadFrame::Close,
                Ok(n) => {
                    self.rd_len += n;
                    self.last_active = now;
                    if self.frame_started.is_none() { self.frame_started = Some(now); }
                    progressed = true;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return ReadFrame::Pending(progressed);
                }
                Err(_) => return ReadFrame::Close,
            }
        }
    }
}

#[cfg(unix)]
pub(crate) fn target_frame_len(header: &[u8]) -> Option<usize> {
    let magic = u16::from_le_bytes([*header.first()?, *header.get(1)?]);
    let (ver, kind) = (*header.get(2)?, *header.get(3)?);
    if magic != WIRE_MAGIC || ver != WIRE_VERSION { return None; }
    match kind {
        FRAME_KIND_EVENT => Some(EVENT_FRAME_LEN),
        FRAME_KIND_HEARTBEAT => Some(HEARTBEAT_FRAME_LEN),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn wait_for_io<'a>(
    listener: &UnixListener,
    peers: impl IntoIterator<Item = (&'a UnixStream, bool, bool)>,
    wake_rx: Option<&UnixStream>,
    timeout: Duration,
) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = Vec::with_capacity(10);
    fds.push(PollFd::new(listener, PollFlags::IN));
    if let Some(wake) = wake_rx { fds.push(PollFd::new(wake, PollFlags::IN)); }
    for (stream, want_read, want_write) in peers {
        let mut flags = PollFlags::empty();
        if want_read { flags |= PollFlags::IN; }
        if want_write { flags |= PollFlags::OUT; }
        if !flags.is_empty() { fds.push(PollFd::new(stream, flags)); }
    }
    let ts = Timespec { tv_sec: timeout.as_secs().min(i64::MAX as u64) as _, tv_nsec: timeout.subsec_nanos() as _ };
    let _ = poll(&mut fds, Some(&ts));
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn wait_for_io<'a>(
    _listener: &UnixListener,
    peers: impl IntoIterator<Item = (&'a UnixStream, bool, bool)>,
    _wake_rx: Option<&UnixStream>,
    timeout: Duration,
) {
    let cap = if peers.into_iter().next().is_some() { timeout.min(Duration::from_millis(2)) } else { timeout };
    std::thread::sleep(cap);
}
