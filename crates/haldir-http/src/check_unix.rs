//! Hardened Unix Domain Socket listener for the isolated data-plane `/_haldir/check` endpoint.
//!
//! Bypasses TCP/IP loopback framing between a co-located reverse proxy (Nginx/Caddy/HAProxy)
//! and Haldir while preserving mode-0660 permissions, live-socket/non-socket refusal, inode-verified
//! cleanup on drop, connection semaphores, header timeouts, and graceful drain.

#[cfg(not(unix))]
use std::path::{Path, PathBuf};

#[cfg(not(unix))]
use tokio::sync::watch;

#[cfg(not(unix))]
use crate::conn::AcceptOptions;
#[cfg(not(unix))]
use crate::state::{HttpError, HttpState};

#[cfg(unix)]
mod unix_impl {
    use std::fs::Permissions;
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixListener as StdUnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::{Semaphore, watch};
    use tokio::task::JoinSet;
    use tokio::time::Instant;
    use tracing::warn;

    use crate::check_service::{ACCEPT_ERROR_BACKOFF, GRACEFUL_DRAIN_TIMEOUT, serve_check_io};
    use crate::conn::AcceptOptions;
    use crate::state::{HttpError, HttpState, PeerInfo};

    pub(crate) struct UnixSocketGuard {
        path: PathBuf,
        dev: u64,
        ino: u64,
    }

    impl Drop for UnixSocketGuard {
        fn drop(&mut self) {
            if std::fs::symlink_metadata(&self.path)
                .is_ok_and(|m| (m.dev(), m.ino()) == (self.dev, self.ino))
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    pub(crate) struct BoundCheckUnix {
        listener: StdUnixListener,
        path: PathBuf,
        _guard: UnixSocketGuard,
    }

    impl BoundCheckUnix {
        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    /// Only `ECONNREFUSED` / `ENOENT` prove a stale socket; `EAGAIN`, `EACCES`, `EPERM`, etc.
    /// are treated as live so we never unlink an active or inaccessible socket.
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
        use std::os::unix::net::UnixStream as StdUnixStream;
        !matches!(
            StdUnixStream::connect(path),
            Err(ref e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound)
        )
    }

    fn cleanup_stale_socket(path: &Path) -> Result<(), HttpError> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_socket() => Err(HttpError::InvalidConfig(format!(
                "refusing to overwrite non-socket path {}",
                path.display()
            ))),
            Ok(_) if has_listener(path) => Err(HttpError::InvalidConfig(format!(
                "check unix socket {} is already in use by another process",
                path.display()
            ))),
            Ok(_) => Ok(std::fs::remove_file(path)?),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(HttpError::Io(err)),
        }
    }

    #[cfg(target_os = "linux")]
    static UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[cfg(target_os = "linux")]
    struct UmaskGuard(rustix::fs::Mode);
    #[cfg(target_os = "linux")]
    impl Drop for UmaskGuard {
        fn drop(&mut self) { let _ = rustix::process::umask(self.0); }
    }

    pub(crate) fn bind_check_unix_socket(raw_path: &str) -> Result<BoundCheckUnix, HttpError> {
        let path = PathBuf::from(raw_path.trim());
        cleanup_stale_socket(&path)?;
        #[cfg(target_os = "linux")]
        let listener = {
            let _lock = UMASK_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let _umask = UmaskGuard(rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o007)));
            StdUnixListener::bind(&path)?
        };
        #[cfg(all(unix, not(target_os = "linux")))]
        let listener = StdUnixListener::bind(&path)?;
        let meta = std::fs::symlink_metadata(&path)?;
        let guard = UnixSocketGuard { path: path.clone(), dev: meta.dev(), ino: meta.ino() };
        std::fs::set_permissions(&path, Permissions::from_mode(0o660))?;
        listener.set_nonblocking(true)?;
        Ok(BoundCheckUnix { listener, path, _guard: guard })
    }

    async fn accept_unix(listener: &UnixListener, pause_until: Instant) -> std::io::Result<UnixStream> {
        if Instant::now() < pause_until { tokio::time::sleep_until(pause_until).await; }
        listener.accept().await.map(|(stream, _)| stream)
    }

    pub(crate) async fn accept_check_unix_loop(
        bound: BoundCheckUnix,
        state: HttpState,
        opts: AcceptOptions,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), HttpError> {
        let _guard = bound._guard;
        let listener = UnixListener::from_std(bound.listener)?;
        let conn_permits = Arc::new(Semaphore::new(opts.max_connections.max(1)));
        let (mut conns, mut pause_until) = (JoinSet::new(), Instant::now());
        if *shutdown_rx.borrow() { return Ok(()); }
        let local_peer = PeerInfo { tcp_peer: IpAddr::V4(Ipv4Addr::LOCALHOST), proxy_v2_ip: None };
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => { if changed.is_err() || *shutdown_rx.borrow() { break; } }
                permit = Arc::clone(&conn_permits).acquire_owned() => {
                    let Ok(permit) = permit else { break };
                    let accepted = tokio::select! {
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() { break; }
                            continue;
                        }
                        res = accept_unix(&listener, pause_until) => res,
                    };
                    let stream = match accepted {
                        Ok(s) => s,
                        Err(err) if matches!(err.kind(), ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::InvalidInput) => continue,
                        Err(err) => {
                            warn!(error = %err, path = %bound.path.display(), "Unix check accept error");
                            pause_until = Instant::now() + ACCEPT_ERROR_BACKOFF;
                            continue;
                        }
                    };
                    while conns.try_join_next().is_some() {}
                    let (st, rx, timeout) = (state.clone(), shutdown_rx.clone(), opts.header_read_timeout);
                    conns.spawn(async move {
                        let _permit = permit;
                        serve_check_io(stream, st, local_peer, "unix", timeout, rx).await;
                    });
                }
            }
        }
        drop(listener);
        let _ = tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, async {
            while conns.join_next().await.is_some() {}
        }).await;
        conns.abort_all();
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) use unix_impl::{BoundCheckUnix, accept_check_unix_loop, bind_check_unix_socket};

#[cfg(not(unix))]
pub(crate) struct BoundCheckUnix(PathBuf);

#[cfg(not(unix))]
impl BoundCheckUnix {
    pub(crate) fn path(&self) -> &Path { &self.0 }
}

#[cfg(not(unix))]
pub(crate) fn bind_check_unix_socket(_raw_path: &str) -> Result<BoundCheckUnix, HttpError> {
    Err(HttpError::InvalidConfig("http.check_unix_socket is only supported on Unix platforms".to_owned()))
}

#[cfg(not(unix))]
pub(crate) async fn accept_check_unix_loop(
    _bound: BoundCheckUnix, _state: HttpState, _opts: AcceptOptions, _shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    Ok(())
}
