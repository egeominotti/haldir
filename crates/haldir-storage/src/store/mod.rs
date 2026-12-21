use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};

use rusqlite::Connection;
use tokio::sync::oneshot;

use crate::migrations::apply_migrations;

mod api;
mod api_ops;
mod codec;
mod msg;
mod ops_actors;
mod ops_canaries;
mod ops_counters;
mod ops_ops;
mod ops_outbox;
mod types;
mod writer;
pub use ops_counters::MAX_PERSISTED_RUNTIME_COUNTERS;pub use types::{
    DeadLetterRow, OutboxRow, OutboxStatus, PruneStats, SessionRecord, StorageError, StoreCounts,
};

use codec::unix_now_ms_i64;
use msg::{Reply, StoreMsg};
use writer::writer_loop;

pub const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5000;
pub const DEFAULT_STORE_QUEUE_CAPACITY: usize = 4096;

struct StoreInner {
    tx: Mutex<Option<mpsc::SyncSender<StoreMsg>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for StoreInner {
    fn drop(&mut self) {
        if let Ok(mut tx_guard) = self.tx.lock() {
            drop(tx_guard.take());
        }
        if let Ok(mut worker_guard) = self.worker.lock()
            && let Some(handle) = worker_guard.take()
        {
            let _ = handle.join();
        }
    }
}

/// Cloneable handle to a real SQLite WAL store backed by a single dedicated writer thread.
///
/// All SQLite access is serialized on the writer thread so concurrent sync and async callers
/// never trigger `SQLITE_BUSY` storms or block Tokio worker threads.
#[derive(Clone)]
pub struct SqliteStore {
    inner: Arc<StoreInner>,
}

impl SqliteStore {
    /// Opens a SQLite WAL store at `path` with default `busy_timeout = 5000ms` and bounded queue.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        Self::open_with_options(path, DEFAULT_BUSY_TIMEOUT_MS, DEFAULT_STORE_QUEUE_CAPACITY)
    }

    /// Opens a SQLite WAL store at `path` with a custom `PRAGMA busy_timeout` in milliseconds.
    pub fn open_with_busy_timeout(path: &Path, busy_timeout_ms: u64) -> Result<Self, StorageError> {
        Self::open_with_options(path, busy_timeout_ms, DEFAULT_STORE_QUEUE_CAPACITY)
    }

    /// Opens a SQLite WAL store with explicit `PRAGMA busy_timeout` and bounded writer queue size.
    pub fn open_with_options(
        path: &Path,
        busy_timeout_ms: u64,
        queue_capacity: usize,
    ) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        precreate_private_db_file(path)?;
        let mut conn = Connection::open(path)?;
        configure_connection(&conn, busy_timeout_ms)?;
        apply_migrations(&mut conn, unix_now_ms_i64())?;
        tighten_sqlite_file_permissions(path)?;

        let (tx, rx) = mpsc::sync_channel::<StoreMsg>(queue_capacity.max(1));
        let worker = thread::Builder::new()
            .name("haldir-sqlite-writer".to_owned())
            .spawn(move || writer_loop(conn, rx))?;

        Ok(Self {
            inner: Arc::new(StoreInner {
                tx: Mutex::new(Some(tx)),
                worker: Mutex::new(Some(worker)),
            }),
        })
    }

    /// Stops accepting new commands, drains previously queued work, runs a passive WAL
    /// checkpoint, and joins the dedicated writer thread.
    pub fn close(&self) -> Result<(), StorageError> {
        let sender = self.take_sender()?;
        let (reply_tx, reply_rx) = mpsc::channel();
        sender
            .send(StoreMsg::Shutdown {
                reply: Reply::Sync(reply_tx),
            })
            .map_err(|_| StorageError::StoreClosed)?;
        drop(sender);
        let result = reply_rx.recv().map_err(|_| StorageError::StoreClosed)?;
        let handle = self
            .inner
            .worker
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .take();
        if let Some(worker) = handle {
            let _ = worker.join();
        }
        result
    }

    /// Async shutdown that stops accepting new commands, drains queued work, awaits the
    /// passive WAL checkpoint, and joins the writer thread off the Tokio worker pool.
    pub async fn close_async(&self) -> Result<(), StorageError> {
        let sender = self.take_sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tokio::task::spawn_blocking(move || {
            sender
                .send(StoreMsg::Shutdown {
                    reply: Reply::Async(reply_tx),
                })
                .map_err(|_| StorageError::StoreClosed)
        })
        .await
        .map_err(|_| StorageError::StoreClosed)??;
        let reply = reply_rx.await;
        let handle = self.inner.worker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(h) = handle {
            let _ = tokio::task::spawn_blocking(move || { let _ = h.join(); }).await;
        }
        reply.map_err(|_| StorageError::StoreClosed)?
    }

    fn take_sender(&self) -> Result<mpsc::SyncSender<StoreMsg>, StorageError> {
        self.inner
            .tx
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .take()
            .ok_or(StorageError::StoreClosed)
    }

    fn clone_sender(&self) -> Result<mpsc::SyncSender<StoreMsg>, StorageError> {
        self.inner
            .tx
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .as_ref()
            .cloned()
            .ok_or(StorageError::StoreClosed)
    }

    fn send_sync(&self, msg: StoreMsg) -> Result<(), StorageError> {
        let tx = self.clone_sender()?;
        tx.send(msg).map_err(|_| StorageError::StoreClosed)
    }

    fn try_send_async(&self, msg: StoreMsg) -> Result<(), StorageError> {
        let tx = self.clone_sender()?;
        tx.try_send(msg).map_err(|err| match err {
            mpsc::TrySendError::Full(_) => StorageError::QueueFull,
            mpsc::TrySendError::Disconnected(_) => StorageError::StoreClosed,
        })
    }

    fn call_sync<T>(
        &self,
        build: impl FnOnce(Reply<T>) -> StoreMsg,
    ) -> Result<T, StorageError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_sync(build(Reply::Sync(reply_tx)))?;
        reply_rx.recv().map_err(|_| StorageError::StoreClosed)?
    }

    async fn call_async<T>(
        &self,
        build: impl FnOnce(Reply<T>) -> StoreMsg,
    ) -> Result<T, StorageError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.try_send_async(build(Reply::Async(reply_tx)))?;
        reply_rx.await.map_err(|_| StorageError::StoreClosed)?
    }
}

fn configure_connection(conn: &Connection, busy_timeout_ms: u64) -> Result<(), StorageError> {
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") && !mode.eq_ignore_ascii_case("memory") {
        return Err(StorageError::UnexpectedJournalMode { actual: mode });
    }
    let timeout_ms = busy_timeout_ms.clamp(1, i32::MAX as u64);
    conn.execute_batch(&format!(
        "PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA busy_timeout = {timeout_ms};"
    ))?;
    Ok(())
}

fn is_memory_sqlite_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.is_empty() || raw == ":memory:" || raw.starts_with("file::memory:")
}

fn symlink_storage_error() -> StorageError {
    StorageError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "refusing to open symlink or non-regular sqlite path",
    ))
}

fn sqlite_sidecar_paths(path: &Path) -> [std::ffi::OsString; 2] {
    ["-wal", "-shm"].map(|s| { let mut p = path.as_os_str().to_os_string(); p.push(s); p })
}

fn check_regular_sqlite_path(path: &Path) -> Result<bool, StorageError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => Err(symlink_storage_error()),
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(StorageError::Io(e)),
    }
}

fn precreate_private_db_file(path: &Path) -> Result<(), StorageError> {
    if is_memory_sqlite_path(path) {
        return Ok(());
    }
    let exists = check_regular_sqlite_path(path)?;
    for sidecar in sqlite_sidecar_paths(path) {
        check_regular_sqlite_path(Path::new(&sidecar))?;
    }
    if exists {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => check_regular_sqlite_path(path).map(|_| ()),
            Err(e) => Err(StorageError::Io(e)),
        }
    }
    #[cfg(not(unix))]
    Ok(())
}

#[cfg(unix)]
fn tighten_sqlite_file_permissions(path: &Path) -> Result<(), StorageError> {
    use std::io::ErrorKind::NotFound;
    use std::os::unix::fs::PermissionsExt;

    if is_memory_sqlite_path(path) {
        return Ok(());
    }
    let perms = std::fs::Permissions::from_mode(0o600);
    let [wal, shm] = sqlite_sidecar_paths(path);
    for (is_primary, candidate) in [(true, path), (false, Path::new(&wal)), (false, Path::new(&shm))] {
        let path_meta = match std::fs::symlink_metadata(candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == NotFound => continue,
            Err(e) => return Err(StorageError::Io(e)),
        };
        if path_meta.file_type().is_symlink() || !path_meta.is_file() {
            if is_primary { return Err(symlink_storage_error()); }
            continue;
        }
        // CRITICAL POSIX INVARIANT: never open()+close() an open SQLite DB/WAL/SHM file here;
        // POSIX fcntl(F_SETLK) drops ALL locks on that inode on close(), letting CLI readers
        // unlink -wal/-shm out from under a live daemon. Use chmod(2) only when mode != 0600.
        if path_meta.permissions().mode() & 0o777 != 0o600 {
            match std::fs::set_permissions(candidate, perms.clone()) {
                Ok(()) => {}
                Err(e) if e.kind() == NotFound => continue,
                Err(e) => return Err(StorageError::Io(e)),
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn tighten_sqlite_file_permissions(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}
