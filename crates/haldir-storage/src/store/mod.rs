use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};

use rusqlite::Connection;
use tokio::sync::oneshot;

use crate::migrations::apply_migrations;

mod api;
mod api_counted;
mod api_history;
mod api_ops;
mod api_outbox;
mod api_prune;
mod api_releases;
mod codec;
mod files;
mod msg;
mod no_room;
mod open_existing;
mod ops_actors;
mod ops_audit;
mod ops_canaries;
mod ops_clock;
mod ops_counters;
mod ops_history;
mod ops_offenses;
mod ops_ops;
mod ops_outbox;
mod ops_peer;
mod ops_prune;
mod ops_releases;
mod ops_renew;
mod ops_trips;
mod ops_unban;
mod retry;
mod types;
mod writer;
pub use api_history::{HistoryOf, SavedBan, SavedEvent, SavedEvents, Taker};
pub use ops_counters::MAX_PERSISTED_RUNTIME_COUNTERS;
pub use retry::{SavedRequest, TripToSave};
pub use types::{
    DeadLetterRow, DriverRelease, ENTRY_DRIVERS, OutboxRow, OutboxStatus, PruneStats, ReleaseResult,
    SessionRecord, StorageError, StoreCounts,
};

use codec::unix_now_ms_i64;
use files::{configure_connection, precreate_private_db_file, tighten_sqlite_file_permissions};
use msg::{QueuedTrip, Reply, StoreMsg};
use no_room::Hindered;
use retry::RetryLine;
use writer::writer_loop;

pub const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5000;
pub const DEFAULT_STORE_QUEUE_CAPACITY: usize = 4096;

struct StoreInner {
    tx: Mutex<Option<mpsc::SyncSender<StoreMsg>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    retries: RetryLine,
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
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        Self::open_with_options(path, DEFAULT_BUSY_TIMEOUT_MS, DEFAULT_STORE_QUEUE_CAPACITY)
    }

    pub fn open_with_busy_timeout(path: &Path, busy_timeout_ms: u64) -> Result<Self, StorageError> {
        Self::open_with_options(path, busy_timeout_ms, DEFAULT_STORE_QUEUE_CAPACITY)
    }

    /// Opens a SQLite WAL store with explicit `PRAGMA busy_timeout` and bounded writer queue size.
    pub fn open_with_options(
        path: &Path,
        busy_timeout_ms: u64,
        queue_capacity: usize,
    ) -> Result<Self, StorageError> {
        Self::start(connect(path, busy_timeout_ms)?, queue_capacity, None)
    }

    /// Hands an opened connection to a new dedicated writer thread.
    fn start(
        conn: Connection,
        queue_capacity: usize,
        hindered: Option<Hindered>,
    ) -> Result<Self, StorageError> {
        let (tx, rx) = mpsc::sync_channel::<StoreMsg>(queue_capacity.max(1));
        let worker = thread::Builder::new()
            .name("haldir-sqlite-writer".to_owned())
            .spawn(move || writer_loop(conn, rx, hindered))?;

        Ok(Self {
            inner: Arc::new(StoreInner {
                tx: Mutex::new(Some(tx)),
                worker: Mutex::new(Some(worker)),
                retries: RetryLine::new(),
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

    /// Async shutdown that gives the trips waiting in [`Self::retry_offense_trip_async`] a last
    /// attempt, stops accepting new commands, drains queued work, awaits the passive WAL
    /// checkpoint, and joins the writer thread off the Tokio worker pool.
    pub async fn close_async(&self) -> Result<(), StorageError> {
        self.inner.retries.finish().await;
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

fn connect(path: &Path, busy_timeout_ms: u64) -> Result<Connection, StorageError> {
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
    Ok(conn)
}
