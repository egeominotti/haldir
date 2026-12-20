use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};

use haldir_core::{
    ActorKey, ActorState, AuditRecord, CanaryId, CanaryTripRecord, EnforcementCommand,
    RegisteredCanary, VfsDelta,
};
use rusqlite::Connection;
use tokio::sync::oneshot;

use crate::migrations::apply_migrations;

mod api;
mod codec;
mod ops_actors;
mod ops_canaries;
mod ops_outbox;
mod types;
mod writer;

pub use types::{OutboxRow, OutboxStatus, PruneStats, SessionRecord, StorageError, StoreCounts};

use codec::unix_now_ms_i64;
use writer::writer_loop;

pub const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5000;
pub const DEFAULT_STORE_QUEUE_CAPACITY: usize = 4096;

pub(super) enum Reply<T> {
    Sync(mpsc::Sender<Result<T, StorageError>>),
    Async(oneshot::Sender<Result<T, StorageError>>),
}

impl<T> Reply<T> {
    pub(super) fn send(self, value: Result<T, StorageError>) {
        match self {
            Self::Sync(tx) => {
                let _ = tx.send(value);
            }
            Self::Async(tx) => {
                let _ = tx.send(value);
            }
        }
    }
}

pub(super) enum StoreMsg {
    UpsertActor {
        actor: ActorState,
        reply: Reply<()>,
    },
    GetActor {
        key: ActorKey,
        reply: Reply<Option<ActorState>>,
    },
    UpsertSession {
        session: SessionRecord,
        reply: Reply<()>,
    },
    RecordTripAtomic {
        trip: Box<CanaryTripRecord>,
        cmds: Vec<EnforcementCommand>,
        audit: Box<AuditRecord>,
        reply: Reply<()>,
    },
    ClaimPendingOutbox {
        now_ms: u64,
        limit: usize,
        reply: Reply<Vec<OutboxRow>>,
    },
    ListActiveDeliveredEnforcements {
        now_ms: u64,
        reply: Reply<Vec<EnforcementCommand>>,
    },
    AckOutbox {
        id: i64,
        reply: Reply<()>,
    },
    NackOutbox {
        id: i64,
        next_attempt_ms: u64,
        max_attempts: u32,
        err: String,
        reply: Reply<()>,
    },
    SaveVfsOverlay {
        session_id: String,
        deltas: Vec<VfsDelta>,
        reply: Reply<()>,
    },
    LoadVfsOverlay {
        session_id: String,
        reply: Reply<Vec<VfsDelta>>,
    },
    SaveCanary {
        canary: RegisteredCanary,
        reply: Reply<()>,
    },
    LoadActiveCanaries {
        reply: Reply<Vec<RegisteredCanary>>,
    },
    LoadAllCanaries {
        reply: Reply<Vec<RegisteredCanary>>,
    },
    RevokeCanary {
        id: CanaryId,
        reply: Reply<bool>,
    },
    PruneExpired {
        cutoff_ms: u64,
        reply: Reply<PruneStats>,
    },
    ListAuditEvents {
        limit: usize,
        reply: Reply<Vec<AuditRecord>>,
    },
    CountRows {
        reply: Reply<StoreCounts>,
    },
    BusyTimeoutMs {
        reply: Reply<u64>,
    },
    Shutdown {
        reply: Reply<()>,
    },
}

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

        let mut conn = Connection::open(path)?;
        configure_connection(&conn, busy_timeout_ms)?;
        apply_migrations(&mut conn, unix_now_ms_i64())?;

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

    /// Async shutdown that stops accepting new commands, drains queued work, and awaits the
    /// passive WAL checkpoint on the writer thread without blocking a Tokio worker thread.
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
        reply_rx.await.map_err(|_| StorageError::StoreClosed)?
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

    pub(super) fn call_sync<T>(
        &self,
        build: impl FnOnce(Reply<T>) -> StoreMsg,
    ) -> Result<T, StorageError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_sync(build(Reply::Sync(reply_tx)))?;
        reply_rx.recv().map_err(|_| StorageError::StoreClosed)?
    }

    pub(super) async fn call_async<T>(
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
         PRAGMA busy_timeout = {timeout_ms};"
    ))?;
    Ok(())
}
