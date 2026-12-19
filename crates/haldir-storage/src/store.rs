use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, ActorState, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, EnforcementAction, EnforcementCommand, RegisteredCanary, VfsDelta,
    canonical_ip,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::oneshot;

use crate::migrations::apply_migrations;

/// Errors returned by [`SqliteStore`] operations.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("integer overflow converting {field}: {value}")]
    IntegerOverflow { field: &'static str, value: u64 },
    #[error("corrupt row in {table}.{column}: {reason}")]
    CorruptData {
        table: &'static str,
        column: &'static str,
        reason: String,
    },
    #[error("unexpected journal mode '{actual}' (expected 'wal')")]
    UnexpectedJournalMode { actual: String },
    #[error("storage writer thread is closed")]
    StoreClosed,
    #[error("internal lock poisoned")]
    LockPoisoned,
}

/// Lifecycle state of a durable row in `enforcement_outbox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    Pending,
    Delivered,
    DeadLetter,
}

impl OutboxStatus {
    fn parse(raw: &str) -> Result<Self, StorageError> {
        match raw {
            "pending" => Ok(Self::Pending),
            "delivered" => Ok(Self::Delivered),
            "dead_letter" => Ok(Self::DeadLetter),
            other => Err(StorageError::CorruptData {
                table: "enforcement_outbox",
                column: "status",
                reason: format!("unknown status '{other}'"),
            }),
        }
    }
}

/// Claimed row returned from `enforcement_outbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxRow {
    pub id: i64,
    pub trip_id: Option<i64>,
    pub idempotency_key: [u8; 32],
    pub action: EnforcementAction,
    pub status: OutboxStatus,
    pub attempts: u32,
    pub next_attempt_ms: u64,
    pub last_error: Option<String>,
    pub created_at_ms: u64,
    pub ttl_secs: u64,
}

/// Persisted session metadata used for TTL retention of session-linked VFS overlays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: String,
    pub actor: ActorKey,
    pub surface: String,
    pub cwd: String,
    pub created_at_ms: u64,
    pub last_active_ms: u64,
    pub expires_at_ms: u64,
}

/// Row counts removed by [`SqliteStore::prune_expired`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PruneStats {
    pub outbox_deleted: u64,
    pub audit_events_deleted: u64,
    pub sessions_deleted: u64,
    pub vfs_overlays_deleted: u64,
    pub canary_trips_deleted: u64,
}

/// Snapshot of row counts across persisted tables for diagnostics and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StoreCounts {
    pub actors: u64,
    pub sessions: u64,
    pub vfs_overlays: u64,
    pub canaries_total: u64,
    pub canaries_active: u64,
    pub canary_trips: u64,
    pub outbox_pending: u64,
    pub outbox_delivered: u64,
    pub outbox_dead_letter: u64,
    pub audit_events: u64,
}

enum Reply<T> {
    Sync(mpsc::Sender<Result<T, StorageError>>),
    Async(oneshot::Sender<Result<T, StorageError>>),
}

impl<T> Reply<T> {
    fn send(self, value: Result<T, StorageError>) {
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

enum StoreMsg {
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
    Shutdown {
        reply: Reply<()>,
    },
}

struct StoreInner {
    tx: Mutex<Option<mpsc::Sender<StoreMsg>>>,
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
    /// Opens (creating parent directories if needed) a SQLite database at `path`, enables WAL
    /// mode (`synchronous = NORMAL`, `foreign_keys = ON`, `busy_timeout = 5000`), applies
    /// embedded idempotent migrations, and spawns the dedicated writer thread.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let mut conn = Connection::open(path)?;
        configure_connection(&conn)?;
        apply_migrations(&mut conn, unix_now_ms_i64())?;

        let (tx, rx) = mpsc::channel::<StoreMsg>();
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

    pub fn upsert_actor(&self, actor: &ActorState) -> Result<(), StorageError> {
        let actor = actor.clone();
        self.call_sync(|reply| StoreMsg::UpsertActor { actor, reply })
    }

    pub async fn upsert_actor_async(&self, actor: &ActorState) -> Result<(), StorageError> {
        let actor = actor.clone();
        self.call_async(|reply| StoreMsg::UpsertActor { actor, reply })
            .await
    }

    pub fn get_actor(&self, key: &ActorKey) -> Result<Option<ActorState>, StorageError> {
        let key = key.clone();
        self.call_sync(|reply| StoreMsg::GetActor { key, reply })
    }

    pub async fn get_actor_async(
        &self,
        key: &ActorKey,
    ) -> Result<Option<ActorState>, StorageError> {
        let key = key.clone();
        self.call_async(|reply| StoreMsg::GetActor { key, reply })
            .await
    }

    pub fn upsert_session(&self, session: &SessionRecord) -> Result<(), StorageError> {
        let session = session.clone();
        self.call_sync(|reply| StoreMsg::UpsertSession { session, reply })
    }

    pub async fn upsert_session_async(&self, session: &SessionRecord) -> Result<(), StorageError> {
        let session = session.clone();
        self.call_async(|reply| StoreMsg::UpsertSession { session, reply })
            .await
    }

    /// Inserts the canary trip, idempotent enforcement outbox commands (`INSERT OR IGNORE`),
    /// and audit event atomically inside a single SQLite `BEGIN IMMEDIATE` transaction.
    pub fn record_trip_and_enqueue_atomic(
        &self,
        trip: &CanaryTripRecord,
        cmds: &[EnforcementCommand],
        audit: &AuditRecord,
    ) -> Result<(), StorageError> {
        let trip = Box::new(trip.clone());
        let cmds = cmds.to_vec();
        let audit = Box::new(audit.clone());
        self.call_sync(|reply| StoreMsg::RecordTripAtomic {
            trip,
            cmds,
            audit,
            reply,
        })
    }

    pub async fn record_trip_and_enqueue_atomic_async(
        &self,
        trip: &CanaryTripRecord,
        cmds: &[EnforcementCommand],
        audit: &AuditRecord,
    ) -> Result<(), StorageError> {
        let trip = Box::new(trip.clone());
        let cmds = cmds.to_vec();
        let audit = Box::new(audit.clone());
        self.call_async(|reply| StoreMsg::RecordTripAtomic {
            trip,
            cmds,
            audit,
            reply,
        })
        .await
    }

    /// Returns pending outbox rows with `next_attempt_ms <= now_ms`, ordered by `id ASC`.
    pub fn claim_pending_outbox(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<OutboxRow>, StorageError> {
        self.call_sync(|reply| StoreMsg::ClaimPendingOutbox {
            now_ms,
            limit,
            reply,
        })
    }

    pub async fn claim_pending_outbox_async(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<OutboxRow>, StorageError> {
        self.call_async(|reply| StoreMsg::ClaimPendingOutbox {
            now_ms,
            limit,
            reply,
        })
        .await
    }

    /// Marks a pending outbox row as `delivered`. Calling on an already delivered or dead-letter
    /// row is a safe no-op.
    pub fn ack_outbox(&self, id: i64) -> Result<(), StorageError> {
        self.call_sync(|reply| StoreMsg::AckOutbox { id, reply })
    }

    pub async fn ack_outbox_async(&self, id: i64) -> Result<(), StorageError> {
        self.call_async(|reply| StoreMsg::AckOutbox { id, reply })
            .await
    }

    /// Increments `attempts` on a pending outbox row, stores `last_error`, reschedules
    /// `next_attempt_ms`, and promotes the row to `dead_letter` once `attempts >= max_attempts`.
    pub fn nack_outbox(
        &self,
        id: i64,
        next_attempt_ms: u64,
        max_attempts: u32,
        err: &str,
    ) -> Result<(), StorageError> {
        let err = err.to_owned();
        self.call_sync(|reply| StoreMsg::NackOutbox {
            id,
            next_attempt_ms,
            max_attempts,
            err,
            reply,
        })
    }

    pub async fn nack_outbox_async(
        &self,
        id: i64,
        next_attempt_ms: u64,
        max_attempts: u32,
        err: &str,
    ) -> Result<(), StorageError> {
        let err = err.to_owned();
        self.call_async(|reply| StoreMsg::NackOutbox {
            id,
            next_attempt_ms,
            max_attempts,
            err,
            reply,
        })
        .await
    }

    pub fn save_vfs_overlay(
        &self,
        session_id: &str,
        deltas: &[VfsDelta],
    ) -> Result<(), StorageError> {
        let session_id = session_id.to_owned();
        let deltas = deltas.to_vec();
        self.call_sync(|reply| StoreMsg::SaveVfsOverlay {
            session_id,
            deltas,
            reply,
        })
    }

    pub async fn save_vfs_overlay_async(
        &self,
        session_id: &str,
        deltas: &[VfsDelta],
    ) -> Result<(), StorageError> {
        let session_id = session_id.to_owned();
        let deltas = deltas.to_vec();
        self.call_async(|reply| StoreMsg::SaveVfsOverlay {
            session_id,
            deltas,
            reply,
        })
        .await
    }

    pub fn load_vfs_overlay(&self, session_id: &str) -> Result<Vec<VfsDelta>, StorageError> {
        let session_id = session_id.to_owned();
        self.call_sync(|reply| StoreMsg::LoadVfsOverlay { session_id, reply })
    }

    pub async fn load_vfs_overlay_async(
        &self,
        session_id: &str,
    ) -> Result<Vec<VfsDelta>, StorageError> {
        let session_id = session_id.to_owned();
        self.call_async(|reply| StoreMsg::LoadVfsOverlay { session_id, reply })
            .await
    }

    pub fn save_canary(&self, c: &RegisteredCanary) -> Result<(), StorageError> {
        let canary = c.clone();
        self.call_sync(|reply| StoreMsg::SaveCanary { canary, reply })
    }

    pub async fn save_canary_async(&self, c: &RegisteredCanary) -> Result<(), StorageError> {
        let canary = c.clone();
        self.call_async(|reply| StoreMsg::SaveCanary { canary, reply })
            .await
    }

    pub fn load_active_canaries(&self) -> Result<Vec<RegisteredCanary>, StorageError> {
        self.call_sync(|reply| StoreMsg::LoadActiveCanaries { reply })
    }

    pub async fn load_active_canaries_async(&self) -> Result<Vec<RegisteredCanary>, StorageError> {
        self.call_async(|reply| StoreMsg::LoadActiveCanaries { reply })
            .await
    }

    /// Marks a canary revoked. Returns `true` if the row existed and transitioned from active
    /// to revoked.
    pub fn revoke_canary(&self, id: CanaryId) -> Result<bool, StorageError> {
        self.call_sync(|reply| StoreMsg::RevokeCanary { id, reply })
    }

    pub async fn revoke_canary_async(&self, id: CanaryId) -> Result<bool, StorageError> {
        self.call_async(|reply| StoreMsg::RevokeCanary { id, reply })
            .await
    }

    /// Deletes expired `delivered`/`dead_letter` outbox rows, `audit_events`, `sessions` (and
    /// their linked `vfs_overlays`), and unreferenced `canary_trips` at or before `cutoff_ms`.
    /// Active `pending` outbox rows and overlays without an expired session row are preserved.
    pub fn prune_expired(&self, cutoff_ms: u64) -> Result<PruneStats, StorageError> {
        self.call_sync(|reply| StoreMsg::PruneExpired { cutoff_ms, reply })
    }

    pub async fn prune_expired_async(&self, cutoff_ms: u64) -> Result<PruneStats, StorageError> {
        self.call_async(|reply| StoreMsg::PruneExpired { cutoff_ms, reply })
            .await
    }

    pub fn list_audit_events(&self, limit: usize) -> Result<Vec<AuditRecord>, StorageError> {
        self.call_sync(|reply| StoreMsg::ListAuditEvents { limit, reply })
    }

    pub async fn list_audit_events_async(
        &self,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, StorageError> {
        self.call_async(|reply| StoreMsg::ListAuditEvents { limit, reply })
            .await
    }

    pub fn count_rows(&self) -> Result<StoreCounts, StorageError> {
        self.call_sync(|reply| StoreMsg::CountRows { reply })
    }

    pub async fn count_rows_async(&self) -> Result<StoreCounts, StorageError> {
        self.call_async(|reply| StoreMsg::CountRows { reply }).await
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
        sender
            .send(StoreMsg::Shutdown {
                reply: Reply::Async(reply_tx),
            })
            .map_err(|_| StorageError::StoreClosed)?;
        drop(sender);
        reply_rx.await.map_err(|_| StorageError::StoreClosed)?
    }

    fn take_sender(&self) -> Result<mpsc::Sender<StoreMsg>, StorageError> {
        self.inner
            .tx
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .take()
            .ok_or(StorageError::StoreClosed)
    }

    fn send_msg(&self, msg: StoreMsg) -> Result<(), StorageError> {
        let guard = self.inner.tx.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = guard.as_ref().ok_or(StorageError::StoreClosed)?;
        tx.send(msg).map_err(|_| StorageError::StoreClosed)
    }

    fn call_sync<T>(
        &self,
        build: impl FnOnce(Reply<T>) -> StoreMsg,
    ) -> Result<T, StorageError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.send_msg(build(Reply::Sync(reply_tx)))?;
        reply_rx.recv().map_err(|_| StorageError::StoreClosed)?
    }

    async fn call_async<T>(
        &self,
        build: impl FnOnce(Reply<T>) -> StoreMsg,
    ) -> Result<T, StorageError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_msg(build(Reply::Async(reply_tx)))?;
        reply_rx.await.map_err(|_| StorageError::StoreClosed)?
    }
}

fn configure_connection(conn: &Connection) -> Result<(), StorageError> {
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") && !mode.eq_ignore_ascii_case("memory") {
        return Err(StorageError::UnexpectedJournalMode { actual: mode });
    }
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    Ok(())
}

fn writer_loop(mut conn: Connection, rx: mpsc::Receiver<StoreMsg>) {
    while let Ok(msg) = rx.recv() {
        match msg {
            StoreMsg::UpsertActor { actor, reply } => reply.send(op_upsert_actor(&conn, &actor)),
            StoreMsg::GetActor { key, reply } => reply.send(op_get_actor(&conn, &key)),
            StoreMsg::UpsertSession { session, reply } => {
                reply.send(op_upsert_session(&conn, &session))
            }
            StoreMsg::RecordTripAtomic {
                trip,
                cmds,
                audit,
                reply,
            } => reply.send(op_record_trip_atomic(&mut conn, &trip, &cmds, &audit)),
            StoreMsg::ClaimPendingOutbox {
                now_ms,
                limit,
                reply,
            } => reply.send(op_claim_pending_outbox(&conn, now_ms, limit)),
            StoreMsg::AckOutbox { id, reply } => reply.send(op_ack_outbox(&conn, id)),
            StoreMsg::NackOutbox {
                id,
                next_attempt_ms,
                max_attempts,
                err,
                reply,
            } => reply.send(op_nack_outbox(&conn, id, next_attempt_ms, max_attempts, &err)),
            StoreMsg::SaveVfsOverlay {
                session_id,
                deltas,
                reply,
            } => reply.send(op_save_vfs_overlay(&conn, &session_id, &deltas)),
            StoreMsg::LoadVfsOverlay { session_id, reply } => {
                reply.send(op_load_vfs_overlay(&conn, &session_id))
            }
            StoreMsg::SaveCanary { canary, reply } => reply.send(op_save_canary(&conn, &canary)),
            StoreMsg::LoadActiveCanaries { reply } => reply.send(op_load_active_canaries(&conn)),
            StoreMsg::RevokeCanary { id, reply } => reply.send(op_revoke_canary(&conn, id)),
            StoreMsg::PruneExpired { cutoff_ms, reply } => {
                reply.send(op_prune_expired(&mut conn, cutoff_ms))
            }
            StoreMsg::ListAuditEvents { limit, reply } => {
                reply.send(op_list_audit_events(&conn, limit))
            }
            StoreMsg::CountRows { reply } => reply.send(op_count_rows(&conn)),
            StoreMsg::Shutdown { reply } => {
                let checkpoint = conn
                    .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
                    .map_err(StorageError::from);
                drop(conn);
                reply.send(checkpoint);
                return;
            }
        }
    }

    let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
}

fn op_upsert_actor(conn: &Connection, actor: &ActorState) -> Result<(), StorageError> {
    let mut canonical = actor.clone();
    canonical.key = canonical_actor_key(&actor.key);
    let actor_key = serialize_actor_key(&canonical.key)?;
    let expires_at_ms = u64_to_i64("actors.expires_at_ms", canonical.expires_at_ms)?;
    let last_seen_ms = canonical
        .last_seen_ms
        .map(|v| u64_to_i64("actors.last_seen_ms", v))
        .transpose()?;
    let state_json = serde_json::to_string(&canonical)?;
    let updated_at_ms = last_seen_ms.unwrap_or_else(unix_now_ms_i64);

    conn.execute(
        "INSERT INTO actors (
            actor_key, class, containment, expires_at_ms, offense_count,
            suspicion_score, last_seen_ms, state_json, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(actor_key) DO UPDATE SET
            class = excluded.class,
            containment = excluded.containment,
            expires_at_ms = excluded.expires_at_ms,
            offense_count = excluded.offense_count,
            suspicion_score = excluded.suspicion_score,
            last_seen_ms = excluded.last_seen_ms,
            state_json = excluded.state_json,
            updated_at_ms = excluded.updated_at_ms",
        params![
            actor_key,
            actor_class_str(canonical.class),
            containment_str(canonical.containment),
            expires_at_ms,
            i64::from(canonical.offense_count),
            i64::from(canonical.suspicion_score),
            last_seen_ms,
            state_json,
            updated_at_ms,
        ],
    )?;
    Ok(())
}

fn op_get_actor(conn: &Connection, key: &ActorKey) -> Result<Option<ActorState>, StorageError> {
    let actor_key = serialize_actor_key(&canonical_actor_key(key))?;
    let json: Option<String> = conn
        .query_row(
            "SELECT state_json FROM actors WHERE actor_key = ?1",
            [actor_key],
            |row| row.get(0),
        )
        .optional()?;
    match json {
        Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
        None => Ok(None),
    }
}

fn op_upsert_session(conn: &Connection, session: &SessionRecord) -> Result<(), StorageError> {
    let actor_key = serialize_actor_key(&canonical_actor_key(&session.actor))?;
    let created_at_ms = u64_to_i64("sessions.created_at_ms", session.created_at_ms)?;
    let last_active_ms = u64_to_i64("sessions.last_active_ms", session.last_active_ms)?;
    let expires_at_ms = u64_to_i64("sessions.expires_at_ms", session.expires_at_ms)?;

    conn.execute(
        "INSERT INTO sessions (
            session_id, actor_key, surface, cwd, created_at_ms, last_active_ms, expires_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(session_id) DO UPDATE SET
            actor_key = excluded.actor_key,
            surface = excluded.surface,
            cwd = excluded.cwd,
            created_at_ms = excluded.created_at_ms,
            last_active_ms = excluded.last_active_ms,
            expires_at_ms = excluded.expires_at_ms",
        params![
            session.session_id,
            actor_key,
            session.surface,
            session.cwd,
            created_at_ms,
            last_active_ms,
            expires_at_ms,
        ],
    )?;
    Ok(())
}

fn op_record_trip_atomic(
    conn: &mut Connection,
    trip: &CanaryTripRecord,
    cmds: &[EnforcementCommand],
    audit: &AuditRecord,
) -> Result<(), StorageError> {
    // Prepare and validate all fields before opening the write transaction.
    let trip_ts = u64_to_i64("canary_trips.timestamp_ms", trip.timestamp_ms)?;
    let trip_actor = serialize_actor_key(&canonical_actor_key(&trip.actor))?;
    let trip_action_json = serde_json::to_string(&trip.action)?;

    let mut prepared_cmds = Vec::with_capacity(cmds.len());
    for cmd in cmds {
        let created_at_ms = u64_to_i64("enforcement_outbox.created_at_ms", cmd.created_at_ms)?;
        let ttl_secs = u64_to_i64("enforcement_outbox.ttl_secs", cmd.ttl_secs)?;
        let action_json = serde_json::to_string(&cmd.action)?;
        prepared_cmds.push((cmd.idempotency_key, action_json, created_at_ms, ttl_secs));
    }

    let audit_ts = u64_to_i64("audit_events.timestamp_ms", audit.timestamp_ms)?;
    let audit_actor = serialize_actor_key(&canonical_actor_key(&audit.actor))?;
    let audit_canary_id = audit.canary_id.map(|id| id.0);
    let audit_canary_kind = audit.canary_kind.map(canary_kind_str);
    let audit_action_json = audit
        .action
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let audit_record_json = serde_json::to_string(audit)?;

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO canary_trips (
            timestamp_ms, actor_key, canary_id, kind, token_hash, source, action_json, shadow_mode
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            trip_ts,
            trip_actor,
            &trip.canary_id.0[..],
            canary_kind_str(trip.kind),
            &trip.token_hash[..],
            trip.source,
            trip_action_json,
            i64::from(trip.shadow_mode),
        ],
    )?;
    let trip_id = tx.last_insert_rowid();

    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO enforcement_outbox (
                trip_id, idempotency_key, action_json, status, attempts,
                next_attempt_ms, last_error, created_at_ms, ttl_secs
             ) VALUES (?1, ?2, ?3, 'pending', 0, ?4, NULL, ?4, ?5)",
        )?;
        for (idempotency_key, action_json, created_at_ms, ttl_secs) in prepared_cmds {
            stmt.execute(params![
                trip_id,
                &idempotency_key[..],
                action_json,
                created_at_ms,
                ttl_secs,
            ])?;
        }
    }

    tx.execute(
        "INSERT INTO audit_events (
            timestamp_ms, actor_key, actor_class, containment, offense_count,
            canary_id, canary_kind, action_json, decision, shadow_mode, reason, record_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            audit_ts,
            audit_actor,
            actor_class_str(audit.actor_class),
            containment_str(audit.containment),
            i64::from(audit.offense_count),
            audit_canary_id.as_ref().map(|bytes| &bytes[..]),
            audit_canary_kind,
            audit_action_json,
            audit.decision,
            i64::from(audit.shadow_mode),
            audit.reason,
            audit_record_json,
        ],
    )?;

    tx.commit()?;
    Ok(())
}

fn op_claim_pending_outbox(
    conn: &Connection,
    now_ms: u64,
    limit: usize,
) -> Result<Vec<OutboxRow>, StorageError> {
    let now_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", now_ms)?;
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

    let mut stmt = conn.prepare_cached(
        "SELECT id, trip_id, idempotency_key, action_json, status, attempts,
                next_attempt_ms, last_error, created_at_ms, ttl_secs
         FROM enforcement_outbox
         WHERE status = 'pending' AND next_attempt_ms <= ?1
         ORDER BY id ASC
         LIMIT ?2",
    )?;
    let mut rows = stmt.query(params![now_i64, limit_i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let key_bytes: Vec<u8> = row.get(2)?;
        let idempotency_key = <[u8; 32]>::try_from(key_bytes.as_slice()).map_err(|_| {
            StorageError::CorruptData {
                table: "enforcement_outbox",
                column: "idempotency_key",
                reason: format!("expected 32 bytes, got {}", key_bytes.len()),
            }
        })?;
        let action_json: String = row.get(3)?;
        let status_raw: String = row.get(4)?;
        let attempts_i64: i64 = row.get(5)?;
        let next_attempt_i64: i64 = row.get(6)?;
        let created_i64: i64 = row.get(8)?;
        let ttl_i64: i64 = row.get(9)?;

        let attempts = u32::try_from(attempts_i64).map_err(|_| StorageError::CorruptData {
            table: "enforcement_outbox",
            column: "attempts",
            reason: format!("out-of-range attempts '{attempts_i64}'"),
        })?;

        out.push(OutboxRow {
            id: row.get(0)?,
            trip_id: row.get(1)?,
            idempotency_key,
            action: serde_json::from_str(&action_json)?,
            status: OutboxStatus::parse(&status_raw)?,
            attempts,
            next_attempt_ms: i64_to_u64("enforcement_outbox", "next_attempt_ms", next_attempt_i64)?,
            last_error: row.get(7)?,
            created_at_ms: i64_to_u64("enforcement_outbox", "created_at_ms", created_i64)?,
            ttl_secs: i64_to_u64("enforcement_outbox", "ttl_secs", ttl_i64)?,
        });
    }
    Ok(out)
}

fn op_ack_outbox(conn: &Connection, id: i64) -> Result<(), StorageError> {
    conn.execute(
        "UPDATE enforcement_outbox
         SET status = 'delivered', last_error = NULL
         WHERE id = ?1 AND status = 'pending'",
        [id],
    )?;
    Ok(())
}

fn op_nack_outbox(
    conn: &Connection,
    id: i64,
    next_attempt_ms: u64,
    max_attempts: u32,
    err: &str,
) -> Result<(), StorageError> {
    let next_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", next_attempt_ms)?;
    conn.execute(
        "UPDATE enforcement_outbox
         SET attempts = attempts + 1,
             next_attempt_ms = ?1,
             last_error = ?2,
             status = CASE WHEN attempts + 1 >= ?3 THEN 'dead_letter' ELSE 'pending' END
         WHERE id = ?4 AND status = 'pending'",
        params![next_i64, err, i64::from(max_attempts), id],
    )?;
    Ok(())
}

fn op_save_vfs_overlay(
    conn: &Connection,
    session_id: &str,
    deltas: &[VfsDelta],
) -> Result<(), StorageError> {
    let deltas_json = serde_json::to_string(deltas)?;
    let byte_len = i64::try_from(deltas_json.len()).map_err(|_| StorageError::IntegerOverflow {
        field: "vfs_overlays.byte_len",
        value: deltas_json.len() as u64,
    })?;
    conn.execute(
        "INSERT INTO vfs_overlays (session_id, deltas_json, byte_len, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(session_id) DO UPDATE SET
            deltas_json = excluded.deltas_json,
            byte_len = excluded.byte_len,
            updated_at_ms = excluded.updated_at_ms",
        params![session_id, deltas_json, byte_len, unix_now_ms_i64()],
    )?;
    Ok(())
}

fn op_load_vfs_overlay(conn: &Connection, session_id: &str) -> Result<Vec<VfsDelta>, StorageError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT deltas_json FROM vfs_overlays WHERE session_id = ?1",
            [session_id],
            |row| row.get(0),
        )
        .optional()?;
    match raw {
        Some(json) => Ok(serde_json::from_str(&json)?),
        None => Ok(Vec::new()),
    }
}

fn op_save_canary(conn: &Connection, canary: &RegisteredCanary) -> Result<(), StorageError> {
    let created_at_ms = u64_to_i64("canaries.created_at_ms", canary.created_at_ms)?;
    conn.execute(
        "INSERT INTO canaries (id, kind, token, secret, scope, revoked, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
            kind = excluded.kind,
            token = excluded.token,
            secret = excluded.secret,
            scope = excluded.scope,
            revoked = excluded.revoked,
            created_at_ms = excluded.created_at_ms",
        params![
            &canary.id.0[..],
            canary_kind_str(canary.kind),
            canary.token,
            canary.secret,
            canary.scope,
            i64::from(canary.revoked),
            created_at_ms,
        ],
    )?;
    Ok(())
}

fn op_load_active_canaries(conn: &Connection) -> Result<Vec<RegisteredCanary>, StorageError> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, kind, token, secret, scope, revoked, created_at_ms
         FROM canaries
         WHERE revoked = 0
         ORDER BY created_at_ms ASC, id ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let id_bytes: Vec<u8> = row.get(0)?;
        let id_raw = <[u8; 8]>::try_from(id_bytes.as_slice()).map_err(|_| {
            StorageError::CorruptData {
                table: "canaries",
                column: "id",
                reason: format!("expected 8 bytes, got {}", id_bytes.len()),
            }
        })?;
        let kind_raw: String = row.get(1)?;
        let revoked_int: i64 = row.get(5)?;
        let created_i64: i64 = row.get(6)?;

        out.push(RegisteredCanary {
            id: CanaryId(id_raw),
            kind: parse_canary_kind(&kind_raw)?,
            token: row.get(2)?,
            secret: row.get(3)?,
            scope: row.get(4)?,
            revoked: revoked_int != 0,
            created_at_ms: i64_to_u64("canaries", "created_at_ms", created_i64)?,
        });
    }
    Ok(out)
}

fn op_revoke_canary(conn: &Connection, id: CanaryId) -> Result<bool, StorageError> {
    let changed = conn.execute(
        "UPDATE canaries SET revoked = 1 WHERE id = ?1 AND revoked = 0",
        [&id.0[..]],
    )?;
    Ok(changed > 0)
}

fn op_prune_expired(conn: &mut Connection, cutoff_ms: u64) -> Result<PruneStats, StorageError> {
    let cutoff = u64_to_i64("prune_expired.cutoff_ms", cutoff_ms)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let vfs_overlays_deleted = tx.execute(
        "DELETE FROM vfs_overlays
         WHERE session_id IN (SELECT session_id FROM sessions WHERE expires_at_ms <= ?1)",
        [cutoff],
    )? as u64;

    let sessions_deleted = tx.execute(
        "DELETE FROM sessions WHERE expires_at_ms <= ?1",
        [cutoff],
    )? as u64;

    let outbox_deleted = tx.execute(
        "DELETE FROM enforcement_outbox
         WHERE status IN ('delivered', 'dead_letter') AND created_at_ms <= ?1",
        [cutoff],
    )? as u64;

    let audit_events_deleted = tx.execute(
        "DELETE FROM audit_events WHERE timestamp_ms <= ?1",
        [cutoff],
    )? as u64;

    let canary_trips_deleted = tx.execute(
        "DELETE FROM canary_trips
         WHERE timestamp_ms <= ?1
           AND NOT EXISTS (
               SELECT 1 FROM enforcement_outbox o
               WHERE o.trip_id = canary_trips.id AND o.status = 'pending'
           )",
        [cutoff],
    )? as u64;

    tx.commit()?;
    Ok(PruneStats {
        outbox_deleted,
        audit_events_deleted,
        sessions_deleted,
        vfs_overlays_deleted,
        canary_trips_deleted,
    })
}

fn op_list_audit_events(conn: &Connection, limit: usize) -> Result<Vec<AuditRecord>, StorageError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT record_json FROM audit_events ORDER BY id ASC LIMIT ?1",
    )?;
    let mut rows = stmt.query([limit_i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let json: String = row.get(0)?;
        out.push(serde_json::from_str(&json)?);
    }
    Ok(out)
}

fn op_count_rows(conn: &Connection) -> Result<StoreCounts, StorageError> {
    let count_sql = |sql: &str| -> Result<u64, StorageError> {
        let n: i64 = conn.query_row(sql, [], |row| row.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    };

    Ok(StoreCounts {
        actors: count_sql("SELECT COUNT(*) FROM actors")?,
        sessions: count_sql("SELECT COUNT(*) FROM sessions")?,
        vfs_overlays: count_sql("SELECT COUNT(*) FROM vfs_overlays")?,
        canaries_total: count_sql("SELECT COUNT(*) FROM canaries")?,
        canaries_active: count_sql("SELECT COUNT(*) FROM canaries WHERE revoked = 0")?,
        canary_trips: count_sql("SELECT COUNT(*) FROM canary_trips")?,
        outbox_pending: count_sql("SELECT COUNT(*) FROM enforcement_outbox WHERE status = 'pending'")?,
        outbox_delivered: count_sql("SELECT COUNT(*) FROM enforcement_outbox WHERE status = 'delivered'")?,
        outbox_dead_letter: count_sql("SELECT COUNT(*) FROM enforcement_outbox WHERE status = 'dead_letter'")?,
        audit_events: count_sql("SELECT COUNT(*) FROM audit_events")?,
    })
}

fn canonical_actor_key(key: &ActorKey) -> ActorKey {
    match key {
        ActorKey::Ip(ip) => ActorKey::Ip(canonical_ip(*ip)),
        ActorKey::Session { ip, fingerprint } => ActorKey::Session {
            ip: canonical_ip(*ip),
            fingerprint: *fingerprint,
        },
        ActorKey::Workload {
            cluster,
            namespace,
            pod,
            pod_ip,
        } => ActorKey::Workload {
            cluster: cluster.clone(),
            namespace: namespace.clone(),
            pod: pod.clone(),
            pod_ip: pod_ip.map(canonical_ip),
        },
    }
}

fn serialize_actor_key(key: &ActorKey) -> Result<String, StorageError> {
    Ok(serde_json::to_string(key)?)
}

fn u64_to_i64(field: &'static str, value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| StorageError::IntegerOverflow { field, value })
}

fn i64_to_u64(table: &'static str, column: &'static str, value: i64) -> Result<u64, StorageError> {
    u64::try_from(value).map_err(|_| StorageError::CorruptData {
        table,
        column,
        reason: format!("negative integer '{value}'"),
    })
}

fn unix_now_ms_i64() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    i64::try_from(millis).unwrap_or(i64::MAX)
}

const fn actor_class_str(class: ActorClass) -> &'static str {
    match class {
        ActorClass::Unknown => "unknown",
        ActorClass::Benign => "benign",
        ActorClass::Scanner => "scanner",
        ActorClass::HumanAttacker => "human_attacker",
        ActorClass::AiAgent => "ai_agent",
    }
}

const fn containment_str(state: ContainmentState) -> &'static str {
    match state {
        ContainmentState::PassThrough => "pass_through",
        ContainmentState::Monitored => "monitored",
        ContainmentState::DecoyStateful => "decoy_stateful",
        ContainmentState::Tarpitted => "tarpitted",
        ContainmentState::Blocked => "blocked",
    }
}

const fn canary_kind_str(kind: CanaryKind) -> &'static str {
    match kind {
        CanaryKind::Route => "route",
        CanaryKind::BearerToken => "bearer_token",
        CanaryKind::ApiKey => "api_key",
        CanaryKind::AwsAccessKey => "aws_access_key",
        CanaryKind::SshPubKey => "ssh_pub_key",
        CanaryKind::SemanticNonce => "semantic_nonce",
        CanaryKind::McpBaitTool => "mcp_bait_tool",
    }
}

fn parse_canary_kind(raw: &str) -> Result<CanaryKind, StorageError> {
    match raw {
        "route" => Ok(CanaryKind::Route),
        "bearer_token" => Ok(CanaryKind::BearerToken),
        "api_key" => Ok(CanaryKind::ApiKey),
        "aws_access_key" => Ok(CanaryKind::AwsAccessKey),
        "ssh_pub_key" => Ok(CanaryKind::SshPubKey),
        "semantic_nonce" => Ok(CanaryKind::SemanticNonce),
        "mcp_bait_tool" => Ok(CanaryKind::McpBaitTool),
        other => Err(StorageError::CorruptData {
            table: "canaries",
            column: "kind",
            reason: format!("unknown canary kind '{other}'"),
        }),
    }
}
