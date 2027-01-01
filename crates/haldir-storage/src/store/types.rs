use std::ops::AddAssign;
use std::path::PathBuf;

use haldir_core::{ActorKey, EnforcementAction};
use ipnet::IpNet;
use rusqlite::ErrorCode;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by [`SqliteStore`](super::SqliteStore) operations.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("transaction not committed: {0}")]
    NotCommitted(String),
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
    #[error("database schema is version {found}, this build needs {expected}; run the matching daemon version first")]
    SchemaMismatch { found: u32, expected: u32 },
    #[error("the database `{path}` cannot be written, is the disk full or read-only? ({reason})")]
    NotWritable { path: PathBuf, reason: String },
    #[error("storage writer thread is closed")]
    StoreClosed,
    #[error("storage writer queue is full")]
    QueueFull,
    #[error("internal lock poisoned")]
    LockPoisoned,
}

impl StorageError {
    /// Whether the same write may succeed later. Nothing of it was saved: the database was locked, the
    /// disk full, or the queue of the writer.
    pub fn is_passing(&self) -> bool {
        match self {
            Self::NotCommitted(_) | Self::QueueFull | Self::NotWritable { .. } => true,
            Self::Sqlite(err) => matches!(
                err.sqlite_error_code(),
                Some(
                    ErrorCode::DatabaseBusy
                        | ErrorCode::DatabaseLocked
                        | ErrorCode::FileLockingProtocolFailed
                        | ErrorCode::DiskFull
                        | ErrorCode::SystemIoFailure
                        | ErrorCode::CannotOpen
                        | ErrorCode::ReadOnly
                        | ErrorCode::OutOfMemory
                )
            ),
            _ => false,
        }
    }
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
    pub(super) fn parse(raw: &str) -> Result<Self, StorageError> {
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
    /// Names of the drivers that accepted this command on an earlier attempt.
    #[serde(default)]
    pub accepted_by: Vec<String>,
    /// Whether this command was tried before, also when a requeue has set `attempts` back to 0.
    #[serde(default)]
    pub retried: bool,
}

/// Names of the enforcement drivers whose target keeps an entry per banned address or network, which
/// an unban has to take back. An unban asks all of them, whichever are configured at the moment.
pub const ENTRY_DRIVERS: [&str; 6] = [
    "firewall_nftables",
    "firewall_pf",
    "ebpf_xdp",
    "cloudflare_waf_list",
    "crowdsec_lapi",
    "webhook",
];

/// Row in `driver_releases`: the entry for `target` has to leave `driver` at `due_ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverRelease {
    pub id: i64,
    pub driver: String,
    /// An address as /32 or /128, or a network.
    pub target: IpNet,
    pub due_ms: u64,
    /// The ban was lifted. Otherwise its time is over.
    pub unban: bool,
    /// What the entry says about its own end does not count: it was made while the clock was ahead, or
    /// for a ban that was lifted since.
    pub wrong_end: bool,
    /// Failed attempts so far, and why the last one failed.
    pub attempts: u32,
    pub last_error: Option<String>,
}

/// What came of a [`DriverRelease`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseResult {
    /// The driver has no entry any more.
    Done,
    /// The entry stays for another ban, which ends at this time.
    BannedUntil(u64),
    Failed { retry_at_ms: u64, reason: String },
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

/// Row counts removed by [`SqliteStore::prune_expired`](super::SqliteStore::prune_expired).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PruneStats {
    pub outbox_deleted: u64,
    pub audit_events_deleted: u64,
    pub sessions_deleted: u64,
    pub actors_deleted: u64,
    pub vfs_overlays_deleted: u64,
    pub canary_trips_deleted: u64,
}

impl AddAssign for PruneStats {
    fn add_assign(&mut self, other: Self) {
        self.outbox_deleted += other.outbox_deleted;
        self.audit_events_deleted += other.audit_events_deleted;
        self.sessions_deleted += other.sessions_deleted;
        self.actors_deleted += other.actors_deleted;
        self.vfs_overlays_deleted += other.vfs_overlays_deleted;
        self.canary_trips_deleted += other.canary_trips_deleted;
    }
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
    /// Part of `canary_trips` written by surfaces that also have their own metric (WAF, response
    /// DLP, MCP, sentinel, ingest, ...) or by an operator: adding both would count a hit twice.
    #[serde(default)]
    pub canary_trips_metered: u64,
    /// Part of `canary_trips` caused by hidden HTML-comment tokens.
    #[serde(default)]
    pub canary_trips_html: u64,
    pub outbox_pending: u64,
    pub outbox_delivered: u64,
    pub outbox_dead_letter: u64,
    pub audit_events: u64,
    pub llm_calls: u64,
}

/// Row in `enforcement_outbox` that exhausted retries and moved to `dead_letter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetterRow {
    pub id: i64,
    pub action_json: String,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub updated_at_ms: i64,
}
