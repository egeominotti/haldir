use std::net::IpAddr;
use std::sync::mpsc;

use haldir_core::{
    ActorKey, ActorState, AuditRecord, CanaryId, CanaryTripRecord, EnforcementCommand,
    OffenseRecord, RegisteredCanary, VfsDelta,
};
use ipnet::IpNet;
use tokio::sync::oneshot;

use super::{
    DeadLetterRow, OutboxRow, PruneStats, SessionRecord, StorageError, StoreCounts,
};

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

/// A canary trip waiting to be saved with its enforcement commands and audit event.
pub(super) struct QueuedTrip {
    pub(super) trip: Box<CanaryTripRecord>,
    pub(super) cmds: Vec<EnforcementCommand>,
    pub(super) audit: Box<AuditRecord>,
    pub(super) offense: Option<OffenseRecord>,
    pub(super) reply: Reply<()>,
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
    RecordTripAtomic(QueuedTrip),
    RecordPeerSyncDurable {
        cmd: Box<EnforcementCommand>,
        audit: Box<AuditRecord>,
        reply: Reply<()>,
    },
    LoadOffenses {
        limit: usize,
        reply: Reply<Vec<OffenseRecord>>,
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
    ListActiveEnforcements {
        now_ms: u64,
        limit: usize,
        reply: Reply<Vec<EnforcementCommand>>,
    },
    UnbanIp {
        ip: IpAddr,
        reply: Reply<usize>,
    },
    UnbanCidr {
        cidr: IpNet,
        reply: Reply<usize>,
    },
    RecordLlmCall {
        timestamp_ms: u64,
        surface: String,
        tier: String,
        tokens: u32,
        reply: Reply<()>,
    },
    LoadRuntimeCounters {
        reply: Reply<Vec<(String, u64)>>,
    },
    SaveRuntimeCounters {
        entries: Vec<(String, u64)>,
        updated_at_ms: u64,
        reply: Reply<()>,
    },
    ListDeadLetterOutbox {
        limit: usize,
        reply: Reply<Vec<DeadLetterRow>>,
    },
    RequeueDeadLetterOutbox {
        now_ms: u64,
        reply: Reply<usize>,
    },
    RequeueUnexpiredDeadLetters {
        now_ms: u64,
        reply: Reply<usize>,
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
    PruneExcessEvents {
        max_rows: u64,
        reply: Reply<u64>,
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
