use std::sync::mpsc;

use haldir_core::{
    ActorKey, ActorState, AuditRecord, CanaryId, CanaryTripRecord, EnforcementAction,
    EnforcementCommand, OffenseRecord, RegisteredCanary, VfsDelta,
};
use ipnet::IpNet;
use tokio::sync::oneshot;

use super::ops_prune::PruneStep;
use super::{
    DeadLetterRow, DriverRelease, HistoryOf, OutboxRow, PruneStats, ReleaseResult, SavedBan, SavedEvents, SavedRequest, Taker,
    SessionRecord, StorageError, StoreCounts,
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
    pub(super) request: Option<SavedRequest>,
    pub(super) given_keys: Vec<CanaryId>,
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
        reply: Reply<(Vec<OffenseRecord>, usize)>,
    },
    ClaimPendingOutbox {
        now_ms: u64,
        limit: usize,
        reply: Reply<Vec<OutboxRow>>,
    },
    ClaimUntried {
        after: (u64, i64),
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
        keep: fn(&EnforcementAction) -> bool,
        reply: Reply<(Vec<EnforcementCommand>, usize)>,
    },
    Unban {
        target: IpNet,
        unbanned_at_ms: u64,
        reply: Reply<usize>,
    },
    LoadUnbans {
        limit: usize,
        reply: Reply<Vec<(IpNet, u64)>>,
    },
    ConfirmCommand {
        id: i64,
        created_at_ms: u64,
        release: Option<(&'static str, IpNet, u64)>,
        reply: Reply<bool>,
    },
    DueReleases {
        driver: &'static str,
        now_ms: u64,
        limit: usize,
        reply: Reply<Vec<DriverRelease>>,
    },
    ReleasesOf {
        target: IpNet,
        reply: Reply<Vec<DriverRelease>>,
    },
    SettleReleases {
        results: Vec<(i64, ReleaseResult)>,
        reply: Reply<()>,
    },
    CorrectFutureDates {
        now_ms: u64,
        latest_ms: u64,
        latest_retry_ms: u64,
        reply: Reply<usize>,
    },
    ListOwnBans {
        now_ms: u64,
        reply: Reply<Vec<OutboxRow>>,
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
        created_at_ms: Option<u64>,
        reply: Reply<()>,
    },
    NackOutbox {
        id: i64,
        created_at_ms: Option<u64>,
        next_attempt_ms: u64,
        max_attempts: u32,
        err: String,
        accepted_by: Vec<String>,
        counts: bool,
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
        reply: Reply<(Vec<RegisteredCanary>, usize)>,
    },
    LoadAllCanaries {
        stand_ins: bool,
        reply: Reply<(Vec<RegisteredCanary>, usize)>,
    },
    RevokeCanary {
        id: CanaryId,
        reply: Reply<bool>,
    },
    PruneExpired {
        cutoff_ms: u64,
        step: PruneStep,
        reply: Reply<(PruneStats, Option<PruneStep>)>,
    },
    PruneExcessEvents {
        max_rows: u64,
        reply: Reply<u64>,
    },
    ListAuditEvents {
        limit: usize,
        reply: Reply<(Vec<AuditRecord>, usize)>,
    },
    LoadEvents {
        after: Option<i64>,
        since_ms: u64,
        limit: usize,
        reply: Reply<SavedEvents>,
    },
    LoadEventsOf {
        whose: HistoryOf,
        limit: usize,
        reply: Reply<SavedEvents>,
    },
    LoadBansOf {
        targets: Vec<String>,
        limit: usize,
        reply: Reply<Vec<SavedBan>>,
    },
    LoadTakers {
        keys: Vec<CanaryId>,
        reply: Reply<Vec<Taker>>,
    },
    CountEndedBans {
        from_ms: u64,
        to_ms: u64,
        reply: Reply<u64>,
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

impl StoreMsg {
    pub(super) fn fail(self, err: StorageError) {
        match self {
            Self::UpsertActor { reply, .. }
            | Self::UpsertSession { reply, .. }
            | Self::RecordPeerSyncDurable { reply, .. }
            | Self::SettleReleases { reply, .. }
            | Self::RecordLlmCall { reply, .. }
            | Self::SaveRuntimeCounters { reply, .. }
            | Self::AckOutbox { reply, .. }
            | Self::NackOutbox { reply, .. }
            | Self::SaveVfsOverlay { reply, .. }
            | Self::SaveCanary { reply, .. }
            | Self::Shutdown { reply } => reply.send(Err(err)),
            Self::RecordTripAtomic(first) => first.reply.send(Err(err)),
            Self::GetActor { reply, .. } => reply.send(Err(err)),
            Self::LoadOffenses { reply, .. } => reply.send(Err(err)),
            Self::ClaimPendingOutbox { reply, .. }
            | Self::ClaimUntried { reply, .. }
            | Self::ListOwnBans { reply, .. } => reply.send(Err(err)),
            Self::ListActiveDeliveredEnforcements { reply, .. } => reply.send(Err(err)),
            Self::ListActiveEnforcements { reply, .. } => reply.send(Err(err)),
            Self::Unban { reply, .. }
            | Self::CorrectFutureDates { reply, .. }
            | Self::RequeueDeadLetterOutbox { reply, .. }
            | Self::RequeueUnexpiredDeadLetters { reply, .. } => reply.send(Err(err)),
            Self::LoadUnbans { reply, .. } => reply.send(Err(err)),
            Self::ConfirmCommand { reply, .. } | Self::RevokeCanary { reply, .. } => reply.send(Err(err)),
            Self::DueReleases { reply, .. } | Self::ReleasesOf { reply, .. } => reply.send(Err(err)),
            Self::LoadRuntimeCounters { reply } => reply.send(Err(err)),
            Self::ListDeadLetterOutbox { reply, .. } => reply.send(Err(err)),
            Self::LoadVfsOverlay { reply, .. } => reply.send(Err(err)),
            Self::LoadActiveCanaries { reply } | Self::LoadAllCanaries { reply, .. } => reply.send(Err(err)),
            Self::PruneExpired { reply, .. } => reply.send(Err(err)),
            Self::PruneExcessEvents { reply, .. }
            | Self::CountEndedBans { reply, .. }
            | Self::BusyTimeoutMs { reply } => reply.send(Err(err)),
            Self::ListAuditEvents { reply, .. } => reply.send(Err(err)),
            Self::LoadEvents { reply, .. } | Self::LoadEventsOf { reply, .. } => reply.send(Err(err)),
            Self::LoadBansOf { reply, .. } => reply.send(Err(err)),
            Self::LoadTakers { reply, .. } => reply.send(Err(err)),
            Self::CountRows { reply } => reply.send(Err(err)),
        }
    }
}
