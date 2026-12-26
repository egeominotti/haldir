use haldir_core::{
    ActorKey, ActorState, AuditRecord, CanaryId, CanaryTripRecord, EnforcementCommand,
    RegisteredCanary, VfsDelta,
};

use super::{
    OutboxRow, PruneStats, QueuedTrip, SessionRecord, SqliteStore, StorageError, StoreCounts,
    StoreMsg,
};

impl SqliteStore {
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
    /// and audit event atomically: all of them or none. Trips queued together share one SQLite
    /// `BEGIN IMMEDIATE` transaction; this returns once it is committed.
    pub fn record_trip_and_enqueue_atomic(
        &self,
        trip: &CanaryTripRecord,
        cmds: &[EnforcementCommand],
        audit: &AuditRecord,
    ) -> Result<(), StorageError> {
        let trip = Box::new(trip.clone());
        let cmds = cmds.to_vec();
        let audit = Box::new(audit.clone());
        self.call_sync(|reply| {
            StoreMsg::RecordTripAtomic(QueuedTrip { trip, cmds, audit, offense: None, reply })
        })
    }

    pub async fn record_trip_and_enqueue_atomic_async(
        &self,
        trip: &CanaryTripRecord,
        cmds: &[EnforcementCommand],
        audit: &AuditRecord,
    ) -> Result<(), StorageError> {
        self.record_offense_trip_async(trip, cmds, audit, None).await
    }

    /// Returns pending outbox rows with `next_attempt_ms <= now_ms`: those never tried first, then
    /// the retries, each the longest due first. One place is kept for a retry when any is due.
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

    /// Returns delivered enforcement commands that remain active at `now_ms`, ordered by `id ASC`.
    pub fn list_active_delivered_enforcements(
        &self,
        now_ms: u64,
    ) -> Result<Vec<EnforcementCommand>, StorageError> {
        self.call_sync(|reply| StoreMsg::ListActiveDeliveredEnforcements { now_ms, reply })
    }

    pub async fn list_active_delivered_enforcements_async(
        &self,
        now_ms: u64,
    ) -> Result<Vec<EnforcementCommand>, StorageError> {
        self.call_async(|reply| StoreMsg::ListActiveDeliveredEnforcements { now_ms, reply })
            .await
    }

    /// Marks a pending outbox row as `delivered`. Calling on an already delivered or dead-letter
    /// row is a safe no-op.
    pub fn ack_outbox(&self, id: i64) -> Result<(), StorageError> {
        self.call_sync(|reply| StoreMsg::AckOutbox { id, created_at_ms: None, reply })
    }

    pub async fn ack_outbox_async(&self, id: i64) -> Result<(), StorageError> {
        self.call_async(|reply| StoreMsg::AckOutbox { id, created_at_ms: None, reply })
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
            created_at_ms: None,
            next_attempt_ms,
            max_attempts,
            err,
            accepted_by: Vec::new(),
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
            created_at_ms: None,
            next_attempt_ms,
            max_attempts,
            err,
            accepted_by: Vec::new(),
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

    /// Loads the canaries that are not revoked. Rows that cannot be read are left out.
    pub fn load_active_canaries(&self) -> Result<Vec<RegisteredCanary>, StorageError> {
        self.call_sync(|reply| StoreMsg::LoadActiveCanaries { reply })
            .map(|(canaries, _unreadable)| canaries)
    }

    pub async fn load_active_canaries_async(&self) -> Result<Vec<RegisteredCanary>, StorageError> {
        self.call_async(|reply| StoreMsg::LoadActiveCanaries { reply })
            .await
            .map(|(canaries, _unreadable)| canaries)
    }

    /// Loads all canaries for a `CanaryEngine`. A row that cannot be read is left out, or, if it is
    /// revoked, replaced by an empty revoked canary with its id, so that it stays revoked.
    pub fn load_all_canaries(&self) -> Result<Vec<RegisteredCanary>, StorageError> {
        Ok(self.load_canaries()?.0)
    }

    pub async fn load_all_canaries_async(&self) -> Result<Vec<RegisteredCanary>, StorageError> {
        Ok(self.load_canaries_async().await?.0)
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

    /// Deletes `delivered`/`dead_letter` outbox rows whose ban is over, `audit_events`, `sessions`
    /// (and their linked `vfs_overlays`), unreferenced `canary_trips` and offence histories at or
    /// before `cutoff_ms`. Active `pending` outbox rows and overlays without an expired session
    /// row are preserved.
    pub fn prune_expired(&self, cutoff_ms: u64) -> Result<PruneStats, StorageError> {
        self.call_sync(|reply| StoreMsg::PruneExpired { cutoff_ms, reply })
    }

    pub async fn prune_expired_async(&self, cutoff_ms: u64) -> Result<PruneStats, StorageError> {
        self.call_async(|reply| StoreMsg::PruneExpired { cutoff_ms, reply })
            .await
    }

    /// Returns the newest `limit` audit events, oldest first. Rows that cannot be read are left out.
    pub fn list_audit_events(&self, limit: usize) -> Result<Vec<AuditRecord>, StorageError> {
        Ok(self.load_audit_events(limit)?.0)
    }

    pub async fn list_audit_events_async(
        &self,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, StorageError> {
        Ok(self.load_audit_events_async(limit).await?.0)
    }

    pub fn count_rows(&self) -> Result<StoreCounts, StorageError> {
        self.call_sync(|reply| StoreMsg::CountRows { reply })
    }

    pub async fn count_rows_async(&self) -> Result<StoreCounts, StorageError> {
        self.call_async(|reply| StoreMsg::CountRows { reply }).await
    }

    /// Queries the active `PRAGMA busy_timeout` (ms) configured on the dedicated writer connection.
    pub fn busy_timeout_ms(&self) -> Result<u64, StorageError> {
        self.call_sync(|reply| StoreMsg::BusyTimeoutMs { reply })
    }
}
