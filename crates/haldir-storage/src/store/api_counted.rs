use haldir_core::{AuditRecord, OffenseRecord, RegisteredCanary};

use super::{SqliteStore, StorageError, StoreMsg};

/// Loaders that also return how many rows they left out because this version cannot read them: such
/// a row is damaged, or was saved by a newer version. The caller should say so.
impl SqliteStore {
    /// [`Self::load_all_canaries`] with the number of unreadable rows.
    pub fn load_canaries(&self) -> Result<(Vec<RegisteredCanary>, usize), StorageError> {
        self.call_sync(|reply| StoreMsg::LoadAllCanaries { stand_ins: true, reply })
    }

    /// Async counterpart to [`SqliteStore::load_canaries`].
    pub async fn load_canaries_async(&self) -> Result<(Vec<RegisteredCanary>, usize), StorageError> {
        self.call_async(|reply| StoreMsg::LoadAllCanaries { stand_ins: true, reply }).await
    }

    /// [`Self::list_all_canaries`] with the number of unreadable rows.
    pub fn list_canaries(&self) -> Result<(Vec<RegisteredCanary>, usize), StorageError> {
        self.call_sync(|reply| StoreMsg::LoadAllCanaries { stand_ins: false, reply })
    }

    /// [`Self::load_offenses_async`] with the number of unreadable rows.
    pub async fn load_offense_history_async(
        &self,
        limit: usize,
    ) -> Result<(Vec<OffenseRecord>, usize), StorageError> {
        self.call_async(|reply| StoreMsg::LoadOffenses { limit, reply }).await
    }

    /// [`Self::list_audit_events`] with the number of unreadable rows among the newest ones.
    pub fn load_audit_events(&self, limit: usize) -> Result<(Vec<AuditRecord>, usize), StorageError> {
        self.call_sync(|reply| StoreMsg::ListAuditEvents { limit, reply })
    }

    /// Async counterpart to [`SqliteStore::load_audit_events`].
    pub async fn load_audit_events_async(
        &self,
        limit: usize,
    ) -> Result<(Vec<AuditRecord>, usize), StorageError> {
        self.call_async(|reply| StoreMsg::ListAuditEvents { limit, reply }).await
    }
}
