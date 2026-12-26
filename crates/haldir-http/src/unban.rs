use std::time::Duration;

use haldir_core::canonicalize_cidr;
use haldir_enforce::{NotLifted, ReleaseDesk};
use haldir_storage::StorageError;
use ipnet::IpNet;

use crate::login_attempts::forget_login_attempts;
use crate::persist::now_unix_ms;
use crate::state::{HttpServerConfig, HttpState};

impl HttpServerConfig {
    /// Attaches the outbox worker of this node, so that an unban waits for its drivers and says
    /// which of them did not lift the ban.
    pub fn with_release_desk(mut self, desk: ReleaseDesk) -> Self {
        self.release_desk = Some(desk);
        self
    }
}

/// What an unban has done on this node.
pub(crate) struct Unbanned {
    pub(crate) memory_removed: usize,
    pub(crate) storage_removed: usize,
    pub(crate) not_lifted: Vec<NotLifted>,
}

impl Unbanned {
    pub(crate) fn drivers_not_lifted(&self) -> String {
        self.not_lifted.iter().map(|n| n.driver.as_str()).collect::<Vec<_>>().join(",")
    }
}

/// Lifts the bans on `target`, an address or a prefix, in memory, in SQLite and through the outbox
/// worker in every driver. Waits up to `patience` for the drivers.
pub(crate) async fn lift_bans(
    state: &HttpState,
    target: IpNet,
    patience: Duration,
) -> Result<Unbanned, StorageError> {
    let target = canonicalize_cidr(target).trunc();
    // Memory and SQLite take the same time, so that they agree on which bans are older.
    let unbanned_at_ms = now_unix_ms();
    let memory_removed = clear_memory(state, target, unbanned_at_ms);
    let Some(store) = &state.store else {
        return Ok(Unbanned { memory_removed, storage_removed: 0, not_lifted: Vec::new() });
    };
    let storage_removed = store.unban_at_async(target, unbanned_at_ms).await?;
    let not_lifted = match &state.release_desk {
        Some(desk) => desk.not_lifted(target, patience).await,
        None => Vec::new(),
    };
    Ok(Unbanned { memory_removed, storage_removed, not_lifted })
}

fn clear_memory(state: &HttpState, target: IpNet, unbanned_at_ms: u64) -> usize {
    forget_login_attempts(state, target);
    // Strictly acyclic lock order matching `persist.rs`: `actors -> BanTable::write_mu`.
    let mut actors = state.actors.lock().unwrap_or_else(|e| e.into_inner());
    if target.prefix_len() == target.max_prefix_len() {
        actors.retain(|key, _| key.ip() != Some(target.addr()));
    }
    state.ban_table.unban_cidr_at(target, unbanned_at_ms)
}
