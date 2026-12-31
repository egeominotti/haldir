//! What one anti-entropy pass has to remember for the next ones.

use std::collections::HashMap;

use haldir_core::{AuditRecord, EnforcementCommand};
use haldir_enforce::{ApplyOutcome, BanTable};
use haldir_storage::SqliteStore;
use tracing::warn;

/// The most peer bans that wait to be saved. The others are fetched again after a restart.
const MAX_UNSAVED: usize = 10_000;

#[derive(Debug, Default)]
pub struct AntiEntropyMemory {
    pub(crate) peer_was_down: HashMap<String, bool>,
    pub(crate) last_requeue_ms: u64,
    pub(crate) boot_requeue_checked: bool,
    pub(crate) recovery_pending: bool,
    /// Bans in force that could not be saved. The ban table has them, so no later pass takes them
    /// for new ones, and the next restart would lose them.
    unsaved: Vec<(EnforcementCommand, AuditRecord)>,
}

impl AntiEntropyMemory {
    /// Saves a ban that is in force, now or in a later pass, and returns whether it is saved now.
    pub(crate) async fn save(&mut self, store: &SqliteStore, cmd: EnforcementCommand, audit: AuditRecord) -> bool {
        let Err(err) = store.record_peer_sync_durable_async(&cmd, &audit).await else { return true };
        warn!(error = %err, "failed to persist anti-entropy peer ban, trying again with the next pass");
        if self.unsaved.len() < MAX_UNSAVED {
            self.unsaved.push((cmd, audit));
        }
        false
    }

    /// Saves what earlier passes could not, unless it is over or lifted. Stops at the first failure:
    /// each attempt on a locked database takes its whole timeout.
    pub(crate) async fn save_rest(&mut self, bans: &BanTable, store: &SqliteStore, now_ms: u64) {
        while let Some((cmd, audit)) = self.unsaved.last() {
            let over = cmd.created_at_ms.saturating_add(cmd.ttl_secs.saturating_mul(1_000)) <= now_ms;
            let lifted = || bans.apply(cmd, now_ms) == ApplyOutcome::LiftedByUnban;
            if !over && !lifted() && store.record_peer_sync_durable_async(cmd, audit).await.is_err() {
                return;
            }
            self.unsaved.pop();
        }
    }
}
