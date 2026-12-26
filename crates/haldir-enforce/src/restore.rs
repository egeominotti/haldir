//! Bringing the bans in force back to the kernel. A reboot empties its tables, and the outbox does
//! not deliver a command twice.

use std::collections::{HashSet, VecDeque};
use std::time::Duration;

use futures_util::future::join_all;
use haldir_core::{EnforcementAction, EnforcementCommand};
use haldir_storage::OutboxRow;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::entries::banned_target;
use crate::release::Driver;
use crate::worker::current_unix_ms;
use crate::{EnforceError, OutboxWorker};

const RETRY_AFTER: Duration = Duration::from_secs(30);
/// A driver that fails this often in a row gets no more until the next round. Each of maybe
/// thousands of bans would start a program or wait for its timeout.
const MAX_FAILURES: usize = 5;

impl OutboxWorker {
    /// Tells the drivers in the kernel once more what they were told before the last stop: one
    /// command per target, for the time left. Bans of peers are in the ban table only, as before.
    pub(crate) async fn restore_kernel(&self, shutdown: watch::Receiver<bool>) {
        let in_kernel =
            |driver: &Driver| driver.enforcer.entries().is_some_and(|keeper| keeper.is_in_kernel());
        let drivers: Vec<&Driver> = self.drivers().map(AsRef::as_ref).filter(|d| in_kernel(d)).collect();
        if !self.restores_kernel || self.bans.is_none() || drivers.is_empty() {
            return;
        }
        let rows = match self.store.list_own_bans_async(current_unix_ms()).await {
            Ok(rows) => rows,
            Err(err) => return warn!(error = %err, "saved bans not read: those lost by a reboot stay out of the kernel"),
        };
        let mut seen = HashSet::new();
        let rows: Vec<&OutboxRow> = rows
            .iter()
            .rev()
            .filter(|row| {
                let network = matches!(row.action, EnforcementAction::DropCidr { .. } | EnforcementAction::TarpitCidr { .. });
                banned_target(&row.action).is_some_and(|target| seen.insert((target, network)))
            })
            .collect();
        let restored = drivers.into_iter().map(|driver| self.restore_driver(driver, &rows, shutdown.clone()));
        join_all(restored).await;
    }

    async fn restore_driver(&self, driver: &Driver, rows: &[&OutboxRow], mut shutdown: watch::Receiver<bool>) {
        let name = driver.enforcer.name();
        let mut left: VecDeque<&OutboxRow> = rows.iter().copied().collect();
        let mut restored = 0usize;
        loop {
            let mut failed = Vec::new();
            let (mut in_a_row, mut last_error) = (0, None);
            while in_a_row < MAX_FAILURES && let Some(row) = left.pop_front() {
                if *shutdown.borrow() {
                    return;
                }
                match self.restore_entry(driver, row).await {
                    Ok(told) => {
                        restored += usize::from(told);
                        in_a_row = 0;
                    }
                    Err(err) => {
                        failed.push(row);
                        in_a_row += 1;
                        last_error = Some(err);
                    }
                }
            }
            // At the end, so that those not tried yet have their turn first.
            left.extend(failed);
            let Some(err) = last_error else { break };
            warn!(enforcer = name, bans = left.len(), error = %err, "bans not brought back to the kernel yet; trying again");
            tokio::select! {
                () = tokio::time::sleep(RETRY_AFTER) => {}
                _ = shutdown.changed() => return,
            }
        }
        info!(enforcer = name, restored, "bans in force brought back to the kernel");
    }

    /// Returns `false` if there is nothing to tell the driver: the ban is over, was lifted, or is not
    /// one for this driver.
    async fn restore_entry(&self, driver: &Driver, row: &OutboxRow) -> Result<bool, EnforceError> {
        let (Some(bans), Some(keeper)) = (&self.bans, driver.enforcer.entries()) else { return Ok(false) };
        let saved = EnforcementCommand {
            idempotency_key: row.idempotency_key,
            action: row.action.clone(),
            created_at_ms: row.created_at_ms,
            ttl_secs: row.ttl_secs,
        };
        let _turn = driver.turn.lock().await;
        let Some(cmd) = bans.in_force(&saved, current_unix_ms()).filter(|cmd| keeper.keeps(cmd)) else {
            return Ok(false);
        };
        if !driver.may_tell(&self.store, row, &cmd).await? {
            return Ok(false);
        }
        match tokio::time::timeout(self.enforcer_timeout, driver.enforcer.execute(&cmd)).await {
            Ok(told) => told.map(|()| true),
            Err(_) => Err(EnforceError::Transport(format!("timed out after {}ms", self.enforcer_timeout.as_millis()))),
        }
    }
}
