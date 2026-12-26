//! One attempt of the outbox worker to carry out a claimed row.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::EnforcementCommand;
use haldir_storage::{OutboxRow, SqliteStore};

use crate::entries::banned_target;
use crate::release::Driver;
use crate::time_left::{at_delivery, ends_ms, is_over};
use crate::{EnforceError, Enforcer};

/// Who has the commands that the last round had no time for, by row and creation time.
pub(crate) type LeftOver = HashMap<(i64, u64), Vec<String>>;

/// Whether `enforcer` acts on this host, through the ban table or the kernel. Those get a command
/// before the remote services, which can take their whole timeout to answer.
pub(crate) fn acts_on_this_host(enforcer: &dyn Enforcer) -> bool {
    enforcer.repeats_on_retry() || enforcer.anchors_ttl_at_delivery()
}

impl Driver {
    /// Whether to carry out `cmd`, the command of `row`, which may be an old copy: not if an unban has
    /// removed the row since. An entry that would stay for ever gets its end here, before it is made.
    /// To be asked in the driver's turn, so that the release after an unban comes later.
    pub(crate) async fn may_tell(
        &self,
        store: &SqliteStore,
        row: &OutboxRow,
        cmd: &EnforcementCommand,
    ) -> Result<bool, EnforceError> {
        let lasting = self.enforcer.entries().is_some_and(|keeper| keeper.is_lasting() && keeper.keeps(cmd));
        let release = banned_target(&cmd.action)
            .filter(|_| lasting)
            .map(|target| (self.enforcer.name(), target, ends_ms(cmd)));
        match store.confirm_command_async(row, release).await {
            // The ban table keeps a lifted ban out of this host's drivers as well, and an entry with
            // an end of its own does no lasting harm: a busy database must not hold up the kernel.
            Err(_) if !lasting && acts_on_this_host(self.enforcer.as_ref()) => Ok(true),
            confirmed => Ok(confirmed?),
        }
    }
}

pub(crate) struct Attempt {
    pub(crate) row: OutboxRow,
    cmd: EnforcementCommand,
    host_told: bool,
    /// The row is gone: its target was unbanned.
    pub(crate) lifted: bool,
    /// Names of the enforcers that have the command, now or from an earlier attempt.
    pub(crate) accepted_by: Vec<String>,
    pub(crate) errors: Vec<String>,
}

impl Attempt {
    pub(crate) fn new(row: OutboxRow, left_over: &LeftOver) -> Self {
        let cmd = EnforcementCommand {
            idempotency_key: row.idempotency_key,
            action: row.action.clone(),
            created_at_ms: row.created_at_ms,
            ttl_secs: row.ttl_secs,
        };
        let known = left_over.get(&(row.id, row.created_at_ms)).unwrap_or(&row.accepted_by);
        let accepted_by = known.clone();
        Self { row, cmd, host_told: false, lifted: false, accepted_by, errors: Vec::new() }
    }

    pub(crate) fn is_over(&self, now_ms: u64) -> bool {
        is_over(&self.cmd, now_ms)
    }

    /// Runs the enforcers of this host, once per attempt.
    pub(crate) async fn tell_host(
        &mut self,
        store: &SqliteStore,
        host: &[Arc<Driver>],
        timeout: Duration,
        clock_ms: impl Fn() -> u64,
    ) {
        if !std::mem::replace(&mut self.host_told, true) {
            self.tell(store, host, timeout, clock_ms).await;
        }
    }

    /// Runs those of `drivers` that do not have the command, each for at most `timeout`, waiting for
    /// its turn included.
    pub(crate) async fn tell(
        &mut self,
        store: &SqliteStore,
        drivers: &[Arc<Driver>],
        timeout: Duration,
        clock_ms: impl Fn() -> u64,
    ) {
        for driver in drivers {
            if self.lifted {
                return;
            }
            let enforcer = driver.enforcer.as_ref();
            let name = enforcer.name();
            let accepted = self.accepted_by.iter().any(|known| known == name);
            if accepted && !enforcer.repeats_on_retry() {
                continue;
            }
            let tell = async {
                let _turn = driver.turn.lock().await;
                if !enforcer.repeats_on_retry() && !driver.may_tell(store, &self.row, &self.cmd).await? {
                    return Ok(false);
                }
                let anchored = enforcer.anchors_ttl_at_delivery().then(|| at_delivery(&self.cmd, clock_ms()));
                enforcer.execute(anchored.as_ref().unwrap_or(&self.cmd)).await.map(|()| true)
            };
            let error = match tokio::time::timeout(timeout, tell).await {
                Ok(Ok(true)) => None,
                Ok(Ok(false)) => {
                    self.lifted = true;
                    return;
                }
                Ok(Err(err)) => Some(format!("{name}: {err}")),
                Err(_) => Some(format!("{name}: timed out after {}ms", timeout.as_millis())),
            };
            metrics::counter!(
                "haldir_enforcer_deliveries_total",
                "enforcer" => name,
                "status" => if error.is_none() { "ok" } else { "error" }
            )
            .increment(1);
            match error {
                Some(error) => self.errors.push(error),
                None if !accepted => self.accepted_by.push(name.to_owned()),
                None => {}
            }
        }
    }
}
