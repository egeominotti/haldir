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

/// What is known of rows that will be claimed again as they are, by row and creation time.
pub(crate) type LeftOver = HashMap<(i64, u64), Known>;

pub(crate) struct Known {
    accepted_by: Vec<String>,
    /// The result of an attempt could not be saved. Otherwise there was no time for one.
    unsaved: bool,
}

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
    pub(crate) cmd: EnforcementCommand,
    pub(crate) host_told: bool,
    /// It was tried before, although the row says nothing of it.
    pub(crate) unsaved: bool,
    /// The row is gone: its target was unbanned.
    pub(crate) lifted: bool,
    /// Names of the enforcers that have the command, now or from an earlier attempt.
    pub(crate) accepted_by: Vec<String>,
    pub(crate) errors: Vec<String>,
    /// Why a driver asked to be tried later.
    pub(crate) later: Option<String>,
}

impl Attempt {
    pub(crate) fn new(row: OutboxRow, left_over: &mut LeftOver) -> Self {
        let cmd = EnforcementCommand {
            idempotency_key: row.idempotency_key,
            action: row.action.clone(),
            created_at_ms: row.created_at_ms,
            ttl_secs: row.ttl_secs,
        };
        let known = left_over.remove(&(row.id, row.created_at_ms));
        let unsaved = known.as_ref().is_some_and(|known| known.unsaved);
        let accepted_by = known.map_or_else(|| row.accepted_by.clone(), |known| known.accepted_by);
        Self { row, cmd, host_told: false, unsaved, lifted: false, accepted_by, errors: Vec::new(), later: None }
    }

    pub(crate) fn id(&self) -> (i64, u64) {
        (self.row.id, self.row.created_at_ms)
    }

    /// Remembers who has the command until the row is claimed again.
    pub(crate) fn leave(&self, unsaved: bool, left_over: &mut LeftOver) {
        let known = Known { accepted_by: self.accepted_by.clone(), unsaved: unsaved || self.unsaved };
        left_over.insert(self.id(), known);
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
            match tokio::time::timeout(timeout, tell).await {
                Ok(Ok(true)) => self.note(driver, Ok(())),
                Ok(Ok(false)) => {
                    self.lifted = true;
                    return;
                }
                Ok(Err(err)) => self.note(driver, Err(err)),
                Err(_) => self.note(driver, Err(EnforceError::TimedOut(timeout.as_millis()))),
            }
        }
    }

    /// Takes down what came of telling `driver`.
    pub(crate) fn note(&mut self, driver: &Driver, answer: Result<(), EnforceError>) {
        let name = driver.enforcer.name();
        let status = match answer {
            Ok(()) => {
                if !self.accepted_by.iter().any(|known| known == name) {
                    self.accepted_by.push(name.to_owned());
                }
                "ok"
            }
            Err(err @ EnforceError::TryLater(_)) => {
                self.later = Some(format!("{name}: {err}"));
                "later"
            }
            Err(err) => {
                driver.refused.notify_one();
                self.errors.push(format!("{name}: {err}"));
                "error"
            }
        };
        metrics::counter!("haldir_enforcer_deliveries_total", "enforcer" => name, "status" => status).increment(1);
    }
}
