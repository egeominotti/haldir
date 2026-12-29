//! Taking entries back from the drivers: after an unban, and when a ban ends that the driver would
//! keep for ever. Part of the outbox worker, so that no command for the same driver is on its way
//! meanwhile (`formal/tla/HaldirRelease.tla`).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use haldir_storage::{DriverRelease, ReleaseResult, SqliteStore};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, watch};
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::entries::{EntryKeeper, Release, StillBanned};
use crate::time_left::ends_ms;
use crate::worker::current_unix_ms;
use crate::{EnforceError, Enforcer, OutboxWorker};

/// A release may take several requests, each with a timeout of its own.
const RELEASE_TIMEOUT_FACTOR: u32 = 4;
const ANSWER_POLL: Duration = Duration::from_millis(25);

/// An enforcer, and the right to use it: commands and releases for it wait for each other.
pub(crate) struct Driver {
    pub(crate) enforcer: Arc<dyn Enforcer>,
    pub(crate) turn: Mutex<()>,
    asked: Notify,
    /// It refused something: the place of its entries may be gone.
    pub(crate) refused: Notify,
}

impl Driver {
    pub(crate) fn new(enforcer: Arc<dyn Enforcer>) -> Arc<Self> {
        Arc::new(Self { enforcer, turn: Mutex::new(()), asked: Notify::new(), refused: Notify::new() })
    }
}

/// A driver that may still have an entry for an unbanned target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotLifted {
    pub driver: String,
    pub reason: String,
}

/// Tells whether the drivers of an [`OutboxWorker`] have carried out an unban.
#[derive(Clone)]
pub struct ReleaseDesk {
    store: SqliteStore,
    drivers: Vec<Arc<Driver>>,
}

impl fmt::Debug for ReleaseDesk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = self.drivers.iter().map(|driver| driver.enforcer.name());
        f.debug_list().entries(names).finish()
    }
}

impl ReleaseDesk {
    /// Has the releases that an unban of `target` saved carried out now, and returns the drivers that
    /// failed or have not answered after `patience`. The worker goes on trying those.
    pub async fn not_lifted(&self, target: IpNet, patience: Duration) -> Vec<NotLifted> {
        let deadline = Instant::now() + patience;
        self.drivers.iter().for_each(|driver| driver.asked.notify_one());
        loop {
            let open = match self.store.releases_of_async(target).await {
                Ok(releases) => releases,
                Err(err) => return self.all_unknown(&err.to_string()),
            };
            let known = |release: &DriverRelease| {
                self.drivers.iter().any(|driver| driver.enforcer.name() == release.driver)
            };
            let open: Vec<_> = open.into_iter().filter(|r| r.unban && known(r)).collect();
            if open.iter().all(|release| release.attempts > 0) || Instant::now() >= deadline {
                let not_lifted = |release: DriverRelease| NotLifted {
                    driver: release.driver,
                    reason: release.last_error.unwrap_or_else(|| "no answer yet".to_owned()),
                };
                return open.into_iter().map(not_lifted).collect();
            }
            tokio::time::sleep(ANSWER_POLL).await;
        }
    }

    fn all_unknown(&self, reason: &str) -> Vec<NotLifted> {
        let unknown = |driver: &Arc<Driver>| NotLifted {
            driver: driver.enforcer.name().to_owned(),
            reason: format!("not known: {reason}"),
        };
        self.drivers.iter().map(unknown).collect()
    }
}

impl OutboxWorker {
    /// For an unban that has been saved: see [`ReleaseDesk::not_lifted`].
    pub fn release_desk(&self) -> ReleaseDesk {
        let drivers = self.drivers().filter(|driver| driver.enforcer.entries().is_some());
        ReleaseDesk { store: self.store.clone(), drivers: drivers.cloned().collect() }
    }

    /// Carries out the releases of one driver as they become due.
    pub(crate) async fn release_until_shutdown(
        &self,
        driver: &Driver,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let Some(keeper) = driver.enforcer.entries() else { return };
        while !*shutdown.borrow() {
            // Dropping a release half-way is safe: it is still saved, and removing twice does no harm.
            let more = tokio::select! {
                released = self.release_due(driver, keeper) => released.unwrap_or_else(|err| {
                    warn!(enforcer = driver.enforcer.name(), error = %err, "releases not read or saved");
                    false
                }),
                _ = shutdown.changed() => return,
            };
            if more {
                continue;
            }
            tokio::select! {
                () = tokio::time::sleep(keeper.pause()) => {}
                () = driver.asked.notified() => {}
                _ = shutdown.changed() => return,
            }
        }
    }

    /// Returns whether more may be due.
    async fn release_due(&self, driver: &Driver, keeper: &dyn EntryKeeper) -> Result<bool, EnforceError> {
        let name = driver.enforcer.name();
        let _turn = driver.turn.lock().await;
        let now_ms = current_unix_ms();
        let due = self.store.due_releases_async(name, now_ms, keeper.batch()).await?;
        if due.is_empty() {
            return Ok(false);
        }
        let mut results = Vec::with_capacity(due.len());
        let mut over = Vec::new();
        for release in &due {
            match self.banned_until_ms(keeper, release.target, now_ms) {
                Some(ends_ms) => results.push((release.id, ReleaseResult::BannedUntil(ends_ms))),
                None => over.push(release),
            }
        }
        let released = self.release(driver, keeper, &over).await;
        for release in &over {
            let result = match &released {
                Ok(kept) => kept
                    .iter()
                    .filter(|(target, _)| *target == release.target)
                    .map(|(_, ends_ms)| *ends_ms)
                    .max()
                    .map_or(ReleaseResult::Done, ReleaseResult::BannedUntil),
                Err(reason) => ReleaseResult::Failed {
                    retry_at_ms: self.backoff_cfg.compute_next_attempt_ms(
                        current_unix_ms(), release.attempts, [0; 32], release.id,
                    ),
                    reason: reason.clone(),
                },
            };
            results.push((release.id, result));
        }
        self.store.settle_releases_async(results).await?;
        Ok(released.is_ok() && due.len() >= keeper.batch())
    }

    async fn release(
        &self,
        driver: &Driver,
        keeper: &dyn EntryKeeper,
        over: &[&DriverRelease],
    ) -> Result<StillBanned, String> {
        if over.is_empty() {
            return Ok(Vec::new());
        }
        let name = driver.enforcer.name();
        let releases: Vec<Release> =
            over.iter().map(|r| Release { target: r.target, unban: r.unban || r.wrong_end }).collect();
        let timeout = self.enforcer_timeout.saturating_mul(RELEASE_TIMEOUT_FACTOR);
        let released = match tokio::time::timeout(timeout, keeper.release(&releases)).await {
            Ok(released) => released.map_err(|err| err.to_string()),
            Err(_) => Err(format!("timed out after {}ms", timeout.as_millis())),
        };
        metrics::counter!(
            "haldir_enforcer_releases_total",
            "enforcer" => name,
            "status" => if released.is_ok() { "ok" } else { "error" }
        )
        .increment(releases.len() as u64);
        if released.is_err() {
            driver.refused.notify_one();
        }
        match &released {
            Ok(_) => debug!(enforcer = name, entries = releases.len(), "entries of ended or lifted bans removed"),
            Err(err) => warn!(
                enforcer = name,
                targets = %releases.iter().take(10).map(|r| r.target.to_string()).collect::<Vec<_>>().join(", "),
                entries = releases.len(),
                error = %err,
                "entries of ended or lifted bans not removed; trying again"
            ),
        }
        released
    }

    /// The end of the bans in force that `keeper` needs its entry for `target` for.
    fn banned_until_ms(&self, keeper: &dyn EntryKeeper, target: IpNet, now_ms: u64) -> Option<u64> {
        let bans = self.bans.as_ref()?.bans_of(target, now_ms);
        bans.iter().filter(|ban| keeper.keeps(ban)).map(ends_ms).max()
    }
}
