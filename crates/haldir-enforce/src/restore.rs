//! Bringing the bans in force back to the kernel. A reboot empties its tables, and so does a reload of
//! the host firewall, or it puts old entries there. The outbox does not deliver a command twice.

use std::collections::{HashSet, VecDeque};
use std::time::Duration;

use futures_util::future::join_all;
use haldir_core::{EnforcementAction, EnforcementCommand};
use haldir_storage::{OutboxRow, StorageError};
use ipnet::IpNet;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::entries::{Release, banned_target};
use crate::release::Driver;
use crate::worker::current_unix_ms;
use crate::{EnforceError, EntryKeeper, OutboxWorker};

const RETRY_AFTER: Duration = Duration::from_secs(30);
/// How often to look whether the place of the entries is still there: at the latest, and, after the
/// driver refused something, at the earliest.
const LOOK_AFTER: Duration = Duration::from_secs(10);
const LOOK_AFTER_REFUSAL: Duration = Duration::from_secs(1);
/// A driver that fails this often in a row gets no more until the next round. Each of maybe
/// thousands of bans would start a program or wait for its timeout.
const MAX_FAILURES: usize = 5;

/// Whether an [`OutboxWorker`] looks after the bans in the kernel. A reload can end shadow mode, or
/// begin it, while the worker runs.
#[derive(Debug, Clone)]
pub struct KernelSwitch(watch::Sender<bool>);

impl KernelSwitch {
    pub(crate) fn new(on: bool) -> Self {
        Self(watch::Sender::new(on))
    }

    pub fn set(&self, on: bool) {
        self.0.send_if_modified(|was| std::mem::replace(was, on) != on);
    }
}

impl OutboxWorker {
    /// To be told when shadow mode ends or begins.
    pub fn kernel_switch(&self) -> KernelSwitch {
        self.kernel.clone()
    }

    /// Tells the drivers in the kernel once more what they were told before the last stop, and again
    /// whenever their entries were removed by somebody else: one command per target, for the time
    /// left. Bans of peers are left to the ban table.
    pub(crate) async fn keep_kernel(&self, shutdown: watch::Receiver<bool>) {
        let in_kernel =
            |driver: &Driver| driver.enforcer.entries().is_some_and(|keeper| keeper.is_in_kernel());
        if self.bans.is_none() {
            return;
        }
        let drivers = self.drivers().map(AsRef::as_ref).filter(|driver| in_kernel(driver));
        join_all(drivers.map(|driver| self.keep_while_on(driver, shutdown.clone()))).await;
    }

    /// [`Self::keep_driver`] while the switch is on. It can be dropped at any point: when an entry has
    /// to go is saved before it is made, and making one twice does no harm.
    async fn keep_while_on(&self, driver: &Driver, mut shutdown: watch::Receiver<bool>) {
        let Some(keeper) = driver.enforcer.entries() else { return };
        let mut switch = self.kernel.0.subscribe();
        while !*shutdown.borrow() {
            keeper.leave_alone(!*switch.borrow());
            tokio::select! {
                on = switch.wait_for(|on| *on) => if on.is_err() { return },
                _ = shutdown.changed() => return,
            }
            keeper.leave_alone(false);
            tokio::select! {
                () = self.keep_driver(driver, shutdown.clone()) => return,
                _ = switch.wait_for(|on| !*on) => {}
            }
        }
    }

    async fn keep_driver(&self, driver: &Driver, mut shutdown: watch::Receiver<bool>) {
        // Nobody has looked in shadow mode.
        self.remade(driver).await;
        while !*shutdown.borrow() {
            self.restore_driver(driver, shutdown.clone()).await;
            let mut gone = false;
            while !gone && !*shutdown.borrow() {
                tokio::select! {
                    () = tokio::time::sleep(LOOK_AFTER) => {}
                    () = refused_a_while_ago(driver) => {}
                    _ = shutdown.changed() => return,
                }
                gone = self.remade(driver).await;
            }
        }
    }

    /// Whether the place of the entries was gone or another one. It is there now, without the bans.
    async fn remade(&self, driver: &Driver) -> bool {
        let Some(keeper) = driver.enforcer.entries() else { return false };
        let name = driver.enforcer.name();
        let _turn = driver.turn.lock().await;
        let remade = tokio::time::timeout(self.enforcer_timeout, keeper.remake()).await;
        match remade.unwrap_or_else(|_| Err(EnforceError::Transport("no answer in time".to_owned()))) {
            Ok(false) => false,
            Ok(true) => {
                warn!(enforcer = name, "the bans in the kernel may be gone or old, for example after a reload of the host firewall or with a shorter allowlist; bringing them back");
                true
            }
            Err(err) => {
                warn!(enforcer = name, error = %err, "the bans may be missing in the kernel: their place cannot be found or made again yet");
                false
            }
        }
    }

    /// Own bans in force, the newest for each target.
    async fn bans_to_restore(&self) -> Result<VecDeque<OutboxRow>, StorageError> {
        let rows = self.store.list_own_bans_async(current_unix_ms()).await?;
        let mut seen = HashSet::new();
        let newest = rows.into_iter().rev().filter(|row| {
            let network = matches!(row.action, EnforcementAction::DropCidr { .. } | EnforcementAction::TarpitCidr { .. });
            banned_target(&row.action).is_some_and(|target| seen.insert((target, network)))
        });
        Ok(newest.collect())
    }

    async fn restore_driver(&self, driver: &Driver, mut shutdown: watch::Receiver<bool>) {
        let name = driver.enforcer.name();
        let mut left: Option<VecDeque<OutboxRow>> = None;
        let mut restored = 0usize;
        while !*shutdown.borrow() {
            let last_error = match left.as_mut() {
                Some(left) => {
                    let failed = self.restore_round(driver, left, &mut restored, &shutdown).await;
                    // Also if that failed: one bad ban must not leave an unbanned address blocked.
                    let strays = self.take_out_strays(driver).await;
                    failed.or(strays.err())
                }
                None => match self.bans_to_restore().await {
                    Ok(rows) => {
                        left = Some(rows);
                        continue;
                    }
                    Err(err) => Some(err.into()),
                },
            };
            let Some(err) = last_error else {
                info!(enforcer = name, restored, "bans in force brought back to the kernel");
                return;
            };
            warn!(enforcer = name, bans = left.as_ref().map(VecDeque::len), error = %err, "the kernel does not have the bans in force yet, or has old ones; trying again");
            tokio::select! {
                () = tokio::time::sleep(RETRY_AFTER) => {}
                _ = shutdown.changed() => return,
            }
            if self.remade(driver).await {
                (left, restored) = (None, 0);
            }
        }
    }

    /// Goes through `left` once, or until the driver fails too often. Returns the last error.
    async fn restore_round(
        &self,
        driver: &Driver,
        left: &mut VecDeque<OutboxRow>,
        restored: &mut usize,
        shutdown: &watch::Receiver<bool>,
    ) -> Option<EnforceError> {
        let mut failed = Vec::new();
        let (mut in_a_row, mut last_error) = (0, None);
        let mut at_once = driver.enforcer.entries().map_or(1, EntryKeeper::at_once).max(1);
        while in_a_row < MAX_FAILURES && !*shutdown.borrow() && !left.is_empty() {
            let rows: Vec<OutboxRow> = left.drain(..at_once.min(left.len())).collect();
            match self.restore_entries(driver, &rows).await {
                Ok(told) => {
                    *restored += told;
                    in_a_row = 0;
                }
                // One of them may be to blame for all.
                Err(_) if rows.len() > 1 => {
                    at_once = 1;
                    rows.into_iter().rev().for_each(|row| left.push_front(row));
                }
                Err(err) => {
                    failed.extend(rows);
                    in_a_row += 1;
                    last_error = Some(err);
                }
            }
        }
        // At the end, so that those not tried yet have their turn first.
        left.extend(failed);
        last_error
    }

    /// Tells the driver about those of `rows` that are still in force and make an entry there, and
    /// returns how many these were.
    async fn restore_entries(&self, driver: &Driver, rows: &[OutboxRow]) -> Result<usize, EnforceError> {
        let (Some(bans), Some(keeper)) = (&self.bans, driver.enforcer.entries()) else { return Ok(0) };
        let _turn = driver.turn.lock().await;
        let mut cmds = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(cmd) = bans.in_force(&saved_command(row), current_unix_ms()).filter(|cmd| keeper.keeps(cmd))
                && driver.may_tell(&self.store, row, &cmd).await?
            {
                cmds.push(cmd);
            }
        }
        self.in_time(async {
            match cmds.as_slice() {
                [] => Ok(()),
                [cmd] => driver.enforcer.execute(cmd).await,
                cmds => keeper.make_all(cmds).await,
            }
        })
        .await?;
        Ok(cmds.len())
    }

    /// Takes out entries that no saved ban of this node is for: of bans that are over or lifted, from a
    /// file with saved rules of the host firewall. If the ban table has a ban for one all the same, of a
    /// peer for example, the entry gets the time of that ban.
    async fn take_out_strays(&self, driver: &Driver) -> Result<(), EnforceError> {
        let (Some(bans), Some(keeper)) = (&self.bans, driver.enforcer.entries()) else { return Ok(()) };
        // From here on no command for the driver is on its way, so each entry has its saved ban by now.
        let _turn = driver.turn.lock().await;
        let entries = self.in_time(keeper.targets()).await?;
        if entries.is_empty() {
            return Ok(());
        }
        let now_ms = current_unix_ms();
        let saved = self.store.list_own_bans_async(now_ms).await?;
        let saved: HashSet<IpNet> = saved
            .iter()
            .filter(|row| keeper.keeps(&saved_command(row)))
            .filter_map(|row| banned_target(&row.action))
            .collect();
        // A prefix may be a piece of a wider one.
        let is_saved = |entry: IpNet| {
            let whole = entry.prefix_len() < entry.max_prefix_len();
            std::iter::successors(Some(entry), |net| net.supernet().filter(|_| whole)).any(|net| saved.contains(&net))
        };
        let (mut strays, mut others) = (Vec::new(), Vec::new());
        for target in entries.into_iter().filter(|entry| !is_saved(*entry)) {
            let bans_of_it = bans.bans_of(target, now_ms);
            let in_force = bans_of_it.iter().filter_map(|ban| bans.in_force(ban, now_ms));
            let before = others.len();
            others.extend(in_force.filter(|ban| keeper.keeps(ban)));
            if others.len() == before {
                strays.push(Release { target, unban: false });
            }
        }
        for cmds in others.chunks(keeper.at_once().max(1)) {
            self.in_time(async {
                match cmds {
                    [cmd] => driver.enforcer.execute(cmd).await,
                    cmds => keeper.make_all(cmds).await,
                }
            })
            .await?;
        }
        for releases in strays.chunks(keeper.batch().max(1)) {
            self.in_time(keeper.release(releases)).await?;
        }
        if !strays.is_empty() {
            info!(enforcer = driver.enforcer.name(), entries = strays.len(), "entries without a ban taken out of the kernel");
        }
        Ok(())
    }

    async fn in_time<T>(&self, work: impl Future<Output = Result<T, EnforceError>>) -> Result<T, EnforceError> {
        tokio::time::timeout(self.enforcer_timeout, work).await.unwrap_or_else(|_| {
            Err(EnforceError::Transport(format!("timed out after {}ms", self.enforcer_timeout.as_millis())))
        })
    }
}

fn saved_command(row: &OutboxRow) -> EnforcementCommand {
    EnforcementCommand {
        idempotency_key: row.idempotency_key,
        action: row.action.clone(),
        created_at_ms: row.created_at_ms,
        ttl_secs: row.ttl_secs,
    }
}

/// Ends a moment after the driver refused something, so that many refusals lead to one look.
async fn refused_a_while_ago(driver: &Driver) {
    driver.refused.notified().await;
    tokio::time::sleep(LOOK_AFTER_REFUSAL).await;
}
