//! What a round of the outbox worker tells the drivers of this host. A program like `nft` takes tens of milliseconds for
//! each start: with one start for each ban, 2,000 attackers reached Haldir for a minute more although all were banned.

use std::time::Instant;

use haldir_core::EnforcementCommand;
use tracing::debug;

use crate::attempt::Attempt;
use crate::release::Driver;
use crate::time_left::at_delivery;
use crate::{EnforceError, EntryKeeper, OutboxWorker};

impl Driver {
    pub(crate) fn at_once(&self) -> usize { self.enforcer.entries().map_or(1, EntryKeeper::at_once).max(1) }

    /// Makes the entries of `cmds`, which are in force. To be called in the driver's turn.
    pub(crate) async fn make(&self, keeper: &dyn EntryKeeper, cmds: &[EnforcementCommand]) -> Result<(), EnforceError> {
        match cmds {
            [] => Ok(()),
            [cmd] => self.enforcer.execute(cmd).await,
            cmds => keeper.make_all(cmds).await,
        }
    }
}

impl OutboxWorker {
    /// Tells the drivers of this host all of `attempts`, until the time of one enforcer is over since `started`. Those that
    /// make many entries at once get them together, and one by one what they refused, since one of them may be to blame.
    pub(crate) async fn tell_this_host(&self, attempts: &mut [Attempt], started: Instant, clock_ms: impl Fn() -> u64 + Copy) {
        let (together, singly): (Vec<_>, Vec<_>) = self.host.iter().cloned().partition(|driver| driver.at_once() > 1);
        let in_time = || started.elapsed() < self.enforcer_timeout;
        for attempt in attempts.iter_mut().filter(|attempt| !attempt.is_over(clock_ms())).take_while(|_| in_time()) {
            attempt.tell(&self.store, &singly, self.enforcer_timeout, clock_ms).await;
        }
        for driver in &together {
            for some in attempts.chunks_mut(driver.at_once()).take_while(|_| in_time()) {
                if let Err(err) = self.in_time(self.tell_together(driver, some, clock_ms)).await {
                    debug!(enforcer = driver.enforcer.name(), error = %err, "bans not made together; making them one by one");
                }
            }
        }
        for attempt in attempts.iter_mut().filter(|attempt| !attempt.is_over(clock_ms())).take_while(|_| in_time()) {
            attempt.tell(&self.store, &together, self.enforcer_timeout, clock_ms).await;
            attempt.host_told = true;
        }
    }

    /// As [`Attempt::tell`], for one driver and all of `attempts` in one turn of it.
    async fn tell_together(&self, driver: &Driver, attempts: &mut [Attempt], clock_ms: impl Fn() -> u64) -> Result<(), EnforceError> {
        let Some(keeper) = driver.enforcer.entries() else { return Ok(()) };
        let name = driver.enforcer.name();
        let _turn = driver.turn.lock().await;
        let (mut cmds, mut told) = (Vec::with_capacity(attempts.len()), Vec::with_capacity(attempts.len()));
        for attempt in attempts {
            if attempt.lifted || attempt.is_over(clock_ms()) || attempt.accepted_by.iter().any(|known| known == name) { continue; }
            if !driver.may_tell(&self.store, &attempt.row, &attempt.cmd).await? {
                attempt.lifted = true;
                continue;
            }
            let cmd = at_delivery(&attempt.cmd, clock_ms());
            let in_force = self.bans.as_ref().map_or_else(|| Some(cmd.clone()), |bans| bans.in_force(&cmd, cmd.created_at_ms));
            cmds.extend(in_force.filter(|cmd| keeper.keeps(cmd)));
            told.push(attempt);
        }
        driver.make(keeper, &cmds).await?;
        metrics::counter!("haldir_enforcer_deliveries_total", "enforcer" => name, "status" => "ok").increment(told.len() as u64);
        told.into_iter().for_each(|attempt| attempt.accepted_by.push(name.to_owned()));
        Ok(())
    }
}
