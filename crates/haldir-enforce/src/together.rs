//! What a round of the outbox worker tells the drivers of this host. A program like `nft` takes tens of milliseconds for
//! each start: with one start for each ban, 2,000 attackers reached Haldir for a minute more although all were banned.
//! A remote service that takes many commands in one request gets them together as well.

use std::time::Instant;

use haldir_core::EnforcementCommand;
use tracing::{debug, warn};

use crate::attempt::Attempt;
use crate::release::Driver;
use crate::time_left::at_delivery;
use crate::{EnforceError, EntryKeeper, OutboxWorker};

impl Driver {
    pub(crate) fn at_once(&self) -> usize { self.enforcer.entries().map_or(1, EntryKeeper::at_once).max(1) }

    pub(crate) fn takes_many(&self) -> bool { self.enforcer.entries().is_some_and(EntryKeeper::takes_many) }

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

    /// As [`Attempt::tell`], for a remote service that takes all of `attempts` in one turn. Its releases may
    /// take a minute: then it gets the commands later.
    pub(crate) async fn tell_service(&self, driver: &Driver, attempts: &mut [Attempt], clock_ms: impl Fn() -> u64) {
        let Some(keeper) = driver.enforcer.entries() else { return };
        let name = driver.enforcer.name();
        let mut asked: Vec<&mut Attempt> = Vec::new();
        for attempt in attempts {
            if attempt.lifted || attempt.is_over(clock_ms()) || attempt.accepted_by.iter().any(|known| known == name) { continue; }
            if keeper.keeps(&attempt.cmd) { asked.push(attempt); } else { attempt.note(driver, Ok(())); }
        }
        if asked.is_empty() { return; }
        let Ok(_turn) = tokio::time::timeout(self.enforcer_timeout / 3, driver.turn.lock()).await else {
            for attempt in asked { attempt.note(driver, Err(EnforceError::TryLater("removing ended bans".to_owned()))); }
            return;
        };
        let (mut cmds, mut told, mut unread) = (Vec::with_capacity(asked.len()), Vec::with_capacity(asked.len()), None);
        for attempt in asked {
            if let Some(reason) = &unread {
                attempt.note(driver, Err(EnforceError::TryLater(String::clone(reason))));
                continue;
            }
            match driver.may_tell(&self.store, &attempt.row, &attempt.cmd).await {
                Ok(true) => {
                    cmds.push(attempt.cmd.clone());
                    told.push(attempt);
                }
                Ok(false) => attempt.lifted = true,
                Err(err) => {
                    unread = Some(err.to_string());
                    attempt.note(driver, Err(err));
                }
            }
        }
        if cmds.is_empty() { return; }
        // It stops by itself a little earlier, and then knows what became of its requests.
        let within = self.enforcer_timeout.mul_f32(0.8);
        let answers = tokio::time::timeout(self.enforcer_timeout, keeper.tell_all(&cmds, within)).await;
        let timed_out = || Err(EnforceError::TimedOut(self.enforcer_timeout.as_millis()));
        let mut answers = answers.unwrap_or_default().into_iter();
        let (mut waiting, mut why) = (0, String::new());
        for attempt in told {
            let answer = answers.next().unwrap_or_else(timed_out);
            if let Err(err @ EnforceError::TryLater(_)) = &answer {
                (waiting, why) = (waiting + 1, err.to_string());
            }
            attempt.note(driver, answer);
        }
        if waiting > 0 { warn!(enforcer = name, bans = waiting, reason = %why, "bans not delivered yet; trying again in a few seconds"); }
    }
}
