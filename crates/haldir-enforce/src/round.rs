//! One round of the outbox worker. This host must not wait for a remote service: while those are asked, the
//! drivers of this host are told what is new, several times a second.

use std::collections::HashSet;
use std::sync::{MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tracing::{debug, warn};

use crate::attempt::{Attempt, LeftOver};
use crate::{EnforceError, OutboxStats, OutboxWorker};

const MAX_ERROR_LEN: usize = 512;
/// When to go on with a command that a driver asked to be given later. Such commands wait for the same,
/// so all of them are due at once, and go into one request.
const LATER_MS: u64 = 5_000;
/// A command is due from its creation, and saved a little later. One that took longer waits for a round.
const SAVED_WITHIN_MS: u64 = 10_000;

impl OutboxWorker {
    /// Claims up to `batch_limit` pending rows due at or before `now_ms`, dispatches each
    /// command to every configured enforcer without short-circuiting, and acks or nacks rows.
    /// A retry skips the enforcers that already have the command, and a command that is over is
    /// acked without running any. Time spent in here counts as if it were added to `now_ms`.
    ///
    /// The enforcers of this host get all commands first, and what is saved later while the remote ones
    /// are asked. Of those, whoever takes many commands at once gets all of them and has the time of one
    /// enforcer. The others may use up that time together; then the rows left are claimed again, together
    /// with as many others as usual. One new command and one retry (which come last) get their turn in
    /// any case.
    ///
    /// A result that cannot be saved does not end the round. The row is claimed again, after the
    /// others, for those that do not have the command, and the first such error is returned.
    pub async fn run_once(&self, now_ms: u64) -> Result<OutboxStats, EnforceError> {
        let started = Instant::now();
        let clock_ms = || {
            now_ms.saturating_add(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
        };
        let limit = self.backoff_cfg.batch_limit.saturating_add(self.known().len());
        let rows = self.store.claim_pending_outbox_async(now_ms, limit).await?;
        let claimed = rows.len();
        let mut attempts: Vec<Attempt> = {
            let mut known = self.known();
            let attempts = rows.into_iter().map(|row| Attempt::new(row, &mut known)).collect();
            if claimed < limit {
                // All that were due are here, so the rows of the others are gone.
                known.clear();
            }
            attempts
        };
        attempts.sort_by_key(|attempt| attempt.unsaved);
        self.tell_this_host(&mut attempts, started, clock_ms).await;
        let told = {
            let mut known = self.known();
            attempts.iter().for_each(|attempt| attempt.leave(false, &mut known));
            known.keys().copied().collect()
        };

        let finished = Notify::new();
        let rest = async {
            let stats = self.finish_all(attempts, clock_ms).await;
            finished.notify_one();
            stats
        };
        tokio::join!(rest, self.keep_this_host_told(told, &finished, clock_ms)).0
    }

    fn known(&self) -> MutexGuard<'_, LeftOver> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells the drivers of this host the commands that are due from now on, all but `told`, until
    /// `finished`. The rows stay as they are, and a later round claims them for the others. What a driver
    /// refuses waits for that round too.
    async fn keep_this_host_told(
        &self,
        mut told: HashSet<(i64, u64)>,
        finished: &Notify,
        clock_ms: impl Fn() -> u64 + Copy,
    ) {
        if self.host.is_empty() {
            return;
        }
        let limit = self.backoff_cfg.batch_limit.max(1);
        let (mut after, mut more) = ((0, 0), false);
        loop {
            tokio::select! {
                // Never in the middle of telling: a program that was started must not outlive its turn.
                biased;
                () = finished.notified() => return,
                () = tokio::time::sleep(if more { Duration::ZERO } else { self.backoff_cfg.poll_interval }) => {}
            }
            let rows = match self.store.claim_untried_async(after, clock_ms(), limit).await {
                Ok(rows) => rows,
                Err(err) => {
                    debug!(error = %err, "new bans not read");
                    more = false;
                    continue;
                }
            };
            more = rows.len() >= limit;
            after = match rows.last() {
                Some(last) if more => (last.next_attempt_ms, last.id),
                _ => (clock_ms().saturating_sub(SAVED_WITHIN_MS), 0),
            };
            let new = rows.into_iter().filter(|row| told.insert((row.id, row.created_at_ms)));
            let mut attempts: Vec<Attempt> = new.map(|row| Attempt::new(row, &mut LeftOver::new())).collect();
            self.tell_this_host(&mut attempts, Instant::now(), clock_ms).await;
            attempts.iter().for_each(|attempt| attempt.leave(false, &mut self.known()));
        }
    }

    /// Asks the remote drivers, and stores what came of each of `attempts`.
    async fn finish_all(
        &self,
        mut attempts: Vec<Attempt>,
        clock_ms: impl Fn() -> u64 + Copy,
    ) -> Result<OutboxStats, EnforceError> {
        let mut stats = OutboxStats { claimed: attempts.len(), ..OutboxStats::default() };
        for driver in &self.services {
            self.tell_service(driver, &mut attempts, clock_ms).await;
        }
        let started = Instant::now();
        let (mut new_done, mut retry_done) = (false, false);
        let mut first_error = None;
        for mut attempt in attempts {
            let had_turn = if attempt.row.retried { &mut retry_done } else { &mut new_done };
            if std::mem::replace(had_turn, true) && started.elapsed() >= self.enforcer_timeout {
                attempt.leave(false, &mut self.known());
            } else if let Err(err) = self.finish(&mut attempt, clock_ms, &mut stats).await {
                attempt.leave(true, &mut self.known());
                first_error.get_or_insert(err);
            } else {
                self.known().remove(&attempt.id());
            }
        }
        first_error.map_or(Ok(stats), Err)
    }

    /// Runs the enforcers that `attempt` still needs, and stores the result.
    async fn finish(
        &self,
        attempt: &mut Attempt,
        clock_ms: impl Fn() -> u64 + Copy,
        stats: &mut OutboxStats,
    ) -> Result<(), EnforceError> {
        if attempt.is_over(clock_ms()) {
            self.store.ack_claimed_async(&attempt.row).await?;
            stats.expired += 1;
            warn!(
                row_id = attempt.row.id,
                attempts = attempt.row.attempts,
                last_error = attempt.row.last_error.as_deref(),
                "enforcement command ended before every driver had it; not delivered any more"
            );
            return Ok(());
        }
        attempt.tell_host(&self.store, &self.host, self.enforcer_timeout, clock_ms).await;
        attempt.tell(&self.store, &self.remote, self.enforcer_timeout, clock_ms).await;

        let Attempt { row, lifted, accepted_by, errors, later, .. } = attempt;
        if *lifted {
            stats.expired += 1;
            debug!(row_id = row.id, "enforcement command lifted by an unban; not delivered any more");
            return Ok(());
        }
        if errors.is_empty() && later.is_none() {
            self.store.ack_claimed_async(row).await?;
            stats.delivered += 1;
            debug!(row_id = row.id, "outbox enforcement command delivered");
            return Ok(());
        }
        let backoff = &self.backoff_cfg;
        let mut next_attempt_ms =
            backoff.compute_next_attempt_ms(clock_ms(), row.attempts, row.idempotency_key, row.id);
        let attempts = row.attempts.saturating_add(1);
        // Whoever fails for good must not take the command from one that only asked for time.
        let postponed = later.is_some() && (errors.is_empty() || attempts >= backoff.max_attempts);
        if errors.is_empty() {
            next_attempt_ms = clock_ms().saturating_add(LATER_MS.min(backoff.max_backoff_ms));
        }
        errors.extend(later.take());
        let summary: String = errors.join("; ").chars().take(MAX_ERROR_LEN).collect();
        if postponed {
            self.store.postpone_claimed_async(row, next_attempt_ms, &summary, accepted_by).await?;
            stats.postponed += 1;
            debug!(row_id = row.id, next_attempt_ms, reason = %summary, "outbox enforcement command postponed");
            return Ok(());
        }
        self.store.nack_claimed_async(row, next_attempt_ms, backoff.max_attempts, &summary, accepted_by).await?;
        if attempts >= backoff.max_attempts {
            metrics::counter!("haldir_outbox_dead_letter_total").increment(1);
        }
        stats.failed += 1;
        warn!(
            row_id = row.id,
            attempts,
            max_attempts = backoff.max_attempts,
            next_attempt_ms,
            error = %summary,
            "outbox enforcement command delivery failed; scheduled retry"
        );
        Ok(())
    }
}
