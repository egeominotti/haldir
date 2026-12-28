//! Bans made while the clock was ahead. A machine may start with a wrong time, and NTP corrects it a
//! moment later: such a ban would last for the difference as well.

use std::time::{Duration, Instant};

use tokio::sync::watch;
use tracing::warn;

use crate::worker::current_unix_ms;
use crate::{EnforceError, OutboxWorker};

/// Also the time before the first look. Right after a start the clock may be behind, and then every
/// good ban seems to come from the future.
const LOOK_EVERY_MS: u64 = 600_000;
/// How often the clock is compared with the time that has passed.
const COMPARE_EVERY: Duration = Duration::from_secs(1);
/// Somebody who sets the clock back by mistake has this long to notice.
const SETTLED_AFTER_MS: u64 = 10_000;
/// The difference between clocks that is accepted from peers, too.
const MAX_AHEAD_MS: u64 = 300_000;

impl OutboxWorker {
    /// Lets the bans of this node that are dated more than five minutes after `now_ms` last for their
    /// own time from now on, in memory, in SQLite and in the drivers. Returns how many were saved.
    pub async fn correct_future_dates(&self, now_ms: u64) -> Result<usize, EnforceError> {
        let latest_ms = now_ms.saturating_add(MAX_AHEAD_MS);
        // Memory first: a driver asks it whether an entry has to stay.
        let in_force = self.bans.as_ref().map_or(0, |bans| bans.correct_future_dates(now_ms, latest_ms));
        let latest_retry_ms = latest_ms.saturating_add(self.backoff_cfg.max_backoff_ms);
        let saved = self.store.correct_future_dates_async(now_ms, latest_ms, latest_retry_ms).await;
        if in_force > 0 || matches!(saved, Ok(1..)) {
            warn!(
                in_force,
                saved = saved.as_ref().ok(),
                "the clock was ahead when these bans were made; they last for their own time from now on"
            );
        }
        Ok(saved?)
    }

    pub(crate) async fn correct_dates_until_shutdown(&self, mut shutdown: watch::Receiver<bool>) {
        let started = Instant::now();
        let mut looks = Looks::new(current_unix_ms());
        while !*shutdown.borrow() {
            tokio::select! {
                () = tokio::time::sleep(COMPARE_EVERY) => {}
                _ = shutdown.changed() => return,
            }
            let passed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if !looks.is_due(current_unix_ms(), passed_ms) { continue; }
            if let Err(err) = self.correct_future_dates(current_unix_ms()).await {
                warn!(error = %err, "dates of saved bans not checked");
            }
        }
    }
}

/// When to look for dates from the future: now and then, and soon after the clock was set back. Until then an
/// unban from the time before keeps every new ban of its target out.
struct Looks {
    clock_ms: u64,
    passed_ms: u64,
    due_ms: u64,
}

impl Looks {
    const fn new(clock_ms: u64) -> Self {
        Self { clock_ms, passed_ms: 0, due_ms: LOOK_EVERY_MS }
    }

    /// `passed_ms` is the time since the start, which no change of the clock touches.
    fn is_due(&mut self, clock_ms: u64, passed_ms: u64) -> bool {
        let expected_ms = self.clock_ms.saturating_add(passed_ms.saturating_sub(self.passed_ms));
        if clock_ms.saturating_add(MAX_AHEAD_MS) < expected_ms {
            self.due_ms = self.due_ms.min(passed_ms.saturating_add(SETTLED_AFTER_MS));
        }
        (self.clock_ms, self.passed_ms) = (clock_ms, passed_ms);
        if passed_ms < self.due_ms { return false; }
        self.due_ms = passed_ms.saturating_add(LOOK_EVERY_MS);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000_000;
    const HOUR: u64 = 3_600_000;

    /// The seconds after the start at which there is a look, if the clock is off by `off_ms(second)`.
    fn looks(seconds: u64, off_ms: impl Fn(u64) -> i64) -> Vec<u64> {
        let at = |s: u64| (NOW + s * 1_000).saturating_add_signed(off_ms(s));
        let mut looks = Looks::new(at(0));
        (1..=seconds).filter(|s| looks.is_due(at(*s), s * 1_000)).collect()
    }

    #[test]
    fn a_clock_that_was_ahead_is_noticed_soon_after_it_is_corrected() {
        assert_eq!(looks(1_300, |_| 0), [600, 1_200]);
        let ahead = |from: u64, to: u64| move |s| if (from..to).contains(&s) { 2 * HOUR as i64 } else { 0 };
        assert_eq!(looks(1_000, ahead(100, 108)), [118, 718]);
        assert_eq!(looks(1_000, ahead(0, 33)), [43, 643], "ahead at the start");
    }

    #[test]
    fn small_corrections_and_a_clock_that_starts_behind_change_nothing() {
        assert_eq!(looks(700, |s| if s < 100 { 200_000 } else { 0 }), [600]);
        assert_eq!(looks(700, |s| if s < 30 { -50 * HOUR as i64 } else { 0 }), [600]);
    }
}
