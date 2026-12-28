//! Saving the trips whose bans the ban table enforces already.

use std::sync::Arc;
use std::time::Duration;

use haldir_core::{EnforcementAction, EnforcementCommand};
use haldir_storage::{SqliteStore, StorageError, TripToSave};
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::BanTable;
use crate::entries::banned_target;
use crate::event_share::mere_event_of;
use crate::time_left::{ends_ms, is_over};
use crate::worker::current_unix_ms;

/// How long to go on trying with a trip that bans nobody. Its place may be needed for a ban.
const AUDIT_PATIENCE: Duration = Duration::from_secs(30);
/// The same for a ban without end.
const MAX_PATIENCE: Duration = Duration::from_secs(30 * 86_400);

/// Saves `trip`, whose commands `bans` has applied, in a task of its own, which keeps `permit` to its
/// end. While the database is locked or the disk full it goes on trying until the ban is over; a ban
/// that is lifted meanwhile is not saved. The answer comes after the first attempt, whatever became
/// of it: a caller that drops it loses nothing. Of the trips of a client that ban nobody only some are
/// saved, see `event_share.rs`.
pub fn save_trip(
    bans: &Arc<BanTable>,
    store: &SqliteStore,
    trip: TripToSave,
    permit: Option<OwnedSemaphorePermit>,
) -> oneshot::Receiver<()> {
    let (tried, first_attempt) = oneshot::channel();
    if mere_event_of(bans, &trip).is_some_and(|ip| !bans.may_save_event(ip, current_unix_ms())) {
        let _ = tried.send(());
        return first_attempt;
    }
    let (bans, store) = (Arc::clone(bans), store.clone());
    tokio::spawn(async move {
        let _permit = permit;
        let saved = store.record_offense_trip_async(&trip.trip, &trip.cmds, &trip.audit, trip.offense).await;
        let _ = tried.send(());
        let source = trip.trip.source.clone();
        let saved = match saved {
            Err(err) if err.is_passing() => {
                warn!(source, error = %err, "trip not saved to SQLite yet; its bans are in force, trying again");
                save_later(&bans, &store, trip).await
            }
            saved => saved,
        };
        if let Err(err) = saved {
            metrics::counter!("haldir_persist_dropped_total").increment(1);
            warn!(source, error = %err, "trip not saved to SQLite; its bans end with the next restart");
        }
    });
    first_attempt
}

/// Goes on trying to save a trip of which the first attempt failed for a passing reason, in a task of
/// its own. Its bans have to be in force already.
pub fn save_trip_later(bans: &Arc<BanTable>, store: &SqliteStore, trip: TripToSave) {
    let (bans, store) = (Arc::clone(bans), store.clone());
    tokio::spawn(async move {
        let source = trip.trip.source.clone();
        if let Err(err) = save_later(&bans, &store, trip).await {
            metrics::counter!("haldir_persist_dropped_total").increment(1);
            warn!(source, error = %err, "trip not saved to SQLite; its bans end with the next restart");
        }
    });
}

async fn save_later(bans: &BanTable, store: &SqliteStore, trip: TripToSave) -> Result<(), StorageError> {
    let waiting = metrics::gauge!("haldir_persist_waiting");
    waiting.increment(1.0);
    let deadline = Instant::now() + patience(&trip.cmds, current_unix_ms());
    let source = trip.trip.source.clone();
    let saved = store.retry_offense_trip_async(trip, deadline, |cmd| is_lifted(bans, cmd)).await;
    waiting.decrement(1.0);
    if saved.is_ok() {
        debug!(source, "trip saved to SQLite after all");
    }
    saved
}

/// Whether `cmd`, which was in force, has been lifted since. If it is dated later than now, the clock
/// was ahead, and its date does not tell which came first. But then the ban table has it no more.
fn is_lifted(bans: &BanTable, cmd: &EnforcementCommand) -> bool {
    let now_ms = current_unix_ms();
    let ahead = cmd.created_at_ms > now_ms && banned_target(&cmd.action).is_some();
    bans.is_lifted(cmd) || (ahead && bans.in_force(cmd, now_ms).is_none())
}

/// The time until the last of `cmds` is over.
fn patience(cmds: &[EnforcementCommand], now_ms: u64) -> Duration {
    let left = |cmd: &EnforcementCommand| {
        if is_over(cmd, u64::MAX) {
            Duration::from_millis(ends_ms(cmd).saturating_sub(now_ms)).min(MAX_PATIENCE)
        } else {
            MAX_PATIENCE
        }
    };
    let bans = cmds.iter().filter(|cmd| !matches!(cmd.action, EnforcementAction::AuditOnly { .. }));
    bans.map(left).max().unwrap_or(AUDIT_PATIENCE)
}
