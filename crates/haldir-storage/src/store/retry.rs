//! Another attempt at saving a trip while the database is locked or the disk is full. Its bans are in
//! force already, but without their rows no driver gets them and a restart forgets them.

use std::time::Duration;

use haldir_core::{AuditRecord, CanaryId, CanaryTripRecord, EnforcementCommand, OffenseRecord};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::time::{Instant, timeout_at};

use super::{DEFAULT_STORE_QUEUE_CAPACITY, SqliteStore, StorageError};

/// Most trips that wait at once.
const MAX_WAITING: usize = DEFAULT_STORE_QUEUE_CAPACITY;
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const MAX_PAUSE: Duration = Duration::from_secs(30);
/// How long closing the store waits for the last attempts.
const LAST_ATTEMPTS: Duration = Duration::from_secs(6);

/// A trip with everything that is saved with it, see [`SqliteStore::record_trip_async`].
#[derive(Debug, Clone)]
pub struct TripToSave {
    pub trip: CanaryTripRecord,
    pub cmds: Vec<EnforcementCommand>,
    pub audit: AuditRecord,
    pub offense: Option<OffenseRecord>,
    /// The HTTP request behind the trip, if there is one.
    pub request: Option<SavedRequest>,
    /// The planted keys that this visitor finds in the decoys, see [`haldir_core::reader_key_ids`].
    pub given_keys: Vec<CanaryId>,
}

/// Method and path of a request, without anything secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedRequest {
    /// Not known if another system reported the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// As [`haldir_core::audit_safe_path`] returns it.
    pub path: String,
}

/// The trips that wait, in the order in which they came. One of them tries for all, so the writer
/// thread is not busy with attempts that fail, and once one is saved the others follow at once.
pub(super) struct RetryLine {
    places: Semaphore,
    turn: Mutex<Turn>,
    closing: watch::Sender<bool>,
}

struct Turn {
    failures: u32,
    not_before: Instant,
    /// The last attempt before the store closes has failed.
    over: bool,
}

impl RetryLine {
    pub(super) fn new() -> Self {
        Self {
            places: Semaphore::new(MAX_WAITING),
            turn: Mutex::new(Turn { failures: 0, not_before: Instant::now(), over: false }),
            closing: watch::Sender::new(false),
        }
    }

    /// Lets the trips that wait try once more now, until one fails.
    pub(super) async fn finish(&self) {
        if self.places.available_permits() == MAX_WAITING {
            return;
        }
        self.closing.send_replace(true);
        // The turn goes round in the order in which it was asked for.
        let _ = tokio::time::timeout(LAST_ATTEMPTS, self.turn.lock()).await;
    }
}

impl SqliteStore {
    /// Saves a trip that [`Self::record_trip_async`] could not save for a reason that
    /// [passes](StorageError::is_passing), as soon as it can be saved. Gives up at `deadline`, when
    /// the store closes, or if too many wait. `is_lifted` tells of a command whether an unban has
    /// overtaken it, also one that could not be saved: such a command is left out.
    pub async fn retry_offense_trip_async(
        &self,
        mut trip: TripToSave,
        deadline: Instant,
        is_lifted: impl Fn(&EnforcementCommand) -> bool,
    ) -> Result<(), StorageError> {
        let line = &self.inner.retries;
        let _place = line.places.try_acquire().map_err(|_| StorageError::QueueFull)?;
        let mut closing = line.closing.subscribe();
        let first = Instant::now() + FIRST_PAUSE;
        let mut last_error = StorageError::NotCommitted("its time was over".to_owned());
        while let Ok(mut turn) = timeout_at(deadline, line.turn.lock()).await {
            if turn.over {
                return Err(StorageError::StoreClosed);
            }
            if turn.failures == 0 {
                turn.not_before = turn.not_before.max(first);
            }
            let _ = timeout_at(turn.not_before.min(deadline), closing.wait_for(|closing| *closing)).await;
            if Instant::now() >= deadline {
                break;
            }
            let before = trip.cmds.len();
            trip.cmds.retain(|cmd| !is_lifted(cmd));
            if trip.cmds.len() < before {
                // The unban has forgotten the offences as well.
                trip.offense = None;
            }
            match self.record_trip_async(&trip).await {
                Err(err) if err.is_passing() => {
                    let pause = FIRST_PAUSE.saturating_mul(1 << turn.failures.min(5)).min(MAX_PAUSE);
                    turn.failures = turn.failures.saturating_add(1);
                    turn.not_before = Instant::now() + pause;
                    turn.over = *closing.borrow();
                    last_error = err;
                }
                done => {
                    turn.failures = 0;
                    turn.not_before = Instant::now();
                    return done;
                }
            }
        }
        Err(last_error)
    }
}
