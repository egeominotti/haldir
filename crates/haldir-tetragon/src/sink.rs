use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use haldir_core::{ActorKey, HaldirConfig, Observation};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_storage::SqliteStore;

use crate::coalesce::{Admission, StoredTrip, Summary, TripCoalescer, group_key};
use crate::{
    ClockFn, MappedTetragonEvent, ObservationSink, ProcessForensics, TetragonError, count_trip,
    process_and_store,
};

/// Lock-free handle for zero-downtime `SIGHUP` hot-reload of [`CorePipelineSink`] policy
/// (`allowlist_cidrs`, `shadow_mode`, classifier TTLs).
#[derive(Clone)]
pub struct TetragonReloadHandle {
    policy: Arc<ArcSwap<HaldirConfig>>,
}

impl TetragonReloadHandle {
    pub fn apply(&self, new_policy: HaldirConfig) {
        self.policy.store(Arc::new(new_policy));
    }
}

/// Ready-to-wire [`ObservationSink`] connecting Tetragon ingestors to `haldir-core`,
/// [`BanTable`], and [`SqliteStore`] with lock-free `SIGHUP` policy hot-reload.
///
/// Repeats of a trip already stored are counted, not stored: whoever runs the sink must call
/// [`CorePipelineSink::flush_summaries`] now and then, and once more before closing the store.
#[derive(Clone)]
pub struct CorePipelineSink {
    policy: Arc<ArcSwap<HaldirConfig>>,
    ban_table: Arc<BanTable>,
    store: SqliteStore,
    clock: ClockFn,
    serialize_mu: Arc<tokio::sync::Mutex<()>>,
    /// Taken before `serialize_mu` and never across an `.await`: repeats end here, so a flood
    /// does not queue in front of unrelated events.
    coalescer: Arc<Mutex<TripCoalescer>>,
}

impl CorePipelineSink {
    /// Creates a [`CorePipelineSink`] stamped with wall-clock unix epoch milliseconds.
    pub fn new(policy: HaldirConfig, ban_table: Arc<BanTable>, store: SqliteStore) -> Self {
        Self::with_clock(policy, ban_table, store, Arc::new(current_unix_ms))
    }

    /// Creates a [`CorePipelineSink`] using a caller-supplied clock (useful for deterministic tests).
    pub fn with_clock(
        policy: HaldirConfig,
        ban_table: Arc<BanTable>,
        store: SqliteStore,
        clock: ClockFn,
    ) -> Self {
        Self {
            policy: Arc::new(ArcSwap::from_pointee(policy)),
            ban_table,
            store,
            clock,
            serialize_mu: Arc::new(tokio::sync::Mutex::new(())),
            coalescer: Arc::default(),
        }
    }

    /// Writes one trip and one audit row for every group of repeats that is due (`force`: for all
    /// of them) and returns how many. What could not be written is kept for the next call.
    pub async fn flush_summaries(&self, force: bool) -> Result<usize, TetragonError> {
        let due = self.coalescer().take_due((self.clock)(), force);
        let mut written = 0;
        let mut first_err = None;
        for summary in due {
            match self.write_summary(&summary).await {
                Ok(()) => written += 1,
                Err(err) => first_err = first_err.or(Some(err)),
            }
        }
        first_err.map_or(Ok(written), Err)
    }

    async fn write_summary(&self, summary: &Summary) -> Result<(), TetragonError> {
        let StoredTrip { trip, audit } = summary.rows.as_ref();
        // No enforcement command: the action was queued with the first trip.
        let res = self.store.record_trip_and_enqueue_atomic_async(trip, &[], audit).await;
        if let Err(err) = res {
            if !self.coalescer().restore(summary) {
                tracing::warn!(reason = %audit.reason, "summary of repeated kernel trips lost");
            }
            return Err(err.into());
        }
        Ok(())
    }

    fn coalescer(&self) -> MutexGuard<'_, TripCoalescer> {
        self.coalescer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn handle_event(&self, event: MappedTetragonEvent) -> Result<(), TetragonError> {
        let (workload, remote_ip, rule, report_only) = match &event.observation {
            Observation::KernelCanaryTripped { workload, remote_ip, rule } => (workload, *remote_ip, rule, false),
            Observation::KernelPolicyReported { workload, rule } => (workload, None, rule, true),
            _ => return Err(TetragonError::UnsupportedObservation),
        };
        let key = group_key(rule, workload, remote_ip, report_only, &event.forensics);
        let target = remote_ip.map_or_else(|| workload.clone(), ActorKey::Ip);
        let now_ms = (self.clock)();
        let policy = self.policy.load_full();
        let admission = self.coalescer().admit(key, rule, &event.forensics, &policy, now_ms, |last| {
            last.is_audit_only() || self.ban_table.check(&target, None, now_ms) != BanVerdict::Allow
        });
        let Admission::Process { evicted } = admission else {
            count_trip(rule);
            metrics::counter!("haldir_tetragon_trips_coalesced_total").increment(1);
            return Ok(());
        };

        let result = {
            let _guard = self.serialize_mu.lock().await;
            // Loaded again: a reload may have happened while waiting for the lock.
            let policy = self.policy.load_full();
            process_and_store(event, &policy, &self.ban_table, &self.store, (self.clock)()).await
        };
        let (stored, outcome) = match result {
            Ok((_, stored)) => (stored, Ok(())),
            Err(err) => (None, Err(err)),
        };
        self.coalescer().settle(&key, stored);
        let flushed = match evicted {
            Some(summary) => self.write_summary(&summary).await,
            None => Ok(()),
        };
        outcome.and(flushed)
    }

    /// Returns a lock-free [`TetragonReloadHandle`] for zero-downtime policy hot-reload.
    pub fn reload_handle(&self) -> TetragonReloadHandle {
        TetragonReloadHandle {
            policy: Arc::clone(&self.policy),
        }
    }
}

impl ObservationSink for CorePipelineSink {
    fn handle<'a>(
        &'a self,
        obs: Observation,
    ) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
        Box::pin(self.handle_event(MappedTetragonEvent {
            observation: obs,
            forensics: ProcessForensics::default(),
        }))
    }

    fn handle_mapped<'a>(
        &'a self,
        event: MappedTetragonEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
        Box::pin(self.handle_event(event))
    }
}

pub(crate) fn current_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
