use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use haldir_core::{HaldirConfig, Observation};
use haldir_enforce::BanTable;
use haldir_storage::SqliteStore;

use crate::{
    ClockFn, MappedTetragonEvent, ObservationSink, TetragonError, process_mapped_event,
    process_observation,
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
#[derive(Clone)]
pub struct CorePipelineSink {
    policy: Arc<ArcSwap<HaldirConfig>>,
    ban_table: Arc<BanTable>,
    store: SqliteStore,
    clock: ClockFn,
    serialize_mu: Arc<tokio::sync::Mutex<()>>,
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
        }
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
        Box::pin(async move {
            let _guard = self.serialize_mu.lock().await;
            let now_ms = (self.clock)();
            let policy = self.policy.load_full();
            let _ = process_observation(obs, &policy, &self.ban_table, &self.store, now_ms).await?;
            Ok(())
        })
    }

    fn handle_mapped<'a>(
        &'a self,
        event: MappedTetragonEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
        Box::pin(async move {
            let _guard = self.serialize_mu.lock().await;
            let now_ms = (self.clock)();
            let policy = self.policy.load_full();
            let _ = process_mapped_event(event, &policy, &self.ban_table, &self.store, now_ms)
                .await?;
            Ok(())
        })
    }
}

fn current_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}
