use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{EnforceConfig, EnforcementCommand};
use haldir_storage::SqliteStore;
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::{EnforceError, Enforcer};

const MAX_ERROR_LEN: usize = 512;
/// Default per-enforcer execution timeout inside [`OutboxWorker::run_once`].
pub const DEFAULT_ENFORCER_TIMEOUT: Duration = Duration::from_secs(15);

/// Retry and polling configuration for [`OutboxWorker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffConfig {
    pub max_attempts: u32,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub jitter_ms: u64,
    pub batch_limit: usize,
    pub poll_interval: Duration,
}

impl BackoffConfig {
    /// Derives outbox worker retry limits from declarative [`EnforceConfig`].
    pub fn from_enforce_config(cfg: &EnforceConfig) -> Self {
        let jitter_ms = (cfg.outbox_initial_backoff_ms / 4).min(cfg.outbox_max_backoff_ms);
        Self {
            max_attempts: cfg.outbox_max_attempts,
            initial_backoff_ms: cfg.outbox_initial_backoff_ms,
            max_backoff_ms: cfg.outbox_max_backoff_ms,
            jitter_ms,
            batch_limit: 64,
            poll_interval: Duration::from_millis(250),
        }
    }

    /// Computes the deterministic next-attempt timestamp using capped exponential backoff
    /// plus bounded deterministic jitter derived from `(idempotency_key, prior_attempts, row_id)`.
    pub fn compute_next_attempt_ms(
        &self,
        now_ms: u64,
        prior_attempts: u32,
        idempotency_key: [u8; 32],
        row_id: i64,
    ) -> u64 {
        let shift = prior_attempts.min(62);
        let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let exp = self.initial_backoff_ms.saturating_mul(factor);
        let base = exp.min(self.max_backoff_ms);

        let jitter = if self.jitter_ms == 0 {
            0
        } else {
            let mut key_word = [0u8; 8];
            key_word.copy_from_slice(&idempotency_key[..8]);
            let seed = u64::from_le_bytes(key_word)
                ^ u64::from(prior_attempts).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ (row_id as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            seed % self.jitter_ms.saturating_add(1)
        };

        let delay = base.saturating_add(jitter).min(self.max_backoff_ms);
        now_ms.saturating_add(delay)
    }
}

/// Summary counters returned by [`OutboxWorker::run_once`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OutboxStats {
    pub claimed: usize,
    pub delivered: usize,
    pub failed: usize,
}

/// Transactional outbox worker draining `enforcement_outbox` from [`SqliteStore`] and
/// dispatching each command idempotently to all configured [`Enforcer`] drivers.
pub struct OutboxWorker {
    store: SqliteStore,
    enforcers: Vec<Arc<dyn Enforcer>>,
    backoff_cfg: BackoffConfig,
    enforcer_timeout: Duration,
}

impl OutboxWorker {
    /// Creates a new [`OutboxWorker`] over `store` and `enforcers`.
    pub fn new(
        store: SqliteStore,
        enforcers: Vec<Arc<dyn Enforcer>>,
        backoff_cfg: BackoffConfig,
    ) -> Self {
        Self {
            store,
            enforcers,
            backoff_cfg,
            enforcer_timeout: DEFAULT_ENFORCER_TIMEOUT,
        }
    }

    /// Overrides the per-enforcer delivery timeout (clamped to >= 1ms).
    pub fn with_enforcer_timeout(mut self, timeout: Duration) -> Self {
        self.enforcer_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Claims up to `batch_limit` pending rows due at or before `now_ms`, dispatches each
    /// command to every configured enforcer without short-circuiting, and acks or nacks rows.
    pub async fn run_once(&self, now_ms: u64) -> Result<OutboxStats, EnforceError> {
        let rows = self
            .store
            .claim_pending_outbox_async(now_ms, self.backoff_cfg.batch_limit)
            .await?;

        let mut stats = OutboxStats {
            claimed: rows.len(),
            delivered: 0,
            failed: 0,
        };

        for row in rows {
            let cmd = EnforcementCommand {
                idempotency_key: row.idempotency_key,
                action: row.action,
                created_at_ms: row.created_at_ms,
                ttl_secs: row.ttl_secs,
            };

            let mut errors = Vec::new();
            for enforcer in &self.enforcers {
                match tokio::time::timeout(self.enforcer_timeout, enforcer.execute(&cmd)).await {
                    Ok(Ok(())) => {
                        metrics::counter!(
                            "haldir_enforcer_deliveries_total",
                            "enforcer" => enforcer.name(),
                            "status" => "ok"
                        )
                        .increment(1);
                    }
                    Ok(Err(err)) => {
                        metrics::counter!(
                            "haldir_enforcer_deliveries_total",
                            "enforcer" => enforcer.name(),
                            "status" => "error"
                        )
                        .increment(1);
                        errors.push(format!("{}: {err}", enforcer.name()));
                    }
                    Err(_) => {
                        metrics::counter!(
                            "haldir_enforcer_deliveries_total",
                            "enforcer" => enforcer.name(),
                            "status" => "error"
                        )
                        .increment(1);
                        errors.push(format!(
                            "{}: timed out after {}ms",
                            enforcer.name(),
                            self.enforcer_timeout.as_millis()
                        ));
                    }
                }
            }

            if errors.is_empty() {
                self.store.ack_outbox_async(row.id).await?;
                stats.delivered += 1;
                debug!(row_id = row.id, "outbox enforcement command delivered");
            } else {
                let joined = errors.join("; ");
                let summary: String = joined.chars().take(MAX_ERROR_LEN).collect();
                let next_attempt_ms = self.backoff_cfg.compute_next_attempt_ms(
                    now_ms,
                    row.attempts,
                    row.idempotency_key,
                    row.id,
                );
                self.store
                    .nack_outbox_async(
                        row.id,
                        next_attempt_ms,
                        self.backoff_cfg.max_attempts,
                        &summary,
                    )
                    .await?;
                if row.attempts.saturating_add(1) >= self.backoff_cfg.max_attempts {
                    metrics::counter!("haldir_outbox_dead_letter_total").increment(1);
                }
                stats.failed += 1;
                warn!(
                    row_id = row.id,
                    attempts = row.attempts + 1,
                    max_attempts = self.backoff_cfg.max_attempts,
                    next_attempt_ms,
                    error = %summary,
                    "outbox enforcement command delivery failed; scheduled retry"
                );
            }
        }

        Ok(stats)
    }

    /// Runs continuously until `shutdown_rx` receives `true` or the sender is dropped.
    pub async fn run_until_shutdown(self, mut shutdown_rx: watch::Receiver<bool>) {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if let Err(err) = self.run_once(current_unix_ms()).await {
                warn!(error = %err, "outbox worker iteration failed");
            }
            tokio::select! {
                () = tokio::time::sleep(self.backoff_cfg.poll_interval) => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

fn current_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}
