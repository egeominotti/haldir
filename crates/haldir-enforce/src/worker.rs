use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use haldir_core::EnforceConfig;
use haldir_storage::SqliteStore;
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::attempt::{Attempt, LeftOver, acts_on_this_host};
use crate::release::Driver;
use crate::restore::KernelSwitch;
use crate::{BanTable, EnforceError, Enforcer};

const MAX_ERROR_LEN: usize = 512;
/// Default per-enforcer execution timeout inside [`OutboxWorker::run_once`].
pub const DEFAULT_ENFORCER_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest pause while the outbox cannot be read or written, for example because the disk is full.
const MAX_PAUSE: Duration = Duration::from_secs(5);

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
    /// Commands that were over, or lifted by an unban, before every enforcer had them.
    pub expired: usize,
}

/// Transactional outbox worker draining `enforcement_outbox` from [`SqliteStore`] and
/// dispatching each command idempotently to all configured [`Enforcer`] drivers. It also takes the
/// entries of lifted and ended bans back.
pub struct OutboxWorker {
    pub(crate) store: SqliteStore,
    pub(crate) host: Vec<Arc<Driver>>,
    remote: Vec<Arc<Driver>>,
    pub(crate) bans: Option<Arc<BanTable>>,
    pub(crate) kernel: KernelSwitch,
    pub(crate) backoff_cfg: BackoffConfig,
    pub(crate) enforcer_timeout: Duration,
    left_over: Mutex<LeftOver>,
}

impl OutboxWorker {
    /// Creates a new [`OutboxWorker`] over `store` and `enforcers`.
    pub fn new(
        store: SqliteStore,
        enforcers: Vec<Arc<dyn Enforcer>>,
        backoff_cfg: BackoffConfig,
    ) -> Self {
        let (host, remote) = enforcers
            .into_iter()
            .map(Driver::new)
            .partition(|driver| acts_on_this_host(driver.enforcer.as_ref()));
        Self {
            store,
            host,
            remote,
            bans: None,
            kernel: KernelSwitch::new(false),
            backoff_cfg,
            enforcer_timeout: DEFAULT_ENFORCER_TIMEOUT,
            left_over: Mutex::default(),
        }
    }

    /// Overrides the per-enforcer delivery timeout (clamped to >= 1ms).
    pub fn with_enforcer_timeout(mut self, timeout: Duration) -> Self {
        self.enforcer_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Keeps the entry of a target as long as `bans` has a ban in force for it. With `restore_kernel`,
    /// [`Self::run_until_shutdown`] also brings the bans in force back to the kernel, at its start and
    /// when somebody else has removed them from there. [`Self::kernel_switch`] changes that later.
    pub fn with_ban_table(mut self, bans: Arc<BanTable>, restore_kernel: bool) -> Self {
        self.bans = Some(bans);
        self.kernel = KernelSwitch::new(restore_kernel);
        self
    }

    pub(crate) fn drivers(&self) -> impl Iterator<Item = &Arc<Driver>> {
        self.host.iter().chain(&self.remote)
    }

    /// Claims up to `batch_limit` pending rows due at or before `now_ms`, dispatches each
    /// command to every configured enforcer without short-circuiting, and acks or nacks rows.
    /// A retry skips the enforcers that already have the command, and a command that is over is
    /// acked without running any. Time spent in here counts as if it were added to `now_ms`.
    ///
    /// The enforcers of this host get all commands first. The remote ones may use up the time of
    /// one enforcer; then the rows left are claimed again, together with as many others as usual.
    /// One new command and one retry (which come last) get their turn in any case.
    ///
    /// A result that cannot be saved does not end the round. The row is claimed again, after the
    /// others, for those that do not have the command, and the first such error is returned.
    pub async fn run_once(&self, now_ms: u64) -> Result<OutboxStats, EnforceError> {
        let started = Instant::now();
        let clock_ms = || {
            now_ms.saturating_add(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
        };
        let left_over = || self.left_over.lock().unwrap_or_else(PoisonError::into_inner);
        let limit = self.backoff_cfg.batch_limit.saturating_add(left_over().len());
        let rows = self.store.claim_pending_outbox_async(now_ms, limit).await?;

        let mut stats = OutboxStats { claimed: rows.len(), ..OutboxStats::default() };
        let mut known = std::mem::take(&mut *left_over());
        let mut attempts: Vec<Attempt> = rows.into_iter().map(|row| Attempt::new(row, &mut known)).collect();
        attempts.sort_by_key(|attempt| attempt.unsaved);
        if stats.claimed < limit {
            // All that were due are here, so the rows of the others are gone.
            known.clear();
        }
        self.tell_this_host(&mut attempts, started, clock_ms).await;

        let remote_started = Instant::now();
        let (mut new_done, mut retry_done) = (false, false);
        let mut first_error = None;
        for mut attempt in attempts {
            let had_turn = if attempt.row.retried { &mut retry_done } else { &mut new_done };
            if std::mem::replace(had_turn, true) && remote_started.elapsed() >= self.enforcer_timeout {
                attempt.leave(false, &mut known);
            } else if let Err(err) = self.finish(&mut attempt, clock_ms, &mut stats).await {
                attempt.leave(true, &mut known);
                first_error.get_or_insert(err);
            }
        }
        *left_over() = known;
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

        let Attempt { row, lifted, accepted_by, errors, .. } = attempt;
        if *lifted {
            stats.expired += 1;
            debug!(row_id = row.id, "enforcement command lifted by an unban; not delivered any more");
            return Ok(());
        }
        if errors.is_empty() {
            self.store.ack_claimed_async(row).await?;
            stats.delivered += 1;
            debug!(row_id = row.id, "outbox enforcement command delivered");
            return Ok(());
        }
        let joined = errors.join("; ");
        let summary: String = joined.chars().take(MAX_ERROR_LEN).collect();
        let next_attempt_ms = self.backoff_cfg.compute_next_attempt_ms(
            clock_ms(),
            row.attempts,
            row.idempotency_key,
            row.id,
        );
        self.store
            .nack_claimed_async(
                row,
                next_attempt_ms,
                self.backoff_cfg.max_attempts,
                &summary,
                accepted_by,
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
        Ok(())
    }

    /// Runs continuously until `shutdown_rx` receives `true` or the sender is dropped.
    pub async fn run_until_shutdown(self, shutdown_rx: watch::Receiver<bool>) {
        let releases =
            self.drivers().map(|driver| self.release_until_shutdown(driver, shutdown_rx.clone()));
        tokio::join!(
            self.deliver_until_shutdown(shutdown_rx.clone()),
            futures_util::future::join_all(releases),
            self.keep_kernel(shutdown_rx.clone()),
            self.correct_dates_until_shutdown(shutdown_rx.clone()),
        );
    }

    async fn deliver_until_shutdown(&self, mut shutdown_rx: watch::Receiver<bool>) {
        let mut pause = self.backoff_cfg.poll_interval;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let round = self.run_once(current_unix_ms()).await;
            let more = matches!(&round, Ok(stats) if stats.claimed >= self.backoff_cfg.batch_limit.max(1));
            pause = if round.is_ok() { Duration::ZERO } else { pause.saturating_mul(2).min(MAX_PAUSE) };
            pause = pause.max(self.backoff_cfg.poll_interval);
            if let Err(err) = round {
                warn!(error = %err, "outbox worker iteration failed");
            }
            tokio::select! {
                // After a full batch there may be more, and each ban that waits is an attacker who still gets in.
                () = tokio::time::sleep(if more { Duration::ZERO } else { pause }) => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

pub(crate) fn current_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}
