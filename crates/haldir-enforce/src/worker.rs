use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::EnforceConfig;
use haldir_storage::SqliteStore;
use tokio::sync::watch;
use tracing::warn;

use crate::attempt::{LeftOver, acts_on_this_host};
use crate::release::Driver;
use crate::restore::KernelSwitch;
use crate::{BanTable, Enforcer};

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
    /// Commands that an enforcer asked to be given later, which is no failed attempt.
    pub postponed: usize,
}

/// Transactional outbox worker draining `enforcement_outbox` from [`SqliteStore`] and
/// dispatching each command idempotently to all configured [`Enforcer`] drivers. It also takes the
/// entries of lifted and ended bans back.
pub struct OutboxWorker {
    pub(crate) store: SqliteStore,
    pub(crate) host: Vec<Arc<Driver>>,
    /// Remote services that take many commands in one request, and those that take one.
    pub(crate) services: Vec<Arc<Driver>>,
    pub(crate) remote: Vec<Arc<Driver>>,
    pub(crate) bans: Option<Arc<BanTable>>,
    pub(crate) kernel: KernelSwitch,
    pub(crate) backoff_cfg: BackoffConfig,
    pub(crate) enforcer_timeout: Duration,
    /// The commands of the round that is under way, and those left over from the one before.
    pub(crate) known: Mutex<LeftOver>,
}

impl OutboxWorker {
    /// Creates a new [`OutboxWorker`] over `store` and `enforcers`.
    pub fn new(
        store: SqliteStore,
        enforcers: Vec<Arc<dyn Enforcer>>,
        backoff_cfg: BackoffConfig,
    ) -> Self {
        let (host, remote): (Vec<_>, Vec<_>) = enforcers
            .into_iter()
            .map(Driver::new)
            .partition(|driver| acts_on_this_host(driver.enforcer.as_ref()));
        let (services, remote) = remote.into_iter().partition(|driver| driver.takes_many());
        Self {
            store,
            host,
            services,
            remote,
            bans: None,
            kernel: KernelSwitch::new(false),
            backoff_cfg,
            enforcer_timeout: DEFAULT_ENFORCER_TIMEOUT,
            known: Mutex::default(),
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
        self.host.iter().chain(&self.services).chain(&self.remote)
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
