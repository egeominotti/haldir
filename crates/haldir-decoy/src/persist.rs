use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::{ArcSwap, Guard};
use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, Company, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    HaldirConfig, PassiveOnlySanitizer, ReaderKeys, RegisteredCanary,
};
use haldir_enforce::BanTable;
use haldir_storage::SqliteStore;
use tokio::sync::Semaphore;
use tracing::warn;

use crate::logins::Logins;

pub(crate) const SERVICE_REDIS: &str = "redis";
pub(crate) const SERVICE_MYSQL: &str = "mysql";
pub(crate) const SERVICE_POSTGRES: &str = "postgres";
pub(crate) const SERVICE_ELASTICSEARCH: &str = "elasticsearch";

const REDIS_CANARY_DOMAIN: &str = "decoy-redis";
const MYSQL_CANARY_DOMAIN: &str = "decoy-mysql";
const POSTGRES_CANARY_DOMAIN: &str = "decoy-postgres";
const ELASTIC_CANARY_DOMAIN: &str = "decoy-elastic";
const FALLBACK_AWS_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const MAX_SEEN_ACTORS: usize = 4096;

/// The keys that a service gave to everybody up to version 0.3.18. Nobody is given them any more, each
/// visitor gets [`ReaderKeys`] of their own, but whoever took them then may still use them. All keys of a
/// service share one `canary_id`, which also stands for an event in which no key was shown.
#[derive(Debug, Clone)]
pub struct ServiceCanaries {
    pub canary_id: CanaryId,
    pub aws_canary: RegisteredCanary,
    pub api_key: String,
    pub bearer_token: String,
}

impl ServiceCanaries {
    pub fn aws_secret(&self) -> &str {
        self.aws_canary.secret.as_deref().unwrap_or(FALLBACK_AWS_SECRET)
    }
}

/// Complete deterministic canary material for Redis, MySQL, PostgreSQL, and Elasticsearch decoys.
#[derive(Debug, Clone)]
pub struct DecoyCanarySet {
    pub redis: ServiceCanaries,
    pub mysql: ServiceCanaries,
    pub postgres: ServiceCanaries,
    pub elastic: ServiceCanaries,
}

impl DecoyCanarySet {
    /// The number that stands for a service, whoever its visitor is.
    pub(crate) fn id_of(&self, service: &str) -> CanaryId {
        match service {
            SERVICE_REDIS => self.redis.canary_id,
            SERVICE_MYSQL => self.mysql.canary_id,
            SERVICE_POSTGRES => self.postgres.canary_id,
            _ => self.elastic.canary_id,
        }
    }
}

/// Lock-free handle for zero-downtime `SIGHUP` hot-reload of decoy policy (`allowlist_cidrs`,
/// `trusted_proxies`, `shadow_mode`, classifier TTLs) and `CanaryEngine`.
#[derive(Clone)]
pub struct DecoyReloadHandle {
    policy: Arc<ArcSwap<HaldirConfig>>,
    canary_engine: Arc<ArcSwap<CanaryEngine>>,
    account: u64,
}

impl DecoyReloadHandle {
    pub fn apply(&self, new_policy: HaldirConfig, mut new_canaries: CanaryEngine) {
        new_canaries.set_aws_account(self.account);
        self.policy.store(Arc::new(new_policy));
        self.canary_engine.store(Arc::new(new_canaries));
    }
}

pub(crate) struct DecoyState {
    pub(crate) policy: Arc<ArcSwap<HaldirConfig>>,
    pub(crate) ban_table: Arc<BanTable>,
    pub(crate) canary_engine: Arc<ArcSwap<CanaryEngine>>,
    pub(crate) canaries: DecoyCanarySet,
    pub(crate) store: Option<SqliteStore>,
    pub(crate) node_secret: [u8; 32],
    pub(crate) company: Company,
    /// When the server that is played here started, long before Haldir did.
    up_since_secs: u64,
    pub(crate) logins: Logins,
    /// Answers that are computed at the same time. The rest of the machine is for the visitors of the website.
    pub(crate) computing: Arc<Semaphore>,
    mysql_conn_seq: AtomicU32,
    postgres_pid_seq: AtomicU32,
    seen_actors: Mutex<HashSet<IpAddr>>,
}

impl DecoyState {
    pub(crate) fn new(
        policy: Arc<HaldirConfig>,
        ban_table: Arc<BanTable>,
        canary_engine: Arc<CanaryEngine>,
        canaries: DecoyCanarySet,
        store: Option<SqliteStore>,
        node_secret: [u8; 32],
    ) -> Self {
        let seed_hash = blake3::keyed_hash(&node_secret, b"mysql-conn-id-seed-v1");
        let b = seed_hash.as_bytes();
        let raw_seed = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let initial_conn_id = 100u32.saturating_add(raw_seed % 65_536);
        let initial_pg_pid = 1000u32.saturating_add(u32::from_le_bytes([b[4], b[5], b[6], b[7]]) % 30_000);
        let company = Company::of(&node_secret);
        let up_for = company.number("uptime of the services", 9 * 86_400, 120 * 86_400);
        Self {
            up_since_secs: (now_unix_ms() / 1_000).saturating_sub(up_for),
            company,
            logins: Logins::default(),
            computing: Arc::new(Semaphore::new((std::thread::available_parallelism().map_or(1, usize::from) / 4).clamp(1, 2))),
            policy: Arc::new(ArcSwap::new(policy)),
            ban_table,
            canary_engine: Arc::new(ArcSwap::new(canary_engine)),
            canaries,
            store,
            node_secret,
            mysql_conn_seq: AtomicU32::new(initial_conn_id),
            postgres_pid_seq: AtomicU32::new(initial_pg_pid),
            seen_actors: Mutex::new(HashSet::new()),
        }
    }

    #[inline]
    pub(crate) fn policy(&self) -> Guard<Arc<HaldirConfig>> {
        self.policy.load()
    }

    pub(crate) fn reload_handle(&self) -> DecoyReloadHandle {
        DecoyReloadHandle {
            policy: Arc::clone(&self.policy),
            canary_engine: Arc::clone(&self.canary_engine),
            account: self.company.account,
        }
    }

    /// The keys that this visitor finds in every service, and with HTTP and SSH too.
    pub(crate) fn keys_of(&self, visitor: IpAddr) -> ReaderKeys {
        ReaderKeys::of(&self.canary_engine.load(), &self.node_secret, visitor)
    }

    /// The real programs answer as long as somebody asks. A limit that is the same everywhere would name Haldir.
    pub(crate) fn commands_per_session(&self) -> usize {
        self.company.number("commands per session", 90, 260) as usize
    }

    /// Seconds that a service has been running. Each one started at another time.
    pub(crate) fn uptime_secs(&self, service: &str) -> u64 {
        let later = self.company.number(service, 5, 8 * 86_400);
        (now_unix_ms() / 1_000).saturating_sub(self.up_since_secs + later)
    }

    pub(crate) fn next_mysql_conn_id(&self) -> u32 {
        self.mysql_conn_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn next_postgres_pid(&self) -> u32 {
        self.postgres_pid_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn mark_or_was_seen(&self, ip: IpAddr) -> bool {
        let mut guard = self.seen_actors.lock().unwrap_or_else(|e| e.into_inner());
        if guard.contains(&ip) { return true; }
        if guard.len() >= MAX_SEEN_ACTORS && let Some(&evict) = guard.iter().next() { guard.remove(&evict); }
        guard.insert(ip);
        false
    }
}

/// Registers the AWS keys that older versions gave to everybody, so that they are still recognised.
pub fn register_decoy_canaries(engine: &mut CanaryEngine, node_secret: &[u8; 32]) -> DecoyCanarySet {
    let set = derive_decoy_canaries(engine, node_secret);
    for canary in [
        &set.redis.aws_canary, &set.mysql.aws_canary, &set.postgres.aws_canary, &set.elastic.aws_canary,
    ] {
        if !engine.has_canary(canary.id) { engine.register_static(canary.clone()); }
    }
    set
}

pub(crate) fn ensure_decoy_canaries(
    engine: &Arc<CanaryEngine>, store: Option<&SqliteStore>, node_secret: &[u8; 32],
) -> (Arc<CanaryEngine>, DecoyCanarySet) {
    let mut cloned = (**engine).clone();
    // The keys of a visitor carry the number of the invented account and are known by it.
    cloned.set_aws_account(Company::of(node_secret).account);
    let set = derive_decoy_canaries(&cloned, node_secret);
    for canary in [
        &set.redis.aws_canary, &set.mysql.aws_canary, &set.postgres.aws_canary, &set.elastic.aws_canary,
    ] {
        if !cloned.has_canary(canary.id) {
            cloned.register_static(canary.clone());
            if let Some(st) = store && let Err(err) = st.save_canary(canary) {
                warn!(error = %err, "failed to persist newly registered decoy service canary");
            }
        }
    }
    (Arc::new(cloned), set)
}

fn derive_decoy_canaries(engine: &CanaryEngine, node_secret: &[u8; 32]) -> DecoyCanarySet {
    DecoyCanarySet {
        redis: derive_service_canaries(engine, node_secret, REDIS_CANARY_DOMAIN),
        mysql: derive_service_canaries(engine, node_secret, MYSQL_CANARY_DOMAIN),
        postgres: derive_service_canaries(engine, node_secret, POSTGRES_CANARY_DOMAIN),
        elastic: derive_service_canaries(engine, node_secret, ELASTIC_CANARY_DOMAIN),
    }
}

fn derive_service_canaries(
    engine: &CanaryEngine,
    node_secret: &[u8; 32],
    domain: &str,
) -> ServiceCanaries {
    let canary_id = deterministic_canary_id(node_secret, domain);
    let mut aws_canary = engine.mint_aws_keypair(canary_id);
    aws_canary.created_at_ms = now_unix_ms();
    let api_key = engine.mint_stateless(CanaryKind::ApiKey, canary_id, DEFAULT_HTTP_API_KEY_SCOPE);
    let bearer_token =
        engine.mint_stateless(CanaryKind::BearerToken, canary_id, DEFAULT_HTTP_BEARER_SCOPE);
    ServiceCanaries { canary_id, aws_canary, api_key, bearer_token }
}

pub(crate) fn sanitize_decoy_text(raw: &str, allowed_origin: &str, fallback: &str) -> String {
    PassiveOnlySanitizer::sanitize(raw, allowed_origin)
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_else(|err| {
            warn!(error = %err, "decoy payload rejected by passive sanitizer; using static fallback");
            fallback.to_owned()
        })
}

fn deterministic_canary_id(node_secret: &[u8; 32], domain: &str) -> CanaryId {
    let digest = blake3::keyed_hash(node_secret, domain.as_bytes());
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Finer, for programs that tell the time so.
pub(crate) fn now_unix_us() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_micros() as u64)
}
