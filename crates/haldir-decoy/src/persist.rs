use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::{ArcSwap, Guard};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE, EnforcementAction,
    EnforcementCommand, HaldirConfig, PassiveOnlySanitizer, RegisteredCanary, canonical_ip,
    drop_action_for_ip, tarpit_action_for_actor,
};
use haldir_enforce::{BanTable, BanVerdict, save_trip};
use haldir_storage::{SqliteStore, TripToSave};
use tracing::warn;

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

/// Deterministic tracked canary credentials seeded into a single network decoy service.
///
/// The static AWS `AKIA` keypair and stateless `ApiKey` / `BearerToken` tokens share one
/// deterministic `canary_id` per service so replaying ANY harvested credential from another IP
/// correlates directly with the originating decoy service audit record.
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

/// Lock-free handle for zero-downtime `SIGHUP` hot-reload of decoy policy (`allowlist_cidrs`,
/// `shadow_mode`, classifier TTLs) and `CanaryEngine`.
#[derive(Clone)]
pub struct DecoyReloadHandle {
    policy: Arc<ArcSwap<HaldirConfig>>,
    canary_engine: Arc<ArcSwap<CanaryEngine>>,
}

impl DecoyReloadHandle {
    pub fn apply(&self, new_policy: HaldirConfig, new_canaries: CanaryEngine) {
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
        Self {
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
        }
    }

    pub(crate) fn next_mysql_conn_id(&self) -> u32 {
        self.mysql_conn_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn next_postgres_pid(&self) -> u32 {
        self.postgres_pid_seq.fetch_add(1, Ordering::Relaxed)
    }

    fn mark_or_was_seen(&self, ip: IpAddr) -> bool {
        let mut guard = self.seen_actors.lock().unwrap_or_else(|e| e.into_inner());
        if guard.contains(&ip) { return true; }
        if guard.len() >= MAX_SEEN_ACTORS && let Some(&evict) = guard.iter().next() { guard.remove(&evict); }
        guard.insert(ip);
        false
    }
}

/// Derives and registers deterministic AWS `AKIA` keypairs for `"decoy-redis"`, `"decoy-mysql"`,
/// `"decoy-postgres"`, and `"decoy-elastic"` in `engine`, plus companion `ApiKey`/`BearerToken`.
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
    let ids = [
        deterministic_canary_id(node_secret, REDIS_CANARY_DOMAIN),
        deterministic_canary_id(node_secret, MYSQL_CANARY_DOMAIN),
        deterministic_canary_id(node_secret, POSTGRES_CANARY_DOMAIN),
        deterministic_canary_id(node_secret, ELASTIC_CANARY_DOMAIN),
    ];
    if ids.iter().all(|&id| engine.has_canary(id)) {
        return (Arc::clone(engine), derive_decoy_canaries(engine, node_secret));
    }
    let mut cloned = (**engine).clone();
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

/// Records telemetry, flat SIEM log, optional BanTable enforcement, and atomic SQLite WAL
/// persistence for a network decoy service interaction.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_decoy_event(
    state: &DecoyState,
    service: &'static str,
    client_ip: IpAddr,
    detail: &str,
    canary_id: CanaryId,
    canary_kind: CanaryKind,
    enforce_now: bool,
) {
    let canon_ip = canonical_ip(client_ip);
    let actor = ActorKey::Ip(canon_ip);
    let now_ms = now_unix_ms();
    let clean_detail = sanitize_detail_token(detail);
    let reason = format!("decoy_service:{service}:{clean_detail}");

    metrics::counter!("haldir_decoy_service_events_total", "service" => service).increment(1);
    warn!(
        event = "decoy_service_interaction", service, client_ip = %canon_ip, detail = clean_detail.as_str(),
        "network decoy service accessed"
    );

    let policy = state.policy();
    let shadow_mode = policy.shadow_mode;
    let should_enforce = enforce_now && !policy.is_allowlisted(canon_ip) && !shadow_mode;
    let banned = !matches!(state.ban_table.check(&actor, None, now_ms), BanVerdict::Allow);
    let (action, containment, cmds) = if should_enforce {
        let already_seen = state.mark_or_was_seen(crate::server::network_key(canon_ip, &policy)) || banned;
        let (act, cont, ttl_secs) = if already_seen {
            let ttl = policy.classifier.block_ttl_secs;
            (drop_action_for_ip(canon_ip, ttl, &policy), ContainmentState::Blocked, ttl)
        } else {
            let ttl = policy.classifier.tarpit_ttl_secs;
            (tarpit_action_for_actor(&actor, ttl, &policy), ContainmentState::Tarpitted, ttl)
        };
        let epoch_window = now_ms / ttl_secs.saturating_mul(1_000).max(60_000);
        let cmd = EnforcementCommand::new(act.clone(), Some(canary_id), epoch_window, now_ms, ttl_secs);
        state.ban_table.apply_batch(std::slice::from_ref(&cmd), now_ms);
        (act, cont, vec![cmd])
    } else {
        (EnforcementAction::AuditOnly { reason: reason.clone() }, ContainmentState::Monitored, Vec::new())
    };

    let Some(store) = state.store.as_ref() else { return };
    // Without a packet filter a banned client still gets here. Its ban is saved already.
    if should_enforce && banned && !state.ban_table.may_save_event(canon_ip, now_ms) {
        return;
    }
    let token_hash = *blake3::hash(format!("{reason}:{canon_ip}").as_bytes()).as_bytes();
    let trip = CanaryTripRecord {
        timestamp_ms: now_ms, actor: actor.clone(), canary_id, kind: canary_kind,
        token_hash, source: reason.clone(), action: action.clone(), shadow_mode,
    };
    let audit = AuditRecord {
        timestamp_ms: now_ms, actor, actor_class: ActorClass::Unknown, containment,
        offense_count: u32::from(!cmds.is_empty()), canary_id: Some(canary_id),
        canary_kind: Some(canary_kind), action: Some(action),
        decision: "decoy_service".to_owned(), shadow_mode, reason,
    };
    let trip = TripToSave { trip, cmds, audit, offense: None };
    let _ = save_trip(&state.ban_table, store, trip, None).await;
}

pub(crate) fn sanitize_decoy_text(raw: &str, allowed_origin: &str, fallback: &str) -> String {
    PassiveOnlySanitizer::sanitize(raw, allowed_origin)
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_else(|err| {
            warn!(error = %err, "decoy payload rejected by passive sanitizer; using static fallback");
            fallback.to_owned()
        })
}

fn sanitize_detail_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.' | '/'))
        .take(64)
        .collect();
    if cleaned.is_empty() { "interaction".to_owned() } else { cleaned }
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
