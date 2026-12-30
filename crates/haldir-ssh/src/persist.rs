use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::{ArcSwap, Guard};
use haldir_core::{
    ActorClass, ActorKey, ActorState, AuditRecord, CanaryEngine, CanaryMatch, CanaryTripRecord,
    CoreEffect, EnforcementAction, HaldirConfig, Observation, ReservationId, RouterState,
    VirtualFs, canonical_ip,
};
use haldir_enforce::{BanTable, save_trip};
use haldir_llm::DeceptionLlm;
use haldir_storage::{SessionRecord, SqliteStore, TripToSave};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::auth_policy::SshAuthPolicy;
use crate::config::{SshEnvCanaries, now_unix_ms};
use crate::session_limits::{HeldMemory, SessionsPerIp};
use crate::unnamed_client;

const MAX_TRACKED_ACTORS: usize = 4096;
const MIN_SESSION_RETENTION_MS: u64 = 86_400_000;

/// Lock-free handle for zero-downtime `SIGHUP` hot-reload of SSH policy (`allowlist_cidrs`,
/// `shadow_mode`, `trusted_proxies`, `ssh.accepted_credentials`, `ssh.allow_any_publickey`)
/// and live `CanaryEngine`.
#[derive(Clone)]
pub struct SshReloadHandle {
    policy: Arc<ArcSwap<HaldirConfig>>,
    auth_policy: Arc<ArcSwap<SshAuthPolicy>>,
    canary_engine: Arc<ArcSwap<CanaryEngine>>,
    node_secret: [u8; 32],
}

impl SshReloadHandle {
    pub fn apply(&self, new_policy: HaldirConfig, new_canaries: CanaryEngine) {
        let next_auth = SshAuthPolicy::from_config(&new_policy.ssh, &self.node_secret);
        self.auth_policy.store(Arc::new(next_auth));
        self.canary_engine.store(Arc::new(new_canaries));
        self.policy.store(Arc::new(new_policy));
    }
}

pub(crate) struct SshState {
    pub(crate) policy: Arc<ArcSwap<HaldirConfig>>,
    pub(crate) auth_policy: Arc<ArcSwap<SshAuthPolicy>>,
    pub(crate) ban_table: Arc<BanTable>,
    pub(crate) canary_engine: Arc<ArcSwap<CanaryEngine>>,
    pub(crate) node_secret: [u8; 32],
    pub(crate) env_canaries: SshEnvCanaries,
    pub(crate) store: Option<SqliteStore>,
    pub(crate) llm: Option<Arc<dyn DeceptionLlm>>,
    pub(crate) router: Arc<Mutex<RouterState>>,
    pub(crate) actors: Arc<Mutex<HashMap<ActorKey, ActorState>>>,
    pub(crate) auth_attempts: Arc<Mutex<HashMap<ActorKey, u32>>>,
    pub(crate) vfs_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    pub(crate) session_permits: Arc<Semaphore>,
    pub(crate) held_memory: Arc<HeldMemory>,
    pub(crate) sessions_per_ip: Arc<SessionsPerIp>,
    pub(crate) login_grace: Duration,
    pub(crate) tarpit_permits: Arc<Semaphore>,
    pub(crate) tarpit_interval: Duration,
    pub(crate) tarpit_max_lines: usize,
    pub(crate) estimated_llm_tokens: u32,
}

impl SshState {
    #[inline]
    pub(crate) fn policy(&self) -> Guard<Arc<HaldirConfig>> {
        self.policy.load()
    }

    #[inline]
    pub(crate) fn auth_policy(&self) -> Guard<Arc<SshAuthPolicy>> {
        self.auth_policy.load()
    }

    #[inline]
    pub(crate) fn canary_engine(&self) -> Guard<Arc<CanaryEngine>> {
        self.canary_engine.load()
    }

    pub(crate) fn reload_handle(&self) -> SshReloadHandle {
        SshReloadHandle {
            policy: Arc::clone(&self.policy),
            auth_policy: Arc::clone(&self.auth_policy),
            canary_engine: Arc::clone(&self.canary_engine),
            node_secret: self.node_secret,
        }
    }
}

/// RAII guard guaranteeing a reserved [`RouterState`] slot and token estimate are released
/// even if an in-flight LLM request future is cancelled by timeout or shutdown.
pub(crate) struct RouterReservationGuard<'a> {
    router: &'a Mutex<RouterState>,
    id: Option<ReservationId>,
    tokens: u32,
}

impl<'a> RouterReservationGuard<'a> {
    pub(crate) fn new(router: &'a Mutex<RouterState>, id: ReservationId, tokens: u32) -> Self {
        Self { router, id: Some(id), tokens }
    }
    pub(crate) fn release_now(mut self, actual_tokens: u32) {
        if let Some(id) = self.id.take() {
            self.router.lock().unwrap_or_else(|e| e.into_inner()).release(id, actual_tokens);
        }
    }
}

impl Drop for RouterReservationGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.router.lock().unwrap_or_else(|e| e.into_inner()).release(id, self.tokens);
        }
    }
}

pub(crate) fn is_trusted_peer(peer_ip: IpAddr, policy: &HaldirConfig) -> bool {
    let canon = canonical_ip(peer_ip);
    policy.trusted_proxies.iter().any(|net| net.contains(&canon))
}

pub(crate) fn actor_session_id(actor_key: &ActorKey) -> String {
    match actor_key {
        ActorKey::Ip(ip) => format!("ssh:{}", canonical_ip(*ip)),
        ActorKey::Session { ip, fingerprint } => {
            let mut hex = String::with_capacity(fingerprint.len() * 2);
            for byte in fingerprint {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{byte:02x}");
            }
            format!("ssh:{}:{hex}", canonical_ip(*ip))
        }
        ActorKey::Workload { cluster, namespace, pod, .. } => format!("ssh:{cluster}/{namespace}/{pod}"),
    }
}

pub(crate) fn session_vfs_lock(state: &SshState, session_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut guard = state.vfs_locks.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(lock) = guard.get(session_id) {
        return Arc::clone(lock);
    }
    if guard.len() >= MAX_TRACKED_ACTORS {
        guard.retain(|_, lock| Arc::strong_count(lock) > 1);
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    guard.insert(session_id.to_owned(), Arc::clone(&lock));
    lock
}

pub(crate) fn record_auth_attempt(state: &SshState, actor_key: &ActorKey) -> u32 {
    let mut guard = state.auth_attempts.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_TRACKED_ACTORS
        && !guard.contains_key(actor_key)
        && let Some(evict) = guard.keys().next().cloned()
    {
        guard.remove(&evict);
    }
    let entry = guard.entry(actor_key.clone()).or_insert(0);
    *entry = entry.saturating_add(1);
    *entry
}

pub(crate) fn current_actor_class(state: &SshState, actor_key: &ActorKey) -> ActorClass {
    let guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
    guard.get(actor_key).map_or(ActorClass::Unknown, |a| a.class)
}

fn current_actor_state(state: &SshState, actor_key: &ActorKey) -> ActorState {
    let guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .get(actor_key)
        .cloned()
        .unwrap_or_else(|| ActorState::new(actor_key.clone()))
}

/// `is_unnamed`: the actor is a proxy that did not say whom it speaks for, see [`unnamed_client`].
pub(crate) async fn evaluate_and_apply(
    state: &SshState,
    actor_key: ActorKey,
    is_unnamed: bool,
    obs: Observation,
    trip_meta: Option<CanaryMatch>,
) -> Vec<CoreEffect> {
    let now_ms = now_unix_ms();
    let configured = state.policy();
    let without_ban = is_unnamed.then(|| unnamed_client::policy_without_ban(&configured, &actor_key));
    let policy = without_ban.as_ref().unwrap_or(&configured);
    if is_unnamed && trip_meta.is_some() {
        unnamed_client::warn_once_a_minute(&configured, &actor_key, now_ms);
    }
    let (next, effects, cmds, audit_opt, offense) = {
        let mut guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard
            .get(&actor_key)
            .cloned()
            .unwrap_or_else(|| ActorState::new(actor_key.clone()));
        let (next, effects, offense) = state.ban_table.evaluate_offense(prev, obs, now_ms, policy);
        if guard.len() >= MAX_TRACKED_ACTORS
            && !guard.contains_key(&actor_key)
            && let Some(evict_key) = guard
                .iter()
                .find(|(_, v)| v.expires_at_ms > 0 && now_ms >= v.expires_at_ms)
                .map(|(k, _)| k.clone())
                .or_else(|| guard.keys().next().cloned())
        {
            guard.remove(&evict_key);
        }
        guard.insert(actor_key.clone(), next.clone());

        let mut cmds = Vec::new();
        let mut audit_opt: Option<AuditRecord> = None;
        for effect in &effects {
            match effect {
                CoreEffect::EnqueueEnforcement(cmd) => cmds.push(cmd.clone()),
                CoreEffect::EmitAudit(audit) if is_unnamed => audit_opt = Some(unnamed_client::audit(audit)),
                CoreEffect::EmitAudit(audit) => audit_opt = Some(audit.clone()),
                _ => {}
            }
        }
        if !cmds.is_empty() {
            // Strictly acyclic lock order: `actors -> BanTable::write_mu`.
            state.ban_table.apply_batch(&cmds, now_ms);
        }
        (next, effects, cmds, audit_opt, offense)
    };

    if let (Some(store), Some(canary), Some(audit)) =
        (state.store.as_ref(), trip_meta, audit_opt)
    {
        let action = cmds
            .iter()
            .find(|c| !matches!(c.action, EnforcementAction::RevokeCredential { .. }))
            .or_else(|| cmds.first())
            .map(|c| c.action.clone())
            .unwrap_or_else(|| EnforcementAction::AuditOnly {
                reason: audit.reason.clone(),
            });
        let trip = CanaryTripRecord {
            timestamp_ms: now_ms, actor: actor_key, canary_id: canary.canary_id,
            kind: canary.kind, token_hash: canary.token_hash, source: canary.source,
            action, shadow_mode: policy.shadow_mode,
        };
        let _ = save_trip(&state.ban_table, store, TripToSave { trip, cmds, audit, offense, request: None, given_keys: Vec::new() }, None).await;
    }
    if let Some(store) = state.store.as_ref()
        && let Err(err) = store.upsert_actor_async(&next).await
    {
        warn!(error = %err, "failed to persist SSH actor state to SQLite");
    }
    effects
}

pub(crate) async fn load_actor_vfs(state: &SshState, session_id: &str) -> VirtualFs {
    let mut vfs = VirtualFs::with_ubuntu_seed(
        &state.env_canaries.aws_canary.token, &state.env_canaries.semantic_nonce,
    );
    if let Some(store) = state.store.as_ref() {
        match store.load_vfs_overlay_async(session_id).await {
            Ok(deltas) if !deltas.is_empty() => {
                if let Err(err) = vfs.restore_overlay(&deltas) {
                    warn!(%session_id, error = %err, "failed to replay persisted VFS overlay");
                }
            }
            Ok(_) => {}
            Err(err) => warn!(%session_id, error = %err, "failed to load persisted VFS overlay"),
        }
    }
    vfs
}

pub(crate) async fn persist_actor_vfs(
    state: &SshState, actor_key: &ActorKey, session_id: &str, cwd: &str, vfs: &VirtualFs,
) {
    let Some(store) = state.store.as_ref() else { return; };
    let actor_state = current_actor_state(state, actor_key);
    if let Err(err) = store.upsert_actor_async(&actor_state).await {
        warn!(%session_id, error = %err, "failed to upsert SSH actor before session save");
        return;
    }
    let now_ms = now_unix_ms();
    let max_session_ms = state.policy().ssh.max_session_duration_secs.saturating_mul(1000);
    let session = SessionRecord {
        session_id: session_id.to_owned(), actor: actor_key.clone(), surface: "ssh".to_owned(),
        cwd: cwd.to_owned(), created_at_ms: now_ms, last_active_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(max_session_ms.max(MIN_SESSION_RETENTION_MS)),
    };
    if let Err(err) = store.upsert_session_async(&session).await {
        warn!(%session_id, error = %err, "failed to upsert SSH session record");
        return;
    }
    let deltas = vfs.export_overlay();
    if let Err(err) = store.save_vfs_overlay_async(session_id, &deltas).await {
        warn!(%session_id, error = %err, "failed to save SSH VFS overlay");
    }
}
