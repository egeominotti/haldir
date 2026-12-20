use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use haldir_core::{
    ActorClass, ActorKey, ActorState, AuditRecord, CanaryEngine, CanaryKind, CanaryMatch,
    CanaryTripRecord, CoreEffect, DEFAULT_HTTP_SEMANTIC_SCOPE, EnforcementAction, HaldirConfig,
    Observation, RouterState, VirtualFs, VirtualTimestamp, canonical_ip, evaluate, normalize_path,
};
use haldir_enforce::BanTable;
use haldir_llm::DeceptionLlm;
use haldir_storage::{SessionRecord, SqliteStore};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::config::{SshEnvCanaries, now_unix_ms};

const MAX_TRACKED_ACTORS: usize = 4096;
const MAX_COMMAND_SCAN_TOKENS: usize = 128;
const MIN_CANARY_TOKEN_LEN: usize = 12;
const MAX_CANARY_TOKEN_LEN: usize = 256;
const MIN_SESSION_RETENTION_MS: u64 = 86_400_000;

pub(crate) struct SshState {
    pub(crate) policy: Arc<HaldirConfig>,
    pub(crate) ban_table: Arc<BanTable>,
    pub(crate) canary_engine: Arc<CanaryEngine>,
    pub(crate) env_canaries: SshEnvCanaries,
    pub(crate) store: Option<SqliteStore>,
    pub(crate) llm: Option<Arc<dyn DeceptionLlm>>,
    pub(crate) router: Arc<Mutex<RouterState>>,
    pub(crate) actors: Arc<Mutex<HashMap<ActorKey, ActorState>>>,
    pub(crate) auth_attempts: Arc<Mutex<HashMap<ActorKey, u32>>>,
    pub(crate) session_permits: Arc<Semaphore>,
    pub(crate) tarpit_permits: Arc<Semaphore>,
    pub(crate) tarpit_interval: Duration,
    pub(crate) tarpit_max_lines: usize,
    pub(crate) estimated_llm_tokens: u32,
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
        ActorKey::Workload {
            cluster,
            namespace,
            pod,
            ..
        } => format!("ssh:{cluster}/{namespace}/{pod}"),
    }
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

pub(crate) async fn evaluate_and_apply(
    state: &SshState,
    actor_key: ActorKey,
    obs: Observation,
    trip_meta: Option<CanaryMatch>,
) -> Vec<CoreEffect> {
    let now_ms = now_unix_ms();
    let prev = {
        let guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&actor_key)
            .cloned()
            .unwrap_or_else(|| ActorState::new(actor_key.clone()))
    };
    let (next, effects) = evaluate(prev, obs, VirtualTimestamp(now_ms), &state.policy);
    {
        let mut guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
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
        guard.insert(actor_key.clone(), next);
    }

    let mut cmds = Vec::new();
    let mut audit_opt: Option<AuditRecord> = None;
    for effect in &effects {
        match effect {
            CoreEffect::EnqueueEnforcement(cmd) => {
                state.ban_table.apply(cmd, now_ms);
                cmds.push(cmd.clone());
            }
            CoreEffect::EmitAudit(audit) => {
                audit_opt = Some(audit.clone());
            }
            _ => {}
        }
    }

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
            timestamp_ms: now_ms,
            actor: actor_key,
            canary_id: canary.canary_id,
            kind: canary.kind,
            token_hash: canary.token_hash,
            source: canary.source,
            action,
            shadow_mode: state.policy.shadow_mode,
        };
        if let Err(err) = store
            .record_trip_and_enqueue_atomic_async(&trip, &cmds, &audit)
            .await
        {
            warn!(error = %err, "failed to persist SSH canary trip to SQLite");
        }
    }

    effects
}

pub(crate) async fn load_actor_vfs(state: &SshState, session_id: &str) -> VirtualFs {
    let mut vfs = VirtualFs::with_ubuntu_seed(
        &state.env_canaries.aws_canary.token,
        &state.env_canaries.semantic_nonce,
    );
    if let Some(store) = state.store.as_ref() {
        match store.load_vfs_overlay_async(session_id).await {
            Ok(deltas) if !deltas.is_empty() => {
                if let Err(err) = vfs.apply_deltas(&deltas) {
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
    state: &SshState,
    actor_key: &ActorKey,
    session_id: &str,
    cwd: &str,
    vfs: &VirtualFs,
) {
    let Some(store) = state.store.as_ref() else {
        return;
    };
    let now_ms = now_unix_ms();
    let max_session_ms = state
        .policy
        .ssh
        .max_session_duration_secs
        .saturating_mul(1000);
    let session = SessionRecord {
        session_id: session_id.to_owned(),
        actor: actor_key.clone(),
        surface: "ssh".to_owned(),
        cwd: cwd.to_owned(),
        created_at_ms: now_ms,
        last_active_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(max_session_ms.max(MIN_SESSION_RETENTION_MS)),
    };
    if let Err(err) = store.upsert_session_async(&session).await {
        warn!(%session_id, error = %err, "failed to upsert SSH session record");
    }
    let deltas = vfs.export_overlay();
    if let Err(err) = store.save_vfs_overlay_async(session_id, &deltas).await {
        warn!(%session_id, error = %err, "failed to save SSH VFS overlay");
    }
}

/// Scans bounded command-line tokens for replayed credential or semantic canaries.
/// Credential canaries take precedence over semantic nonces, matching HTTP scan rules.
pub(crate) fn scan_command_for_canary(engine: &CanaryEngine, cmdline: &str) -> Option<CanaryMatch> {
    let root_path = normalize_path("/").ok()?;
    let mut semantic_match: Option<CanaryMatch> = None;

    let tokens = cmdline
        .split(|c: char| {
            c.is_ascii_whitespace()
                || matches!(
                    c,
                    '=' | ':'
                        | ';'
                        | ','
                        | '\''
                        | '"'
                        | '('
                        | ')'
                        | '/'
                        | '\\'
                        | '|'
                        | '&'
                        | '<'
                        | '>'
                        | '`'
                )
        })
        .filter(|tok| tok.len() >= MIN_CANARY_TOKEN_LEN && tok.len() <= MAX_CANARY_TOKEN_LEN)
        .take(MAX_COMMAND_SCAN_TOKENS);

    for tok in tokens {
        if tok.starts_with("AKIA") {
            let headers = [(
                "authorization".to_owned(),
                format!("AWS4-HMAC-SHA256 Credential={tok}/20261220/us-east-1/s3/aws4_request"),
            )];
            if let Some(mut m) = engine.scan_http_headers_and_uri(&root_path, None, &headers) {
                m.source = "ssh_command".to_owned();
                return Some(m);
            }
        }

        let headers = [
            ("authorization".to_owned(), format!("Bearer {tok}")),
            ("x-api-key".to_owned(), tok.to_owned()),
        ];
        if let Some(mut m) = engine.scan_http_headers_and_uri(&root_path, None, &headers) {
            m.source = "ssh_command".to_owned();
            return Some(m);
        }

        if semantic_match.is_none()
            && let Some(canary_id) =
                engine.verify_stateless(CanaryKind::SemanticNonce, tok, DEFAULT_HTTP_SEMANTIC_SCOPE)
        {
            semantic_match = Some(CanaryMatch {
                canary_id,
                kind: CanaryKind::SemanticNonce,
                token_hash: sha256_bytes(tok.as_bytes()),
                source: "ssh_command".to_owned(),
            });
        }
    }

    semantic_match
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
