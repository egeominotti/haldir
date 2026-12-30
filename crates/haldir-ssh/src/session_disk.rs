//! The machine and the disk that a visitor finds behind the login, and what is kept of his changes.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use haldir_core::{
    ActorKey, CanaryKind, DEFAULT_HTTP_SEMANTIC_SCOPE, ReaderKeys, ShellHost, VirtualFs, Visit,
    reader_key_ids,
};
use haldir_storage::SessionRecord;
use tracing::warn;

use crate::auth_policy::is_valid_unix_username;
use crate::config::now_unix_ms;
use crate::persist::{MAX_TRACKED_ACTORS, SshState, current_actor_state};

const MIN_SESSION_RETENTION_MS: u64 = 86_400_000;

/// The machine as `user` finds it, who has just logged in from `port` of the actor's address. `key`
/// is type and fingerprint of the key he used, if it was no password.
pub(crate) fn host_after_login(
    state: &SshState, actor_key: &ActorKey, port: u16, user: &str, key: Option<String>,
) -> Arc<ShellHost> {
    let address = actor_key.ip().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let engine = state.canary_engine();
    let accounts = state.auth_policy().accounts();
    // With a planted key anybody gets in, whatever name he gives.
    let user = if is_valid_unix_username(user) { user } else { accounts.iter().find(|name| *name != "root").map_or("root", String::as_str) };
    let user = user.to_owned();
    let [_, with_token, _] = reader_key_ids(&state.node_secret, address);
    Arc::new(ShellHost::new(Visit {
        company: Arc::clone(&state.company),
        keys: ReaderKeys::of(&engine, &state.node_secret, address),
        // The same number as one of the keys, so that both name the same visitor.
        note: engine.mint_stateless(CanaryKind::SemanticNonce, with_token, DEFAULT_HTTP_SEMANTIC_SCOPE),
        user, accounts, address, port, key,
        since_ms: now_unix_ms(),
    }))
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

/// The disk of `host` with what earlier lines and sessions of the actor have changed.
pub(crate) async fn load_actor_vfs(state: &SshState, session_id: &str, host: &Arc<ShellHost>) -> VirtualFs {
    let mut vfs = VirtualFs::of_host(Arc::clone(host), now_unix_ms());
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
