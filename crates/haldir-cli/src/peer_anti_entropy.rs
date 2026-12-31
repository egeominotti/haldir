use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, ContainmentState, EnforcementAction, EnforcementCommand,
    HaldirConfig, derive_peer_node_id, filter_snapshot_envelope, is_peer_node_revoked,
};
use haldir_enforce::{ApplyOutcome, BanTable, PeerMeshClient, PeerTlsClientConfig};
use haldir_http::HttpReloadHandle;
use haldir_storage::SqliteStore;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::error::CliError;
use crate::peer_unsaved::AntiEntropyMemory;
use crate::runtime_wiring::now_unix_ms;
use crate::secrets::LoadedSecrets;

const INITIAL_BOOT_DELAY: Duration = Duration::from_millis(350);
const DEFAULT_SELF_HEAL_POLL_SECS: u64 = 30;
const MIN_REQUEUE_COOLDOWN_MS: u64 = 10_000;

/// Summary returned by a single anti-entropy and dead-letter self-healing pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AntiEntropyPassStats {
    pub peers_reached: usize,
    pub peers_failed: usize,
    pub bans_synced: usize,
    pub dead_letters_requeued: usize,
}

/// Builds a [`PeerMeshClient`] from declarative [`HaldirConfig`] and [`LoadedSecrets`] when
/// `enforce.peer_urls` is non-empty.
pub fn build_peer_mesh_client_for_config(
    cfg: &HaldirConfig,
    secrets: &LoadedSecrets,
) -> Result<Option<PeerMeshClient>, CliError> {
    if cfg.enforce.peer_urls.is_empty() {
        return Ok(None);
    }
    let Some(peer_secret) = secrets.peer_secret.clone() else {
        return Err(CliError::Secret(
            "enforce.peer_urls is configured but peer_secret is missing".to_owned(),
        ));
    };
    let tls_cfg = PeerTlsClientConfig {
        ca_cert_path: cfg.enforce.peer_ca_cert_path.clone(),
        client_cert_path: cfg.enforce.peer_client_cert_path.clone(),
        client_key_path: cfg.enforce.peer_client_key_path.clone(),
    };
    let client = PeerMeshClient::new(
        &cfg.enforce.peer_urls,
        peer_secret,
        derive_peer_node_id(&secrets.node_secret),
        Duration::from_millis(cfg.enforce.peer_timeout_ms),
        &tls_cfg,
        secrets.ml_dsa_keypair.clone(),
    )?;
    Ok(Some(client))
}

/// Spawns the autonomous peer anti-entropy catch-up and dead-letter self-healing task inside
/// [`HaldirRuntime`](crate::HaldirRuntime). Returns its client, if there is anything to do, so
/// that a hot-reload can replace the secrets it signs with.
pub(crate) fn spawn_peer_anti_entropy(
    cfg: &HaldirConfig,
    secrets: &LoadedSecrets,
    ban_table: &Arc<BanTable>,
    store: &SqliteStore,
    http_reload: Option<HttpReloadHandle>,
    shutdown_rx: &watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) -> Result<Option<Arc<PeerMeshClient>>, CliError> {
    let anti_secs = cfg.enforce.peer_anti_entropy_secs;
    let self_heal = cfg.enforce.peer_self_heal_dead_letters;
    if cfg.enforce.peer_urls.is_empty() || (anti_secs == 0 && !self_heal) {
        return Ok(None);
    }
    let Some(client) = build_peer_mesh_client_for_config(cfg, secrets)?.map(Arc::new) else {
        return Ok(None);
    };
    let reloadable = Arc::clone(&client);

    let self_node_id = derive_peer_node_id(&secrets.node_secret);
    let fallback_policy = Arc::new(cfg.clone());
    let ban_table = Arc::clone(ban_table);
    let store = store.clone();
    let mut rx = shutdown_rx.clone();
    let poll_interval = Duration::from_secs(if anti_secs > 0 {
        anti_secs
    } else {
        DEFAULT_SELF_HEAL_POLL_SECS
    });

    tasks.push(tokio::spawn(async move {
        let mut memory = AntiEntropyMemory::default();

        tokio::select! {
            () = tokio::time::sleep(INITIAL_BOOT_DELAY) => {}
            changed = rx.changed() => { if changed.is_err() || *rx.borrow() { return; } }
        }
        loop {
            if *rx.borrow() { break; }
            let policy = http_reload
                .as_ref()
                .map_or_else(|| Arc::clone(&fallback_policy), HttpReloadHandle::current_policy);
            let stats = run_anti_entropy_once(
                &client, &self_node_id, &policy, &ban_table, &store,
                &mut memory, now_unix_ms(),
            ).await;
            if stats.bans_synced > 0 || stats.dead_letters_requeued > 0 {
                info!(
                    peers_reached = stats.peers_reached, peers_failed = stats.peers_failed,
                    bans_synced = stats.bans_synced, dead_letters_requeued = stats.dead_letters_requeued,
                    "autonomous peer mesh anti-entropy & self-heal pass completed"
                );
            } else {
                debug!(?stats, "peer mesh anti-entropy pass completed (in sync)");
            }
            tokio::select! {
                () = tokio::time::sleep(poll_interval) => {}
                changed = rx.changed() => { if changed.is_err() || *rx.borrow() { break; } }
            }
        }
    }));

    Ok(Some(reloadable))
}

/// Runs a single bounded anti-entropy snapshot sync + dead-letter self-healing pass across
/// all configured mesh peers.
#[allow(clippy::too_many_arguments)]
pub async fn run_anti_entropy_once(
    client: &PeerMeshClient,
    self_node_id: &str,
    policy: &HaldirConfig,
    ban_table: &BanTable,
    store: &SqliteStore,
    memory: &mut AntiEntropyMemory,
    now_ms: u64,
) -> AntiEntropyPassStats {
    let mut stats = AntiEntropyPassStats::default();
    memory.save_rest(ban_table, store, now_ms).await;
    let existing = existing_active_keys(ban_table, now_ms);
    let mut seen_this_pass = existing;
    let pull_snapshots = policy.enforce.peer_anti_entropy_secs > 0;
    let requeue_cooldown_ms = policy
        .enforce
        .peer_anti_entropy_secs
        .saturating_mul(1_000)
        .clamp(MIN_REQUEUE_COOLDOWN_MS, 30_000);
    let mut any_recovered_from_down = false;

    for peer_url in client.peer_urls() {
        let fetched = if pull_snapshots {
            client.fetch_snapshot(&peer_url).await.map(Some)
        } else {
            client.fetch_health(&peer_url).await.map(|_| None)
        };
        match fetched {
            Ok(snap_opt) => {
                stats.peers_reached += 1;
                if memory.peer_was_down.insert(peer_url.clone(), false) == Some(true) {
                    any_recovered_from_down = true;
                }
                if let Some(snap) = snap_opt {
                    if is_peer_node_revoked(&snap.origin_node_id, &policy.http.peer_revoked_node_ids) {
                        metrics::counter!(
                            "haldir_peer_sync_revoked_rejected_total",
                            "layer" => "anti_entropy"
                        )
                        .increment(1);
                        continue;
                    }
                    if policy.shadow_mode {
                        continue;
                    }
                    for env in &snap.active_bans {
                        let Some(cmd) = filter_snapshot_envelope(
                            env,
                            self_node_id,
                            &policy.http.peer_revoked_node_ids,
                            &policy.allowlist_cidrs,
                            policy.classifier.max_ttl_secs,
                            now_ms,
                        ) else {
                            continue;
                        };
                        let key = action_dedup_key(&cmd.action);
                        if seen_this_pass.contains(&key) {
                            continue;
                        }
                        // A ban lifted here, or overridden by a newer rule, is refused on every
                        // pass: saving it would restore it at the next restart. It is not marked
                        // as seen either, since another peer may hold a newer one.
                        if ban_table.apply(&cmd, now_ms) != ApplyOutcome::Applied {
                            continue;
                        }
                        seen_this_pass.insert(key);
                        let audit = build_anti_entropy_audit(&cmd, &snap.origin_node_id, now_ms);
                        if !memory.save(store, cmd, audit).await { continue; }
                        metrics::counter!("haldir_peer_anti_entropy_synced_total").increment(1);
                        stats.bans_synced += 1;
                    }
                }
            }
            Err(err) => {
                stats.peers_failed += 1;
                memory.peer_was_down.insert(peer_url.clone(), true);
                warn!(peer = %peer_url, error = %err, "peer anti-entropy probe failed");
            }
        }
    }

    if any_recovered_from_down {
        memory.recovery_pending = true;
    }
    if policy.enforce.peer_self_heal_dead_letters && stats.peers_reached > 0 {
        let boot_requeue = !memory.boot_requeue_checked && memory.last_requeue_ms == 0;
        let recovery_due = memory.recovery_pending
            && (memory.last_requeue_ms == 0
                || now_ms.saturating_sub(memory.last_requeue_ms) >= requeue_cooldown_ms);
        if boot_requeue || recovery_due {
            let requeued = match store.count_rows_async().await {
                Ok(c) if c.outbox_dead_letter == 0 => Ok(0),
                Ok(_) => store.requeue_unexpired_dead_letters_async(now_ms).await,
                Err(err) => Err(err),
            };
            match requeued {
                Ok(n) => {
                    memory.boot_requeue_checked = true;
                    memory.recovery_pending = false;
                    if n > 0 {
                        memory.last_requeue_ms = now_ms.max(1);
                        stats.dead_letters_requeued = n;
                        metrics::counter!("haldir_peer_self_heal_requeued_total").increment(n as u64);
                    }
                }
                Err(err) => warn!(error = %err, "peer dead-letter self-heal query failed; retrying"),
            }
        }
    }

    stats
}

fn existing_active_keys(ban_table: &BanTable, now_ms: u64) -> HashSet<String> {
    ban_table
        .list_active(now_ms)
        .into_iter()
        .map(|info| format!("{}:{}:{}", info.kind, info.verdict, info.target))
        .collect()
}

fn action_dedup_key(action: &EnforcementAction) -> String {
    match action {
        EnforcementAction::DropIp { ip, .. } => format!("ip:drop:{ip}"),
        EnforcementAction::DropCidr { cidr, .. } => format!("cidr:drop:{}", cidr.trunc()),
        EnforcementAction::TarpitCidr { cidr, .. } => format!("cidr:tarpit:{}", cidr.trunc()),
        EnforcementAction::TarpitIp { actor, .. } => match actor {
            ActorKey::Ip(ip) => format!("ip:tarpit:{ip}"),
            ActorKey::Session { ip, fingerprint } => {
                let mut h = String::with_capacity(8);
                for b in &fingerprint[..4] {
                    let _ = std::fmt::Write::write_fmt(&mut h, format_args!("{b:02x}"));
                }
                format!("session:tarpit:{ip} (session:{h})")
            }
            ActorKey::Workload { cluster, namespace, pod, .. } => {
                format!("workload:tarpit:{cluster}/{namespace}/{pod}")
            }
        },
        _ => String::new(),
    }
}

fn build_anti_entropy_audit(cmd: &EnforcementCommand, origin_node_id: &str, now_ms: u64) -> AuditRecord {
    let mk_wl = |pod: String, pod_ip| ActorKey::Workload {
        cluster: "peer".to_owned(), namespace: origin_node_id.to_owned(), pod, pod_ip,
    };
    let (actor, containment) = match &cmd.action {
        EnforcementAction::DropIp { ip, .. } => (ActorKey::Ip(*ip), ContainmentState::Blocked),
        EnforcementAction::TarpitIp { actor, .. } => (actor.clone(), ContainmentState::Tarpitted),
        EnforcementAction::DropCidr { cidr, .. } => (mk_wl(cidr.to_string(), Some(cidr.network())), ContainmentState::Blocked),
        EnforcementAction::TarpitCidr { cidr, .. } => (mk_wl(cidr.to_string(), Some(cidr.network())), ContainmentState::Tarpitted),
        _ => (mk_wl("unknown".to_owned(), None), ContainmentState::Tarpitted),
    };
    AuditRecord {
        timestamp_ms: now_ms, actor, actor_class: ActorClass::Unknown, containment,
        offense_count: 1, canary_id: None, canary_kind: None, action: Some(cmd.action.clone()),
        decision: "peer_anti_entropy".to_owned(), shadow_mode: false,
        reason: format!("peer_anti_entropy:{origin_node_id}:{}", cmd.action.action_kind()),
    }
}
