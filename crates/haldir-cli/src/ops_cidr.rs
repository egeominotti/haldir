use std::net::IpAddr;
use std::path::Path;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, HaldirConfig, PeerUnbanTarget,
};
use haldir_enforce::PeerCallOutcome;
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use serde::Serialize;

use crate::error::CliError;
use crate::ops_cmd::{BanListEntry, UnbanOutput, resolve_sqlite_path_for_config};
use crate::ops_format::command_to_ban_entry;
use crate::ops_unban::{unban_cidr_cmd, unban_ip_cmd};
use crate::peer_anti_entropy::build_peer_mesh_client_for_config;
use crate::runtime_wiring::now_unix_ms;
use crate::secrets::load_secrets_for_config;

/// Structured output emitted by `haldir unban --cluster`.
#[derive(Debug, Clone, Serialize)]
pub struct ClusterUnbanOutput {
    pub local: UnbanOutput,
    pub peers_notified: usize,
    pub peers_failed: usize,
    pub peer_results: Vec<PeerCallOutcome>,
}

/// Unbans `target` locally AND fans out a signed PQ-mTLS + `ML-DSA-65` cluster unban to every
/// peer configured in `[enforce] peer_urls`.
pub async fn unban_target_cluster_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    target: &str,
) -> Result<ClusterUnbanOutput, CliError> {
    let trimmed = target.trim();
    let parsed_target = if let Ok(ip) = trimmed.parse::<IpAddr>() {
        PeerUnbanTarget::Ip(ip)
    } else if let Ok(cidr) = trimmed.parse::<IpNet>() {
        PeerUnbanTarget::Cidr(cidr.trunc())
    } else {
        return Err(CliError::Config(format!(
            "invalid unban target `{target}`: expected IPv4/IPv6 address or CIDR prefix"
        )));
    };
    let local = unban_target_cmd(config_path, cfg, trimmed).await?;
    let mut peer_results = Vec::new();
    if !cfg.enforce.peer_urls.is_empty() {
        let secrets = load_secrets_for_config(cfg)?;
        if let Some(client) = build_peer_mesh_client_for_config(cfg, &secrets)? {
            peer_results = client.push_unban(parsed_target, now_unix_ms()).await;
        }
    }
    let peers_notified = peer_results.iter().filter(|r| r.ok).count();
    let peers_failed = peer_results.len().saturating_sub(peers_notified);
    Ok(ClusterUnbanOutput {
        local,
        peers_notified,
        peers_failed,
        peer_results,
    })
}

/// Parses `target` as an IPv4/IPv6 address or CIDR prefix and dispatches to the matching unban.
pub async fn unban_target_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    target: &str,
) -> Result<UnbanOutput, CliError> {
    let trimmed = target.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return unban_ip_cmd(config_path, cfg, ip).await;
    }
    if let Ok(cidr) = trimmed.parse::<IpNet>() {
        return unban_cidr_cmd(config_path, cfg, cidr).await;
    }
    Err(CliError::Config(format!(
        "invalid unban target `{target}`: expected IPv4/IPv6 address or CIDR prefix (e.g. 2001:db8::/64)"
    )))
}

/// Enqueues a durable `DropCidr` enforcement command into SQLite WAL outbox for operator prefix bans.
pub fn ban_cidr_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    cidr: IpNet,
    ttl_secs: u64,
) -> Result<BanListEntry, CliError> {
    if ttl_secs == 0 {
        return Err(CliError::Config("ttl_secs must be greater than 0".to_owned()));
    }
    let canon = cidr.trunc();
    if cfg.is_allowlisted(canon.network()) && cfg.allowlist_cidrs.iter().any(|allow| {
        allow.contains(&canon.network()) && allow.prefix_len() <= canon.prefix_len()
    }) {
        return Err(CliError::Config(format!(
            "CIDR `{canon}` is covered by allowlist_cidrs and cannot be banned"
        )));
    }
    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    if !db_path.is_file() {
        return Err(CliError::Config(format!(
            "SQLite database not found at `{}`",
            db_path.display()
        )));
    }
    let now_ms = now_unix_ms();
    let action = EnforcementAction::DropCidr { cidr: canon, ttl_secs };
    let cmd = EnforcementCommand::new(action.clone(), None, now_ms / 60_000, now_ms, ttl_secs);
    let actor = ActorKey::Ip(canon.network());
    let trip = CanaryTripRecord {
        timestamp_ms: now_ms,
        actor: actor.clone(),
        canary_id: CanaryId([0u8; 8]),
        kind: CanaryKind::Route,
        token_hash: *blake3::hash(canon.to_string().as_bytes()).as_bytes(),
        source: "operator_ban_cidr".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: now_ms,
        actor,
        actor_class: ActorClass::HumanAttacker,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: None,
        canary_kind: None,
        action: Some(action),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: format!("operator_ban_cidr:{canon}"),
    };
    let store = SqliteStore::open(&db_path)?;
    let res = store.record_trip_and_enqueue_atomic(&trip, std::slice::from_ref(&cmd), &audit);
    let close_res = store.close();
    res?;
    close_res?;
    Ok(command_to_ban_entry(&cmd))
}
