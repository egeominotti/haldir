use std::net::IpAddr;
use std::path::Path;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, HaldirConfig, PeerUnbanTarget, canonical_ip,
    canonical_net,
};
use haldir_enforce::PeerCallOutcome;
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use serde::Serialize;

use crate::error::CliError;
use crate::ops_cmd::{
    BanListEntry, UnbanOutput, config_with_resolved_database, resolve_sqlite_path_for_config,
};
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
/// peer configured in `[enforce] peer_urls`. If the mesh cannot be used nothing is changed here.
pub async fn unban_target_cluster_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    target: &str,
) -> Result<ClusterUnbanOutput, CliError> {
    let trimmed = target.trim();
    let parsed_target = if let Ok(ip) = trimmed.parse::<IpAddr>() {
        PeerUnbanTarget::Ip(canonical_ip(ip))
    } else if let Ok(cidr) = trimmed.parse::<IpNet>() {
        PeerUnbanTarget::Cidr(canonical_net(cidr).trunc())
    } else {
        return Err(CliError::Config(format!(
            "invalid unban target `{target}`: expected IPv4/IPv6 address or CIDR prefix"
        )));
    };
    let mesh = if cfg.enforce.peer_urls.is_empty() {
        None
    } else {
        let secrets = load_secrets_for_config(&config_with_resolved_database(config_path, cfg))?;
        build_peer_mesh_client_for_config(cfg, &secrets)?
    };
    let local = unban_target_cmd(config_path, cfg, trimmed).await?;
    let peer_results = match mesh {
        Some(client) => client.push_unban(parsed_target, now_unix_ms()).await,
        None => Vec::new(),
    };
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

/// What an operator should know before a ban of `cidr`: allowlisted addresses in it stay reachable,
/// at the price of the drivers that can only take a whole prefix. `None` without such addresses.
pub fn allowlisted_inside_notice(cfg: &HaldirConfig, cidr: IpNet) -> Option<String> {
    let net = canonical_net(cidr).trunc();
    let inside: Vec<String> = cfg
        .allowlist_cidrs
        .iter()
        .filter(|allowed| net.contains(&canonical_net(**allowed)))
        .map(ToString::to_string)
        .collect();
    (!inside.is_empty()).then(|| {
        format!(
            "`{net}` contains allowlisted {}: Haldir and XDP block the other addresses, but the OS firewall, Cloudflare and CrowdSec leave out the whole prefix",
            inside.join(", ")
        )
    })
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
    let canon = canonical_net(cidr).trunc();
    if cfg.allowlist_cidrs.iter().any(|allow| canonical_net(*allow).trunc().contains(&canon)) {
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
    let store = SqliteStore::open(&db_path)?;
    // `HaldirRelease.tla` treats an unban at `unbanned_at_ms` as overtaking bans with
    // `created_at_ms <= unbanned_at_ms`. Wait past a same-millisecond unban tombstone so an
    // explicit operator re-ban immediately after `haldir unban` is never silently dropped.
    let mut now_ms = now_unix_ms();
    if let Ok(unbans) = store.load_unbans(64)
        && let Some((_, unbanned_at)) = unbans.into_iter().find(|(net, _)| *net == canon)
        && unbanned_at >= now_ms
        && unbanned_at <= now_ms.saturating_add(5)
    {
        for _ in 0..8 {
            if now_ms > unbanned_at {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
            now_ms = now_unix_ms();
        }
    }
    let action = EnforcementAction::DropCidr { cidr: canon, ttl_secs };
    // Every operator call is its own command: within a shared time window the outbox would take a
    // corrected TTL for a repetition and drop it.
    let cmd = EnforcementCommand::new(action.clone(), None, now_ms, now_ms, ttl_secs);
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
    let res = store.record_trip_and_enqueue_atomic(&trip, std::slice::from_ref(&cmd), &audit);
    let close_res = store.close();
    res?;
    close_res?;
    Ok(command_to_ban_entry(&cmd))
}
