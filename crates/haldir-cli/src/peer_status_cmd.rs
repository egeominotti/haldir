use std::fmt::Write as _;
use std::path::Path;

use haldir_core::derive_peer_node_id;
use haldir_http::inspect_pem_cert_serial_and_days;
use serde::Serialize;

use crate::config_lookup::load_located_config;
use crate::doctor_cmd::DoctorCheck;
use crate::error::CliError;
use crate::ops_cmd::config_with_resolved_database;
use crate::peer_anti_entropy::build_peer_mesh_client_for_config;
use crate::runtime_wiring::now_unix_ms;
use crate::secrets::load_secrets_for_config;
use crate::status_reload_cmd::{active_bans_label, run_status};

const CERT_CRITICAL_DAYS: i64 = 7;

/// Health snapshot of a single remote peer probed via `GET /_haldir/ingest/peer-health`.
#[derive(Debug, Clone, Serialize)]
pub struct PeerStatusEntry {
    pub peer_url: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub node_id: Option<String>,
    pub haldir_version: Option<String>,
    pub uptime_secs: Option<u64>,
    pub active_bans: Option<usize>,
    pub outbox_pending: Option<u64>,
    pub outbox_dead_letter: Option<u64>,
    pub landlock_enforced: Option<bool>,
    pub peer_cert_days_remaining: Option<i64>,
    pub error: Option<String>,
}

/// Complete mesh fleet health report returned by `haldir peer status`.
#[derive(Debug, Clone, Serialize)]
pub struct PeerFleetStatusOutput {
    pub healthy: bool,
    pub local_node_id: String,
    pub local_version: String,
    pub local_online: bool,
    pub local_active_bans: usize,
    pub local_active_bans_source: &'static str,
    pub local_outbox_dead_letter: u64,
    pub local_cert_serial: Option<String>,
    pub local_cert_days_remaining: Option<i64>,
    pub anti_entropy_secs: u64,
    pub self_heal_enabled: bool,
    pub revoked_node_ids_count: usize,
    pub revoked_cert_serials_count: usize,
    pub peers: Vec<PeerStatusEntry>,
}

/// Probes local daemon health + certificate expiry and queries every configured peer via
/// authenticated PQ-mTLS + `ML-DSA-65` `GET /_haldir/ingest/peer-health`.
pub async fn run_peer_status(explicit_config: Option<&Path>) -> Result<PeerFleetStatusOutput, CliError> {
    let (cfg_path, cfg) = load_located_config(explicit_config)?;
    let secrets = load_secrets_for_config(&config_with_resolved_database(&cfg_path, &cfg))?;
    let local_node_id = derive_peer_node_id(&secrets.node_secret);
    let now_secs = (now_unix_ms() / 1_000) as i64;

    let cert_info = cfg
        .http
        .peer_tls_cert_path
        .as_deref()
        .or(cfg.enforce.peer_client_cert_path.as_deref())
        .and_then(|p| inspect_pem_cert_serial_and_days(p, now_secs));
    let (local_cert_serial, local_cert_days_remaining) = match cert_info {
        Some((s, d)) => (Some(s), Some(d)),
        None => (None, None),
    };

    let local_status = run_status(Some(&cfg_path)).await.ok();
    let local_online = local_status.as_ref().is_some_and(|s| s.online);
    let (local_active_bans, local_active_bans_source) =
        local_status.as_ref().map_or((0, "unknown"), |s| (s.active_bans, s.active_bans_source));
    let local_outbox_dead_letter = local_status.as_ref().map_or(0, |s| s.outbox_dead_letter);

    let mut healthy = local_cert_days_remaining.is_none_or(|d| d >= CERT_CRITICAL_DAYS);
    let mut peers = Vec::new();
    if let Some(client) = build_peer_mesh_client_for_config(&cfg, &secrets)? {
        for url in client.peer_urls() {
            match client.fetch_health(&url).await {
                Ok((h, rtt_ms)) => {
                    if h.peer_cert_days_remaining.is_some_and(|d| d < CERT_CRITICAL_DAYS) {
                        healthy = false;
                    }
                    peers.push(PeerStatusEntry {
                        peer_url: url,
                        reachable: true,
                        latency_ms: Some(rtt_ms),
                        node_id: Some(h.node_id),
                        haldir_version: Some(h.haldir_version),
                        uptime_secs: Some(h.uptime_secs),
                        active_bans: Some(h.active_bans),
                        outbox_pending: Some(h.outbox_pending),
                        outbox_dead_letter: Some(h.outbox_dead_letter),
                        landlock_enforced: Some(h.landlock_enforced),
                        peer_cert_days_remaining: h.peer_cert_days_remaining,
                        error: None,
                    });
                }
                Err(err) => {
                    healthy = false;
                    peers.push(PeerStatusEntry {
                        peer_url: url,
                        reachable: false,
                        latency_ms: None,
                        node_id: None,
                        haldir_version: None,
                        uptime_secs: None,
                        active_bans: None,
                        outbox_pending: None,
                        outbox_dead_letter: None,
                        landlock_enforced: None,
                        peer_cert_days_remaining: None,
                        error: Some(err.to_string()),
                    });
                }
            }
        }
    }

    Ok(PeerFleetStatusOutput {
        healthy,
        local_node_id,
        local_version: env!("CARGO_PKG_VERSION").to_owned(),
        local_online,
        local_active_bans,
        local_active_bans_source,
        local_outbox_dead_letter,
        local_cert_serial,
        local_cert_days_remaining,
        anti_entropy_secs: cfg.enforce.peer_anti_entropy_secs,
        self_heal_enabled: cfg.enforce.peer_self_heal_dead_letters,
        revoked_node_ids_count: cfg.http.peer_revoked_node_ids.len(),
        revoked_cert_serials_count: cfg.http.peer_tls_revoked_serials.len(),
        peers,
    })
}

/// Formats `haldir peer status` output into a concise human-readable fleet table.
pub fn format_peer_status_table(out: &PeerFleetStatusOutput) -> String {
    let mut s = format!(
        "Haldir PQ Mesh Status — {}\n",
        if out.healthy { "HEALTHY" } else { "DEGRADED" }
    );
    let cert_str = match (out.local_cert_serial.as_deref(), out.local_cert_days_remaining) {
        (Some(ser), Some(days)) => format!("serial={ser} expires_in={days}d"),
        _ => "none".to_owned(),
    };
    let _ = writeln!(
        s,
        "  Local: node={} v{} online={} bans={} dead_letters={} anti_entropy={}s self_heal={} cert=({}) revoked=(nodes:{}, certs:{})",
        out.local_node_id, out.local_version, out.local_online,
        active_bans_label(out.local_active_bans, out.local_active_bans_source),
        out.local_outbox_dead_letter, out.anti_entropy_secs, out.self_heal_enabled,
        cert_str, out.revoked_node_ids_count, out.revoked_cert_serials_count,
    );
    if out.peers.is_empty() {
        s.push_str("  Peers: none configured ([enforce] peer_urls is empty)\n");
        return s;
    }
    for p in &out.peers {
        if p.reachable {
            let cert_days = p
                .peer_cert_days_remaining
                .map_or_else(|| "n/a".to_owned(), |d| format!("{d}d"));
            let _ = writeln!(
                s,
                "  [UP]   {}  node={} v{} rtt={}ms bans={} pending={} dlq={} landlock={} cert={}",
                p.peer_url,
                p.node_id.as_deref().unwrap_or("?"),
                p.haldir_version.as_deref().unwrap_or("?"),
                p.latency_ms.unwrap_or(0),
                p.active_bans.unwrap_or(0),
                p.outbox_pending.unwrap_or(0),
                p.outbox_dead_letter.unwrap_or(0),
                p.landlock_enforced.unwrap_or(false),
                cert_days,
            );
        } else {
            let _ = writeln!(
                s,
                "  [DOWN] {}  error={}",
                p.peer_url,
                p.error.as_deref().unwrap_or("unreachable")
            );
        }
    }
    s
}

/// Checks X.509 `NotAfter` certificate expiry for configured peer TLS/mTLS certificates
/// (`>= 30d` ok, `1..29d` warn, `<= 0d` expired fail) for `haldir doctor`.
pub(crate) fn check_peer_cert_expiry(
    cfg: &haldir_core::HaldirConfig,
    checks: &mut Vec<DoctorCheck>,
    healthy: &mut bool,
) {
    let now_secs = (now_unix_ms() / 1_000) as i64;
    let mut paths: Vec<(&str, &str)> = Vec::new();
    if let Some(p) = cfg.http.peer_tls_cert_path.as_deref() {
        paths.push(("peer_tls_cert", p));
    }
    if let Some(p) = cfg.enforce.peer_client_cert_path.as_deref()
        && !paths.iter().any(|(_, existing)| *existing == p)
    {
        paths.push(("peer_client_cert", p));
    }
    for (label, path) in paths {
        let Some((serial, days)) = inspect_pem_cert_serial_and_days(path, now_secs) else {
            continue;
        };
        let (status, detail) = if days <= 0 {
            *healthy = false;
            ("fail", format!("{label} EXPIRED ({days}d, serial={serial}, path={path})"))
        } else if days < 30 {
            ("warn", format!("{label} expires soon in {days}d (serial={serial}, path={path})"))
        } else {
            ("ok", format!("{label} valid for {days}d (serial={serial})"))
        };
        checks.push(DoctorCheck { name: "peer_cert", status, detail });
    }
}
