use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use haldir_core::{ActorKey, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig};
use haldir_storage::{SqliteStore, StorageError};

use super::client::now_unix_ms;
use super::timefmt::{format_elapsed, format_event_time};
use super::state::{BanRow, EventRow, MAX_AUDIT_EVENTS, StoreSnapshot, StoreView};

const MAX_SAVED_BANS: usize = 100_000;
pub(crate) const DEFAULT_METRICS_URL: &str = "http://127.0.0.1:9090/metrics";

/// Resolved telemetry target after CLI overrides and optional `haldir.toml` auto-discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredConfig {
    pub metrics_url: String,
    pub sqlite_path: Option<PathBuf>,
    pub check_listen_addr: Option<String>,
    pub mode_label: String,
    pub config_source: Option<PathBuf>,
    pub ingest_secret_env: Option<String>,
    /// Why a configuration file that should have been used was not.
    pub problem: Option<String>,
}

impl DiscoveredConfig {
    /// Returns the `http://host:port` base URL derived from `metrics_url` for admin API calls.
    pub fn admin_base_url(&self) -> String {
        let trimmed = self.metrics_url.trim();
        trimmed
            .strip_suffix("/metrics")
            .unwrap_or(trimmed.trim_end_matches('/'))
            .to_owned()
    }
}

/// Resolves metrics URL, SQLite path, mode, and listener metadata from CLI flags or
/// auto-discovered `./haldir.toml` / `/etc/haldir/haldir.toml`.
pub fn discover_config(
    explicit_config: Option<&Path>,
    explicit_metrics_url: Option<&str>,
    explicit_sqlite_path: Option<&Path>,
) -> DiscoveredConfig {
    let candidates: Vec<PathBuf> = match explicit_config {
        Some(path) => vec![path.to_path_buf()],
        None => vec![PathBuf::from("haldir.toml"), PathBuf::from("/etc/haldir/haldir.toml")],
    };
    let mut problem = None;
    let loaded = candidates.into_iter().find_map(|path| match load_config(&path, explicit_config.is_some()) {
        Ok(cfg) => cfg.map(|cfg| (path, cfg)),
        Err(reason) => {
            let _ = problem.get_or_insert(reason);
            None
        }
    });

    if let Some((path, cfg)) = loaded {
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let discovered_metrics =
            format!("http://{}/metrics", normalize_connect_host(&cfg.http.admin_listen_addr));
        let raw_db = PathBuf::from(&cfg.storage.sqlite_path);
        let discovered_db = if raw_db.is_absolute() { raw_db } else { base_dir.join(raw_db) };
        let mode_base = match cfg.mode {
            DeploymentMode::Standalone => "standalone",
            DeploymentMode::Inline => "inline",
            DeploymentMode::ForwardAuth => "forward_auth",
        };
        let mode_label = if cfg.shadow_mode {
            format!("{mode_base} (shadow)")
        } else {
            mode_base.to_owned()
        };
        return DiscoveredConfig {
            metrics_url: explicit_metrics_url.map_or(discovered_metrics, str::to_owned),
            sqlite_path: Some(explicit_sqlite_path.map_or(discovered_db, Path::to_path_buf)),
            check_listen_addr: cfg.http.check_listen_addr,
            mode_label,
            config_source: Some(path),
            ingest_secret_env: Some(cfg.canary.ingest_secret_env),
            problem,
        };
    }

    DiscoveredConfig {
        metrics_url: explicit_metrics_url.unwrap_or(DEFAULT_METRICS_URL).to_owned(),
        sqlite_path: explicit_sqlite_path.map(Path::to_path_buf),
        check_listen_addr: None,
        mode_label: "live poll".to_owned(),
        config_source: None,
        ingest_secret_env: None,
        problem,
    }
}

/// Reads one candidate file. A default location that does not exist is normal; every other failure
/// is reported, because the dashboard would otherwise watch the wrong daemon without saying so.
fn load_config(path: &Path, required: bool) -> Result<Option<HaldirConfig>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && !required => return Ok(None),
        Err(err) => return Err(format!("cannot read {}: {err}", path.display())),
    };
    HaldirConfig::from_toml(&raw).map(Some).map_err(|err| format!("cannot use {}: {err}", path.display()))
}

pub(crate) fn normalize_connect_host(addr: &str) -> String {
    let trimmed = addr.trim();
    if let Some(port) = trimmed.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if let Some(port) = trimmed.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else if let Some(port) = trimmed.strip_prefix(":::") {
        format!("[::1]:{port}")
    } else {
        trimmed.to_owned()
    }
}

/// Reads table counts, active delivered bans, and recent audit events from SQLite WAL.
pub async fn read_store_view(store: &SqliteStore) -> Result<StoreView, StorageError> {
    read_store(store, true).await
}

/// [`read_store_view`] without the ban list, for when the daemon already supplied the live one.
pub(crate) async fn read_store_without_bans(store: &SqliteStore) -> Result<StoreView, StorageError> {
    read_store(store, false).await
}

async fn read_store(store: &SqliteStore, with_bans: bool) -> Result<StoreView, StorageError> {
    let counts = store.count_rows_async().await?;
    let now_ms = now_unix_ms();
    let enforcements = if with_bans {
        store.list_active_enforcements_async(now_ms, MAX_SAVED_BANS).await?
    } else {
        Vec::new()
    };
    let ban_rows: Vec<BanRow> =
        enforcements.iter().rev().map(|cmd| format_ban_row(cmd, now_ms)).collect();
    let mut audits = store.list_audit_events_async(MAX_AUDIT_EVENTS).await?;
    let coordinated_campaigns = haldir_core::correlate_audit_records(&audits);
    audits.reverse();
    let recent_events: Vec<String> = audits
        .iter()
        .take(6)
        .map(|ev| format!("[{}] {:?} {:?} {}", ev.decision, ev.actor_class, ev.actor, ev.reason))
        .collect();
    let event_rows: Vec<EventRow> = audits
        .into_iter()
        .map(|ev| EventRow {
            timestamp_ms: ev.timestamp_ms,
            time: format_event_time(ev.timestamp_ms, now_ms),
            decision: ev.decision,
            actor_class: format!("{:?}", ev.actor_class),
            actor: format_actor(&ev.actor),
            reason: ev.reason,
            shadow_mode: ev.shadow_mode,
        })
        .collect();
    Ok(StoreView {
        summary: StoreSnapshot {
            counts,
            active_enforcements: ban_rows.len(),
            recent_events,
            coordinated_campaigns: coordinated_campaigns.clone(),
        },
        ban_rows,
        event_rows,
        coordinated_campaigns,
    })
}

fn format_ban_row(cmd: &EnforcementCommand, now_ms: u64) -> BanRow {
    let id = short_hex(cmd.idempotency_key.get(..4).unwrap_or(&[]));
    let (action, target) = match &cmd.action {
        EnforcementAction::DropIp { ip, .. } => ("drop_ip", ip.to_string()),
        EnforcementAction::DropCidr { cidr, .. } => ("drop_cidr", cidr.trunc().to_string()),
        EnforcementAction::TarpitCidr { cidr, .. } => ("tarpit_cidr", cidr.trunc().to_string()),
        EnforcementAction::TarpitIp { actor, .. } => ("tarpit_ip", format_actor(actor)),
        EnforcementAction::RevokeCredential { canary_id, .. } => {
            ("revoke_cred", format!("canary:{}", short_hex(&canary_id.0)))
        }
        EnforcementAction::IsolateWorkload { cluster, namespace, pod, .. } => {
            ("isolate_pod", format!("{cluster}/{namespace}/{pod}"))
        }
        EnforcementAction::AuditOnly { reason } => ("audit_only", reason.clone()),
    };
    let status = if cmd.ttl_secs == 0 {
        "permanent".to_owned()
    } else {
        let expires_ms = cmd.created_at_ms.saturating_add(cmd.ttl_secs.saturating_mul(1_000));
        let rem_secs = expires_ms.saturating_sub(now_ms) / 1_000;
        format!("active ({})", format_elapsed(rem_secs))
    };
    BanRow {
        id,
        action: action.to_owned(),
        target,
        status,
        created: format_event_time(cmd.created_at_ms, now_ms),
    }
}

pub(crate) fn format_actor(actor: &ActorKey) -> String {
    match actor {
        ActorKey::Ip(ip) => ip.to_string(),
        ActorKey::Session { ip, fingerprint } => {
            format!("sess:{ip}:{}", short_hex(fingerprint.get(..3).unwrap_or(&[])))
        }
        ActorKey::Workload { namespace, pod, .. } => format!("pod:{namespace}/{pod}"),
    }
}

fn short_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
