use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use haldir_core::{ActorKey, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig};
use haldir_storage::{SqliteStore, StorageError};

use crate::config_lookup::find_config;

use super::client::now_unix_ms;
use super::model::{BanRow, StoreSnapshot, StoreView};
use super::timefmt::{format_elapsed, format_event_time};

const MAX_SAVED_BANS: usize = 100_000;
/// Events among which `--once` looks for attackers seen on several surfaces.
const MAX_AUDIT_EVENTS: usize = 60;
pub(crate) const SHADOW_LABEL: &str = " (shadow)";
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
    /// Whether the configuration only watches. `None` if there is none, so nobody knows.
    pub fn watching_only(&self) -> Option<bool> {
        self.config_source.as_ref().map(|_| self.mode_label.ends_with(SHADOW_LABEL))
    }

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
    let mut problem = None;
    let loaded = find_config(explicit_config).map_err(|err| err.to_string()).and_then(|found| {
        found.map(|path| load_config(&path).map(|cfg| (path, cfg))).transpose()
    });
    let loaded = loaded.unwrap_or_else(|reason| {
        problem = Some(reason);
        None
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
            format!("{mode_base}{SHADOW_LABEL}")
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

/// Reads the chosen file. A failure is reported, because the dashboard would otherwise watch the
/// wrong daemon without saying so.
fn load_config(path: &Path) -> Result<HaldirConfig, String> {
    let raw = fs::read_to_string(path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    HaldirConfig::from_toml(&raw).map_err(|err| format!("cannot use {}: {err}", path.display()))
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

/// Reads what one frame of `--once` shows: table counts, bans in force, and the newest events.
pub async fn read_store_view(store: &SqliteStore) -> Result<StoreView, StorageError> {
    let counts = store.count_rows_async().await?;
    let ban_rows = read_saved_bans(store).await?;
    let (mut audits, unreadable_events) = store.load_audit_events_async(MAX_AUDIT_EVENTS).await?;
    let coordinated_campaigns = haldir_core::correlate_audit_records(&audits);
    audits.reverse();
    let recent_events: Vec<String> = audits
        .iter()
        .take(6)
        .map(|ev| format!("[{}] {:?} {:?} {}", ev.decision, ev.actor_class, ev.actor, ev.reason))
        .collect();
    let active_enforcements = ban_rows.len();
    let summary =
        StoreSnapshot { counts, active_enforcements, recent_events, coordinated_campaigns, unreadable_events };
    Ok(StoreView { summary, ban_rows })
}

/// The bans the daemon would restore if it started now, the latest first.
pub(crate) async fn read_saved_bans(store: &SqliteStore) -> Result<Vec<BanRow>, StorageError> {
    let now_ms = now_unix_ms();
    let saved = store.list_active_enforcements_async(now_ms, MAX_SAVED_BANS).await?;
    Ok(saved.iter().rev().map(|cmd| format_ban_row(cmd, now_ms)).collect())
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
    let expires_at_ms = match cmd.ttl_secs {
        0 => 0,
        secs => cmd.created_at_ms.saturating_add(secs.saturating_mul(1_000)),
    };
    let status = if expires_at_ms == 0 {
        "permanent".to_owned()
    } else {
        format!("active ({})", format_elapsed(expires_at_ms.saturating_sub(now_ms) / 1_000))
    };
    BanRow {
        id,
        action: action.to_owned(),
        target,
        status,
        created: format_event_time(cmd.created_at_ms, now_ms),
        expires_at_ms,
        allowlisted: false,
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
