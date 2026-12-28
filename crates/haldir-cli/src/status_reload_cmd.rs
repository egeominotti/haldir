use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use haldir_storage::SqliteStore;
use serde::Serialize;

use crate::config_lookup::load_located_config;
use crate::error::CliError;
use crate::ops_cmd::{list_bans_cmd, resolve_sqlite_path_for_config};
use crate::top::client::http_get;
use crate::top::discovery::normalize_connect_host;
use crate::top::parse_prometheus_metrics;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Structured one-shot daemon status summary emitted by `haldir status`.
#[derive(Debug, Clone, Serialize)]
pub struct StatusOutput {
    pub online: bool,
    /// Version of the running daemon, or `unknown` when it is stopped or does not report one.
    pub version: String,
    /// Version of the program that prints this, which an update replaces while the daemon runs on.
    pub command_version: String,
    pub mode: String,
    pub shadow_mode: bool,
    pub admin_url: String,
    pub landlock_enforced: bool,
    pub active_bans: usize,
    /// Where `active_bans` comes from: `live_daemon`, `sqlite`, or `unknown` when it means nothing.
    pub active_bans_source: &'static str,
    pub canaries_active: u64,
    pub outbox_pending: u64,
    pub outbox_dead_letter: u64,
    pub llm_calls_total: u64,
    pub xdp_drop_total: u64,
    pub http3_requests: u64,
    pub websocket_upgrades: u64,
}

/// Queries live daemon health/metrics and SQLite WAL counts for a concise one-shot status view.
pub async fn run_status(explicit_config: Option<&Path>) -> Result<StatusOutput, CliError> {
    let (cfg_path, cfg) = load_located_config(explicit_config)?;

    let admin_base = format!("http://{}", normalize_connect_host(&cfg.http.admin_listen_addr));
    let health = http_get(&format!("{admin_base}/healthz"), "application/json", &[], PROBE_TIMEOUT).await;
    let online = health.is_ok_and(|r| (200..300).contains(&r.status));
    let metrics = match http_get(&format!("{admin_base}/metrics"), "text/plain", &[], PROBE_TIMEOUT).await {
        Ok(r) if (200..300).contains(&r.status) => parse_prometheus_metrics(&r.body),
        _ => Default::default(),
    };
    let (active_bans, active_bans_source) =
        list_bans_cmd(&cfg_path, &cfg).await.map_or((0, "unknown"), |b| (b.count, b.source));

    let db_path = resolve_sqlite_path_for_config(&cfg_path, &cfg);
    let counts = if db_path.is_file() {
        let store = SqliteStore::open(&db_path)?;
        let c = store.count_rows()?;
        store.close()?;
        c
    } else {
        Default::default()
    };

    Ok(StatusOutput {
        online,
        version: metrics.daemon_version.map_or_else(|| "unknown".to_owned(), |v| format!("haldir {v}")),
        command_version: format!("haldir {}", env!("CARGO_PKG_VERSION")),
        mode: cfg.mode.as_str().to_owned(),
        shadow_mode: cfg.shadow_mode,
        admin_url: admin_base,
        landlock_enforced: metrics.landlock_enforced.is_some_and(|v| v > 0.0),
        active_bans,
        active_bans_source,
        canaries_active: counts.canaries_active,
        outbox_pending: counts.outbox_pending,
        outbox_dead_letter: counts.outbox_dead_letter,
        llm_calls_total: counts.llm_calls,
        xdp_drop_total: metrics.xdp_drop_v4.saturating_add(metrics.xdp_drop_v6),
        http3_requests: metrics.http3_requests,
        websocket_upgrades: metrics.websocket_upgrades,
    })
}

/// The ban count as shown to the operator, saying when it is not what the daemon enforces.
pub(crate) fn active_bans_label(count: usize, source: &str) -> String {
    match source {
        "live_daemon" => count.to_string(),
        "unknown" => source.to_owned(),
        other => format!("{count} (source={other})"),
    }
}

/// Formats `haldir status` output for terminal display.
pub fn format_status_output(s: &StatusOutput) -> String {
    let mut out = String::new();
    let own = s.command_version.strip_prefix("haldir ").unwrap_or(&s.command_version);
    match s.version.strip_prefix("haldir ") {
        _ if !s.online => { let _ = writeln!(out, "Haldir — OFFLINE"); }
        None => {
            let _ = writeln!(out, "Haldir version unknown — UP");
            let _ = writeln!(out, "  note:        the daemon does not report its version; this command is v{own}");
        }
        Some(ver) => {
            let _ = writeln!(out, "Haldir v{ver} — UP");
            if ver != own {
                let _ = writeln!(out, "  warning:     this command is v{own}; after an update the daemon runs the old version until systemctl restart haldir");
            }
        }
    }
    let _ = writeln!(out, "  mode:        {} (shadow={})", s.mode, s.shadow_mode);
    let _ = writeln!(out, "  admin:       {}", s.admin_url);
    let _ = writeln!(out, "  landlock:    {}", if s.landlock_enforced { "ENFORCED" } else { "inactive" });
    let bans = active_bans_label(s.active_bans, s.active_bans_source);
    let _ = writeln!(out, "  active_bans: {bans}  canaries_active: {}", s.canaries_active);
    let _ = writeln!(
        out,
        "  outbox:      pending={} dead_letter={}",
        s.outbox_pending, s.outbox_dead_letter
    );
    let _ = writeln!(
        out,
        "  telemetry:   xdp_drops={} h3_reqs={} ws_upgrades={} llm_calls={}",
        s.xdp_drop_total, s.http3_requests, s.websocket_upgrades, s.llm_calls_total
    );
    out
}
