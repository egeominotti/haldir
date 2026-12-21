use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use haldir_core::HaldirConfig;
use haldir_storage::SqliteStore;
use serde::Serialize;

use crate::doctor_cmd::resolve_config_candidate;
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
    pub version: String,
    pub mode: String,
    pub shadow_mode: bool,
    pub admin_url: String,
    pub landlock_enforced: bool,
    pub active_bans: usize,
    pub canaries_active: u64,
    pub outbox_pending: u64,
    pub outbox_dead_letter: u64,
    pub llm_calls_total: u64,
    pub xdp_drop_total: u64,
    pub http3_requests: u64,
    pub websocket_upgrades: u64,
}

/// Structured output emitted by `haldir reload`.
#[derive(Debug, Clone, Serialize)]
pub struct ReloadCmdOutput {
    pub status: &'static str,
    pub config_path: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub daemon_healthy: bool,
}

/// Queries live daemon health/metrics and SQLite WAL counts for a concise one-shot status view.
pub async fn run_status(explicit_config: Option<&Path>) -> Result<StatusOutput, CliError> {
    let cfg_path = resolve_config_candidate(explicit_config).ok_or_else(|| {
        CliError::Config("no haldir.toml found (pass --config <path>)".to_owned())
    })?;
    let raw = fs::read_to_string(&cfg_path).map_err(|err| CliError::io(&cfg_path, err))?;
    let cfg = HaldirConfig::from_toml(&raw).map_err(|err| CliError::Config(err.to_string()))?;

    let admin_base = format!("http://{}", normalize_connect_host(&cfg.http.admin_listen_addr));
    let health = http_get(&format!("{admin_base}/healthz"), "application/json", &[], PROBE_TIMEOUT).await;
    let online = health.is_ok_and(|r| (200..300).contains(&r.status));
    let metrics = match http_get(&format!("{admin_base}/metrics"), "text/plain", &[], PROBE_TIMEOUT).await {
        Ok(r) if (200..300).contains(&r.status) => parse_prometheus_metrics(&r.body),
        _ => Default::default(),
    };
    let active_bans = list_bans_cmd(&cfg_path, &cfg).await.map_or(0, |b| b.count);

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
        version: format!("haldir {}", env!("CARGO_PKG_VERSION")),
        mode: cfg.mode.as_str().to_owned(),
        shadow_mode: cfg.shadow_mode,
        admin_url: admin_base,
        landlock_enforced: metrics.landlock_enforced.is_some_and(|v| v > 0.0),
        active_bans,
        canaries_active: counts.canaries_active,
        outbox_pending: counts.outbox_pending,
        outbox_dead_letter: counts.outbox_dead_letter,
        llm_calls_total: counts.llm_calls,
        xdp_drop_total: metrics.xdp_drop_v4.saturating_add(metrics.xdp_drop_v6),
        http3_requests: metrics.http3_requests,
        websocket_upgrades: metrics.websocket_upgrades,
    })
}

/// Formats `haldir status` output for terminal display.
pub fn format_status_output(s: &StatusOutput) -> String {
    let mut out = String::new();
    let ver = s.version.strip_prefix("haldir ").unwrap_or(&s.version);
    let _ = writeln!(out, "Haldir v{ver} — {}", if s.online { "UP" } else { "OFFLINE" });
    let _ = writeln!(out, "  mode:        {} (shadow={})", s.mode, s.shadow_mode);
    let _ = writeln!(out, "  admin:       {}", s.admin_url);
    let _ = writeln!(out, "  landlock:    {}", if s.landlock_enforced { "ENFORCED" } else { "inactive" });
    let _ = writeln!(out, "  active_bans: {}  canaries_active: {}", s.active_bans, s.canaries_active);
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

/// Pre-validates `haldir.toml` and sends zero-downtime `SIGHUP` to the running Haldir daemon.
pub async fn run_reload_cmd(
    explicit_config: Option<&Path>,
    explicit_pid: Option<u32>,
) -> Result<ReloadCmdOutput, CliError> {
    let cfg_path = resolve_config_candidate(explicit_config).ok_or_else(|| {
        CliError::Config("no haldir.toml found (pass --config <path>)".to_owned())
    })?;
    let raw = fs::read_to_string(&cfg_path).map_err(|err| CliError::io(&cfg_path, err))?;
    let cfg = HaldirConfig::from_toml(&raw).map_err(|err| CliError::Config(err.to_string()))?;

    let (method, pid) = send_sighup_to_daemon(explicit_pid)?;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let health_url = format!(
        "http://{}/healthz",
        normalize_connect_host(&cfg.http.admin_listen_addr)
    );
    let daemon_healthy = http_get(&health_url, "application/json", &[], PROBE_TIMEOUT)
        .await
        .is_ok_and(|r| (200..300).contains(&r.status));

    Ok(ReloadCmdOutput {
        status: "reloaded",
        config_path: cfg_path.display().to_string(),
        method,
        pid,
        daemon_healthy,
    })
}

/// Formats `haldir reload` output for terminal display.
pub fn format_reload_output(out: &ReloadCmdOutput) -> String {
    let pid_part = out.pid.map_or_else(String::new, |p| format!(" pid={p}"));
    format!(
        "reloaded {} via {}{} (daemon_healthy={})\n",
        out.config_path, out.method, pid_part, out.daemon_healthy
    )
}

fn send_sighup_to_daemon(explicit_pid: Option<u32>) -> Result<(String, Option<u32>), CliError> {
    #[cfg(unix)]
    {
        if let Some(pid) = explicit_pid {
            send_kill_hup(pid)?;
            return Ok(("kill -HUP".to_owned(), Some(pid)));
        }
        #[cfg(target_os = "linux")]
        if let Ok(out) = Command::new("systemctl")
            .args(["show", "-p", "MainPID", "--value", "haldir.service"])
            .output()
            && out.status.success()
        {
            let pid_str = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if let Ok(pid) = pid_str.parse::<u32>()
                && pid > 1
            {
                let reload = Command::new("systemctl")
                    .args(["reload", "haldir.service"])
                    .status()
                    .map_err(|err| CliError::io("systemctl", err))?;
                if reload.success() {
                    return Ok(("systemctl reload haldir.service".to_owned(), Some(pid)));
                }
            }
        }
        if let Ok(out) = Command::new("pgrep").args(["-f", "haldir run"]).output()
            && out.status.success()
        {
            let my_pid = std::process::id();
            let pids: Vec<u32> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| l.trim().parse::<u32>().ok())
                .filter(|&p| p != my_pid)
                .collect();
            if let Some(&pid) = pids.first() {
                send_kill_hup(pid)?;
                return Ok(("kill -HUP".to_owned(), Some(pid)));
            }
        }
        Err(CliError::Config(
            "could not locate a running Haldir daemon; pass `--pid <PID>` explicitly".to_owned(),
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = explicit_pid;
        Err(CliError::Config("SIGHUP hot-reload requires a Unix platform".to_owned()))
    }
}

#[cfg(unix)]
fn send_kill_hup(pid: u32) -> Result<(), CliError> {
    let status = Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .map_err(|err| CliError::io("kill", err))?;
    if !status.success() {
        return Err(CliError::Config(format!(
            "failed to send SIGHUP to PID {pid} (check permissions or PID)"
        )));
    }
    Ok(())
}
