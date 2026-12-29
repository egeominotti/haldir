//! `haldir reload`: sends SIGHUP and reports what the daemon made of it.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use haldir_core::HaldirConfig;
use serde::Serialize;

use crate::config_lookup::load_located_config;
use crate::error::CliError;
use crate::top::MetricsSnapshot;
use crate::top::client::poll_metrics;
use crate::top::discovery::normalize_connect_host;

/// How long the daemon may take: it also brings the new allowlist into the firewall drivers.
const RELOAD_PATIENCE: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// A busy daemon may miss the first question, and without its counters from before the signal nobody can tell.
const FIRST_POLLS: usize = 3;

/// Structured output emitted by `haldir reload` when the daemon has applied the configuration.
#[derive(Debug, Clone, Serialize)]
pub struct ReloadCmdOutput {
    pub status: &'static str,
    pub config_path: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub daemon_healthy: bool,
    /// Changed settings that wait for a restart. An older daemon does not tell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restart_required: Option<u64>,
}

/// Pre-validates `haldir.toml`, sends zero-downtime `SIGHUP` to the running Haldir daemon and waits
/// for its answer. The daemon checks more than the syntax (keys, certificates, secrets), so only its
/// own reload counters tell whether the configuration is in force. Anything else is an error.
pub async fn run_reload_cmd(
    explicit_config: Option<&Path>,
    explicit_pid: Option<u32>,
) -> Result<ReloadCmdOutput, CliError> {
    let (cfg_path, cfg) = load_located_config(explicit_config)?;
    let metrics_url =
        format!("http://{}/metrics", normalize_connect_host(&cfg.http.admin_listen_addr));
    let metrics_are_on = cfg.http.enabled && cfg.observability.metrics_enabled;
    let (mut online, mut before, mut note) = poll_metrics(&metrics_url).await;
    for _ in 1..FIRST_POLLS {
        if online || !metrics_are_on {
            break;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
        (online, before, note) = poll_metrics(&metrics_url).await;
    }

    let (method, pid) = send_sighup_to_daemon(explicit_pid)?;
    let answer = if online { wait_for_answer(&metrics_url, &before).await } else { Answer::None(note) };
    match answer {
        Answer::Applied(now) => Ok(ReloadCmdOutput {
            status: "reloaded",
            config_path: cfg_path.display().to_string(),
            method,
            pid,
            daemon_healthy: true,
            restart_required: now.config_restart_required,
        }),
        Answer::Refused => Err(CliError::Reload(format!(
            "the daemon refused `{}` and keeps its old configuration; its log has the reason: journalctl -u haldir",
            cfg_path.display()
        ))),
        // Without metrics nobody can tell, and the unit of a daemon that is set up that way must not fail for it.
        Answer::None(_) if !metrics_are_on && called_by_systemd() => Ok(ReloadCmdOutput {
            status: "unknown",
            config_path: cfg_path.display().to_string(),
            method,
            pid,
            daemon_healthy: false,
            restart_required: None,
        }),
        Answer::None(reason) => Err(CliError::Reload(format!(
            "sent SIGHUP ({method}), but it is unknown whether the daemon applied `{}`: {}{}; see journalctl -u haldir",
            cfg_path.display(),
            reason.unwrap_or_else(|| format!("no result at {metrics_url} within {} s", RELOAD_PATIENCE.as_secs())),
            no_metrics_hint(&cfg)
        ))),
    }
}

/// systemd names the process to an `ExecReload=` command, and to nobody else.
fn called_by_systemd() -> bool { std::env::var_os("MAINPID").is_some() }

enum Answer {
    Applied(Box<MetricsSnapshot>),
    Refused,
    /// With the reason, when there is a better one than the time that has passed.
    None(Option<String>),
}

/// Waits until one of the reload counters has risen above `before`.
async fn wait_for_answer(metrics_url: &str, before: &MetricsSnapshot) -> Answer {
    let deadline = Instant::now() + RELOAD_PATIENCE;
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let (online, now, note) = poll_metrics(metrics_url).await;
        if online && now.config_reload_failures > before.config_reload_failures {
            return Answer::Refused;
        }
        if online && now.config_reloads > before.config_reloads {
            return Answer::Applied(Box::new(now));
        }
        if Instant::now() >= deadline {
            return Answer::None(note);
        }
    }
}

/// What the configuration itself says about a daemon that cannot be asked.
fn no_metrics_hint(cfg: &HaldirConfig) -> &'static str {
    if cfg.http.enabled && cfg.observability.metrics_enabled {
        ""
    } else {
        " (the result is read from /metrics, which needs http.enabled and observability.metrics_enabled)"
    }
}

/// Formats `haldir reload` output for terminal display.
pub fn format_reload_output(out: &ReloadCmdOutput) -> String {
    let pid_part = out.pid.map_or_else(String::new, |p| format!(" pid={p}"));
    let restart_part = match out.restart_required {
        None | Some(0) => String::new(),
        Some(n) => format!(
            "{n} changed setting(s) take effect after a restart only: systemctl restart haldir (journalctl -u haldir names them)\n"
        ),
    };
    if out.status == "unknown" {
        return format!("sent SIGHUP{pid_part}; without metrics only the log tells whether {} is in force\n", out.config_path);
    }
    format!(
        "reloaded {} via {}{} (daemon_healthy={})\n{restart_part}",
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
        // Anchored: SIGHUP would end a shell that only has `haldir run` somewhere in its arguments.
        if let Ok(out) = Command::new("pgrep").args(["-f", "^([^ ]*/)?haldir run"]).output()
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
