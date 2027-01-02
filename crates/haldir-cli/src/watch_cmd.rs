//! Zero-proxy-edit real-time access-log watcher (`haldir watch`) for Caddy, Nginx, Apache, and Traefik.

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, ValueEnum};
use haldir_core::{HaldirConfig, WatchLogFormat, parse_access_log_line};
use haldir_storage::SqliteStore;
use serde::Serialize;
use tracing::info;

use crate::config_lookup::load_located_config;
use crate::error::CliError;
use crate::ops_cmd::resolve_sqlite_path_for_config;
use crate::watch_detect::WatchDetector;
use crate::watch_tail::TailCursor;

/// Supported access-log formats on the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum WatchFormatArg {
    #[default]
    Auto,
    CaddyJson,
    NginxCombined,
}

impl From<WatchFormatArg> for WatchLogFormat {
    fn from(arg: WatchFormatArg) -> Self {
        match arg {
            WatchFormatArg::Auto => Self::Auto,
            WatchFormatArg::CaddyJson => Self::CaddyJson,
            WatchFormatArg::NginxCombined => Self::NginxCombined,
        }
    }
}

/// CLI arguments for `haldir watch`.
#[derive(Debug, Clone, Args)]
pub struct WatchArgs {
    /// Path to haldir.toml (default: `./haldir.toml`, then `/etc/haldir/haldir.toml`).
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Access-log file path to tail (repeatable for multiple vhosts/proxies).
    #[arg(long = "log", required = true)]
    pub logs: Vec<PathBuf>,
    /// Access-log parser format (`auto` detects Caddy JSON vs Nginx/Apache Combined).
    #[arg(long, value_enum, default_value_t = WatchFormatArg::Auto)]
    pub format: WatchFormatArg,
    /// Read from byte 0 instead of seeking to EOF on startup.
    #[arg(long, default_value_t = false)]
    pub from_start: bool,
    /// Drain currently available log lines once and exit (ideal for CI/batch replay).
    #[arg(long, default_value_t = false)]
    pub once: bool,
    /// Polling interval in milliseconds when tailing continuously.
    #[arg(long, default_value_t = 250)]
    pub poll_ms: u64,
    /// Emit machine-readable JSON summary on exit.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// Summary counters returned by [`run_watch`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct WatchSummary {
    pub lines_read: u64,
    pub lines_parsed: u64,
    pub threats_detected: u64,
    pub bans_enqueued: u64,
    pub shadow_audits: u64,
    pub allowlisted_skipped: u64,
}

/// Runs the zero-proxy-edit access-log watcher until `--once` completes or `Ctrl-C`/`SIGTERM` fires.
pub async fn run_watch(args: WatchArgs) -> Result<WatchSummary, CliError> {
    let (config_path, cfg) = load_located_config(args.config.as_deref())?;
    run_watch_with_config(&config_path, &cfg, &args).await
}

/// Runs `haldir watch` using an already loaded `(config_path, cfg)` (also callable directly in tests).
pub async fn run_watch_with_config(
    config_path: &Path,
    cfg: &HaldirConfig,
    args: &WatchArgs,
) -> Result<WatchSummary, CliError> {
    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| CliError::io(parent, e))?;
    }
    let store = SqliteStore::open(&db_path)?;
    let mut engine = WatchDetector::new(config_path, cfg);

    let from_start = args.from_start || args.once;
    let mut cursors: Vec<TailCursor> = args
        .logs
        .iter()
        .cloned()
        .map(|p| TailCursor::open(p, from_start))
        .collect();
    let fmt: WatchLogFormat = args.format.into();
    let mut summary = WatchSummary::default();
    let mut buf = Vec::new();

    for c in &cursors {
        info!(log = %c.path().display(), format = ?args.format, once = args.once, "haldir watch attached");
    }

    let poll = Duration::from_millis(args.poll_ms.clamp(25, 10_000));
    loop {
        buf.clear();
        for cursor in &mut cursors {
            cursor.poll_lines(&mut buf);
        }
        for line in &buf {
            summary.lines_read = summary.lines_read.saturating_add(1);
            let Some(parsed) = parse_access_log_line(line, fmt) else {
                continue;
            };
            summary.lines_parsed = summary.lines_parsed.saturating_add(1);
            engine.evaluate_entry(&store, cfg, &parsed, &mut summary)?;
        }
        if args.once {
            break;
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(poll) => {}
        }
    }

    store.close()?;
    Ok(summary)
}
