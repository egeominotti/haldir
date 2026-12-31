pub mod actions;
mod apply;
pub mod attackers;
pub mod bans;
mod bans_view;
pub mod client;
mod cursor;
pub mod demo;
mod demo_rig;
mod demo_tui;
pub mod discovery;
mod export;
mod footer;
pub mod health;
mod help;
mod home;
pub mod input;
pub(crate) mod live_bans;
mod look;
mod metrics_parse;
pub mod model;
pub mod mouse;
pub mod plain;
mod poller;
#[cfg(test)]
mod poller_tests;
mod sanitize;
pub mod state;
pub mod story;
mod story_view;
pub mod teller;
pub mod timefmt;
mod toast;
mod totals;
mod trend;
mod tui;
pub mod ui;
mod unban;
pub mod visits;
pub mod window;
pub mod wording;
mod wording_kernel;

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use haldir_storage::SqliteStore;

use crate::error::CliError;
use crate::runtime_wiring::wait_for_shutdown_signal;

pub use actions::{UnbanTarget, extract_ip_from_target};
pub use demo::{DemoOptions, DemoReport, run_demo};
pub use discovery::{DiscoveredConfig, discover_config, read_store_view};
pub use export::export_snapshot_json;
pub use input::KeyOutcome;
pub use mouse::{FooterAction, UiHitboxes};
pub use plain::{RenderOptions, parse_prometheus_metrics, render_dashboard, should_use_color};
pub use state::{
    BanRow, DashboardState, MazeProgress, MetricsSnapshot, OpenStory, Question, StoreSnapshot,
    StoreView, TuiState, View,
};
pub use toast::{Toast, ToastKind};
pub use ui::render_root;

use client::poll_metrics;
use demo_tui::run_demo_tui;
use health::Database;
use tui::run_live_tui;

/// Configuration options for the `haldir top` subcommand.
#[derive(Debug, Clone)]
pub struct TopOptions {
    pub config_path: Option<PathBuf>,
    pub metrics_url: Option<String>,
    pub sqlite_path: Option<PathBuf>,
    pub interval_ms: u64,
    pub once: bool,
    pub demo: bool,
    pub demo_steps: usize,
}

/// Runs `haldir top` in interactive `ratatui` TUI mode, `--once` snapshot mode, or `--demo` mode.
pub async fn run_top(opts: TopOptions) -> Result<(), CliError> {
    let interactive = is_interactive_tty(opts.once);
    if opts.demo {
        let demo_opts = DemoOptions {
            steps: opts.demo_steps,
            interval_ms: opts.interval_ms,
            once: opts.once,
        };
        if interactive {
            let _ = run_demo_tui(demo_opts).await?;
        } else {
            let _ = run_demo(demo_opts).await?;
        }
        return Ok(());
    }

    let cfg = discover_config(
        opts.config_path.as_deref(),
        opts.metrics_url.as_deref(),
        opts.sqlite_path.as_deref(),
    );
    if let (None, Some(path)) = (&opts.config_path, &cfg.config_source) {
        crate::config_lookup::announce(path);
    }
    let mut notes = Vec::new();
    if let Some(problem) = &cfg.problem {
        if opts.config_path.is_some() {
            return Err(CliError::Config(problem.clone()));
        }
        notes.push(format!("{problem}; using default addresses"));
    }
    let mut database = Database::Unknown;
    let store = match cfg.sqlite_path.as_deref() {
        Some(path) => match SqliteStore::open_existing(path) {
            Ok(store) => {
                database = Database::Open;
                Some(store)
            }
            Err(err) if opts.sqlite_path.is_some() => {
                return Err(CliError::Config(format!("cannot open {}: {err}", path.display())));
            }
            Err(err) => {
                if interactive {
                    database = Database::NotOpened(format!("{}: {err}", path.display()));
                } else {
                    notes.push(format!("Database {} not opened: {err}", path.display()));
                }
                None
            }
        },
        None => None,
    };
    let interval = Duration::from_millis(opts.interval_ms.max(100));
    if interactive {
        run_live_tui(cfg, store, interval, database, notes).await
    } else {
        run_plain(&cfg, store, interval, opts.once, &notes).await
    }
}

/// Prints one frame (`--once`) or one frame per interval when stdout is not a terminal.
async fn run_plain(
    cfg: &DiscoveredConfig,
    store: Option<SqliteStore>,
    interval: Duration,
    once: bool,
    notes: &[String],
) -> Result<(), CliError> {
    let use_color = should_use_color();
    let clear_screen = !once && use_color;
    let mut shutdown = std::pin::pin!(wait_for_shutdown_signal());
    let mut offline = None;
    loop {
        let (online, metrics, error_note) = poll_metrics(&cfg.metrics_url).await;
        let mut notes = notes.to_vec();
        let store_snap = match &store {
            Some(handle) => match read_store_view(handle).await {
                Ok(view) => {
                    notes.extend(view.summary.note());
                    Some(view.summary)
                }
                Err(err) => {
                    notes.push(format!("Database not readable: {err}"));
                    None
                }
            },
            None => None,
        };
        if !online {
            offline = Some(error_note.clone().unwrap_or_default());
        }
        notes.extend(error_note);
        let events = store_snap.as_ref().map(|s| s.recent_events.clone()).unwrap_or_default();
        let mode_label = reconcile_mode_label(&cfg.mode_label, online, metrics.shadow_mode);
        let state = DashboardState {
            title: "HALDIR TOP :: LIVE PERIMETER TELEMETRY".to_owned(),
            online,
            mode_label,
            source_label: cfg.metrics_url.clone(),
            error_note: (!notes.is_empty()).then(|| notes.join("\n")),
            metrics,
            store: store_snap,
            maze: None,
            events,
        };
        match write_frame(&render_dashboard(&state, RenderOptions { use_color, clear_screen })) {
            Ok(()) => {}
            // The reader has gone (`haldir top | head`), and this error is the only sign of it.
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => break,
            Err(err) => return Err(CliError::io("stdout", err)),
        }
        if once {
            break;
        }
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            () = &mut shutdown => break,
        }
    }

    if let Some(handle) = store {
        let _ = handle.close_async().await;
    }
    match offline {
        // Scripts and health checks look at the exit code, not at the frame.
        Some(reason) if once => Err(CliError::DaemonOffline { url: cfg.metrics_url.clone(), reason }),
        _ => Ok(()),
    }
}

fn reconcile_mode_label(config_mode_label: &str, online: bool, live_shadow: Option<bool>) -> String {
    if !online {
        return config_mode_label.to_owned();
    }
    let Some(shadow) = live_shadow else {
        return config_mode_label.to_owned();
    };
    let base = config_mode_label.strip_suffix(discovery::SHADOW_LABEL).unwrap_or(config_mode_label);
    if shadow {
        format!("{base}{}", discovery::SHADOW_LABEL)
    } else {
        base.to_owned()
    }
}

fn is_interactive_tty(once: bool) -> bool {
    !once
        && std::io::stdout().is_terminal()
        && std::io::stdin().is_terminal()
        && std::env::var("TERM").ok().as_deref() != Some("dumb")
}

pub(crate) fn write_frame(frame: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(frame.as_bytes()).and_then(|()| out.flush())
}
