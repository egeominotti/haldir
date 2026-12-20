pub mod actions;
pub mod client;
pub mod demo;
mod demo_rig;
mod demo_tui;
pub mod discovery;
pub mod filters;
pub mod input;
mod metrics_parse;
pub mod modals;
mod modals_confirm;
pub mod model;
pub mod mouse;
pub mod plain;
pub mod state;
mod tab_bans;
mod tab_maze;
mod tabs_detail;
mod tabs_primary;
mod tui;
pub mod ui;

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use haldir_storage::SqliteStore;

use crate::error::CliError;
use crate::runtime_wiring::wait_for_shutdown_signal;

pub use actions::extract_ip_from_target;
pub use demo::{DemoOptions, DemoReport, run_demo};
pub use discovery::{DiscoveredConfig, discover_config, read_store_view};
pub use filters::EventFilter;
pub use input::KeyOutcome;
pub use modals::export_snapshot_json;
pub use mouse::{FooterAction, UiHitboxes};
pub use plain::{RenderOptions, parse_prometheus_metrics, render_dashboard, should_use_color};
pub use state::{
    ActiveTab, BanRow, DashboardState, EventRow, MazeProgress, MetricsSnapshot, StoreSnapshot,
    StoreView, TuiState,
};
pub use ui::render_root;

use client::poll_metrics;
use demo_tui::run_demo_tui;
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
    let store = match cfg.sqlite_path.as_deref() {
        Some(path) if path.exists() => {
            if opts.sqlite_path.is_some() {
                Some(SqliteStore::open(path)?)
            } else {
                SqliteStore::open(path).ok()
            }
        }
        _ => None,
    };
    let interval = Duration::from_millis(opts.interval_ms.max(100));

    if interactive {
        return run_live_tui(cfg, store, interval).await;
    }

    let use_color = should_use_color();
    let clear_screen = !opts.once && use_color;
    loop {
        let (online, metrics, error_note) = poll_metrics(&cfg.metrics_url).await;
        let view = match &store {
            Some(handle) => read_store_view(handle).await,
            None => None,
        };
        let store_snap = view.map(|v| v.summary);
        let events = store_snap.as_ref().map(|s| s.recent_events.clone()).unwrap_or_default();
        let state = DashboardState {
            title: "HALDIR TOP :: LIVE PERIMETER TELEMETRY".to_owned(),
            online,
            mode_label: cfg.mode_label.clone(),
            source_label: cfg.metrics_url.clone(),
            error_note,
            metrics,
            store: store_snap,
            maze: None,
            events,
        };
        write_frame(&render_dashboard(&state, RenderOptions { use_color, clear_screen }));
        if opts.once {
            break;
        }
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            () = wait_for_shutdown_signal() => break,
        }
    }

    if let Some(handle) = store {
        let _ = handle.close_async().await;
    }
    Ok(())
}

fn is_interactive_tty(once: bool) -> bool {
    !once
        && std::io::stdout().is_terminal()
        && std::io::stdin().is_terminal()
        && std::env::var("TERM").ok().as_deref() != Some("dumb")
}

pub(crate) fn write_frame(frame: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(frame.as_bytes());
    let _ = out.flush();
}
