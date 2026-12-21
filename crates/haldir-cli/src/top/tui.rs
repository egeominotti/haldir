use std::io::{self, Stdout, Write};
use std::time::{Duration, Instant};

use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use haldir_storage::SqliteStore;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use crate::error::CliError;
use crate::runtime_wiring::wait_for_shutdown_signal;

use super::actions::{execute_live_unban, execute_requeue_dead_letters, poll_live_bans};
use super::client::{now_unix_ms, poll_metrics};
use super::discovery::{DiscoveredConfig, read_store_view};
use super::input::KeyOutcome;
use super::modals::export_snapshot_json;
use super::state::TuiState;
use super::ui::render_root;

const UI_TICK: Duration = Duration::from_millis(40);

/// RAII terminal guard guaranteeing raw mode and alternate screen are always restored on exit.
pub(crate) struct TerminalGuard {
    pub(crate) terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    pub(crate) fn enter() -> Result<Self, CliError> {
        enable_raw_mode().map_err(|e| CliError::Sim(format!("enable raw mode: {e}")))?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(
            stdout,
            EnterAlternateScreen,
            EnableMouseCapture,
            Clear(ClearType::All),
            MoveTo(0, 0),
            Hide
        ) {
            let _ = disable_raw_mode();
            return Err(CliError::Sim(format!("enter alternate screen: {err}")));
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(terminal) => Ok(Self { terminal }),
            Err(err) => {
                let mut out = io::stdout();
                let _ = execute!(out, DisableMouseCapture, Show, LeaveAlternateScreen);
                let _ = disable_raw_mode();
                Err(CliError::Sim(format!("init ratatui terminal: {err}")))
            }
        }
    }

    pub(crate) fn draw(&mut self, state: &mut TuiState) -> Result<(), CliError> {
        self.terminal
            .draw(|frame| render_root(frame, state))
            .map_err(|e| CliError::Sim(format!("render frame: {e}")))?;
        Ok(())
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(
            self.terminal.backend_mut(),
            DisableMouseCapture,
            Show,
            LeaveAlternateScreen
        );
        let _ = disable_raw_mode();
        let _ = self.terminal.show_cursor();
        let _ = self.terminal.backend_mut().flush();
    }
}

/// Drains all immediately queued keyboard and mouse events without blocking the async runtime.
pub(crate) fn drain_key_events(state: &mut TuiState) -> KeyOutcome {
    let mut outcome = KeyOutcome::Continue;
    while let Ok(true) = event::poll(Duration::ZERO) {
        let next = match event::read() {
            Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => state.handle_key(key),
            Ok(Event::Mouse(mouse)) => state.handle_mouse(mouse, now_unix_ms()),
            Ok(_) => KeyOutcome::Continue,
            Err(_) => break,
        };
        match next {
            KeyOutcome::Quit => return KeyOutcome::Quit,
            KeyOutcome::ConfirmUnban(ip) => return KeyOutcome::ConfirmUnban(ip),
            KeyOutcome::ConfirmRequeue => return KeyOutcome::ConfirmRequeue,
            KeyOutcome::ReplayDemo => outcome = KeyOutcome::ReplayDemo,
            KeyOutcome::ExportSnapshot => outcome = KeyOutcome::ExportSnapshot,
            KeyOutcome::Refresh if outcome == KeyOutcome::Continue => {
                outcome = KeyOutcome::Refresh;
            }
            _ => {}
        }
    }
    outcome
}

/// Runs the interactive live-polling `ratatui` dashboard until quit or shutdown signal.
pub(crate) async fn run_live_tui(
    cfg: DiscoveredConfig,
    store: Option<SqliteStore>,
    interval: Duration,
) -> Result<(), CliError> {
    let interval_ms = u64::try_from(interval.as_millis()).unwrap_or(1000);
    let mut state = TuiState::new_live(
        cfg.metrics_url.clone(),
        cfg.mode_label.clone(),
        interval_ms,
        now_unix_ms(),
    );
    state.check_addr = cfg.check_listen_addr.clone();
    state.sqlite_label = cfg.sqlite_path.as_ref().map(|p| p.display().to_string());
    state.config_source = cfg.config_source.as_ref().map(|p| p.display().to_string());

    let mut guard = TerminalGuard::enter()?;
    refresh_live_state(&mut state, &cfg, store.as_ref()).await;
    let mut last_poll = Instant::now();
    guard.draw(&mut state)?;

    loop {
        tokio::select! {
            () = tokio::time::sleep(UI_TICK) => {}
            () = wait_for_shutdown_signal() => break,
        }
        let action = drain_key_events(&mut state);
        if action == KeyOutcome::Quit {
            break;
        }
        let mut force_refresh = action == KeyOutcome::Refresh;
        match action {
            KeyOutcome::ExportSnapshot => handle_export_snapshot(&mut state),
            KeyOutcome::ConfirmUnban(ip) => {
                let msg = match execute_live_unban(&cfg, store.as_ref(), ip).await {
                    Ok(ok) | Err(ok) => ok,
                };
                state.set_toast(msg, now_unix_ms());
                force_refresh = true;
            }
            KeyOutcome::ConfirmRequeue => {
                let msg = match execute_requeue_dead_letters(store.as_ref()).await {
                    Ok(ok) | Err(ok) => ok,
                };
                state.set_toast(msg, now_unix_ms());
                force_refresh = true;
            }
            _ => {}
        }
        state.prune_toast(now_unix_ms());
        let due = !state.paused && last_poll.elapsed() >= interval;
        if force_refresh || due {
            refresh_live_state(&mut state, &cfg, store.as_ref()).await;
            last_poll = Instant::now();
        }
        guard.draw(&mut state)?;
    }

    drop(guard);
    if let Some(handle) = store {
        let _ = handle.close_async().await;
    }
    Ok(())
}

pub(crate) fn handle_export_snapshot(state: &mut TuiState) {
    let dir = std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir());
    let now_ms = now_unix_ms();
    state.last_updated_ms = now_ms;
    match export_snapshot_json(state, &dir) {
        Ok(path) => {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("snapshot.json");
            state.set_toast(format!("Saved {name}"), now_ms);
        }
        Err(err) => {
            state.set_toast(format!("Export failed: {err}"), now_ms);
        }
    }
}

async fn refresh_live_state(
    state: &mut TuiState,
    cfg: &DiscoveredConfig,
    store: Option<&SqliteStore>,
) {
    let (online, metrics, error_note) = poll_metrics(&cfg.metrics_url).await;
    state.online = online;
    if online {
        state.metrics = metrics;
    }
    state.error_note = error_note;
    let now_ms = now_unix_ms();
    state.last_updated_ms = now_ms;
    if online {
        if let Some(live_bans) = poll_live_bans(&cfg.admin_base_url(), now_ms).await {
            state.bans_live_ram = true;
            state.bans = live_bans;
        } else {
            state.bans_live_ram = false;
        }
    } else {
        state.bans_live_ram = false;
    }
    let view = match store {
        Some(handle) => read_store_view(handle).await,
        None => None,
    };
    state.apply_store_view(view);
    if online {
        state.record_live_sample(now_ms);
    } else {
        state.current_rps = 0.0;
        state.prev_activity = None;
        state.prev_sample_ms = None;
        state.push_sparkline(0);
    }
}
