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

use super::apply::apply_poll;
use super::client::now_unix_ms;
use super::discovery::DiscoveredConfig;
use super::input::KeyOutcome;
use super::export::export_snapshot_json;
use super::health::Database;
use super::poller::{Finished, Worker};
use super::state::TuiState;
use super::toast::ToastKind;
use super::ui::render_root;
use super::visits;
use super::write_frame;

pub(crate) const UI_TICK: Duration = Duration::from_millis(40);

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
/// The flag tells whether there was any, that is, whether the screen may have to change.
pub(crate) fn drain_key_events(state: &mut TuiState) -> (KeyOutcome, bool) {
    let (mut outcome, mut any) = (KeyOutcome::Continue, false);
    while let Ok(true) = event::poll(Duration::ZERO) {
        any = true;
        let next = match event::read() {
            Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => state.handle_key(key),
            Ok(Event::Mouse(mouse)) => state.handle_mouse(mouse, now_unix_ms()),
            Ok(_) => KeyOutcome::Continue,
            Err(_) => break,
        };
        match next {
            KeyOutcome::Quit
            | KeyOutcome::ReadStory(_)
            | KeyOutcome::ConfirmUnban(_)
            | KeyOutcome::ConfirmRequeue => return (next, true),
            KeyOutcome::ReplayDemo => outcome = KeyOutcome::ReplayDemo,
            KeyOutcome::ExportSnapshot => outcome = KeyOutcome::ExportSnapshot,
            KeyOutcome::Refresh if outcome == KeyOutcome::Continue => {
                outcome = KeyOutcome::Refresh;
            }
            _ => {}
        }
    }
    (outcome, any)
}

/// Runs the interactive screens until quit or shutdown signal.
pub(crate) async fn run_live_tui(
    cfg: DiscoveredConfig,
    store: Option<SqliteStore>,
    interval: Duration,
    database: Database,
    startup_notes: Vec<String>,
) -> Result<(), CliError> {
    let mut state = TuiState::new_live(cfg.metrics_url.clone(), cfg.mode_label.clone(), now_unix_ms());
    (state.connecting, state.color) = (true, use_colors());
    (state.database, state.watching_only) = (database, cfg.watching_only());
    state.startup_notes = startup_notes;
    state.check_addr = cfg.check_listen_addr.clone();
    state.sqlite_label = cfg.sqlite_path.as_ref().map(|p| p.display().to_string());
    state.config_source = cfg.config_source.as_ref().map(|p| p.display().to_string());

    let visits_dir = visits::default_dir();
    state.since.last_ms = visits_dir.as_ref().and_then(|dir| visits::last_visit(dir, &cfg.metrics_url));

    let mut guard = TerminalGuard::enter()?;
    let mut worker = Worker::new(cfg, store);
    let result = live_loop(&mut guard, &mut state, &mut worker, interval).await;
    drop(guard);
    for outcome in worker.close().await {
        let _ = write_frame(&format!("{outcome}\n"));
    }
    // Only what was on screen counts as seen: not a visit without the list, and not what came later.
    if let (Some(dir), Some(_)) = (&visits_dir, &state.attackers)
        && let Err(err) = visits::save_visit(dir, &state.source_label, state.last_updated_ms)
    {
        let _ = write_frame(&format!("The time of this visit was not saved in {}: {err}\n", dir.display()));
    }
    result
}

async fn live_loop(
    guard: &mut TerminalGuard,
    state: &mut TuiState,
    worker: &mut Worker,
    interval: Duration,
) -> Result<(), CliError> {
    // One listener for the whole session: a signal is kept even while a frame is being drawn.
    let mut shutdown = std::pin::pin!(wait_for_shutdown_signal());
    worker.poll();
    let mut last_poll = Instant::now();
    // Paused screens change only when the operator asks for it.
    let mut refresh_wanted = false;
    let (mut story_outdated, mut ended_asked) = (false, false);
    guard.draw(state)?;

    loop {
        let finished = tokio::select! {
            () = &mut shutdown => return Ok(()),
            done = worker.finished() => Some(done),
            () = tokio::time::sleep(UI_TICK) => None,
        };
        let mut dirty = state.tick(now_unix_ms());
        match finished {
            Some(Finished::Poll(result)) if !state.paused || refresh_wanted => {
                refresh_wanted = false;
                story_outdated |= apply_poll(state, *result);
                if let (Some(last), Some(_), false) = (state.since.last_ms, &state.attackers, ended_asked) {
                    ended_asked = true;
                    worker.count_ended_bans(last, state.since.opened_ms);
                }
                // Clicks are resolved against the last frame, so draw before reading any.
                guard.draw(state)?;
            }
            Some(Finished::Poll(_)) => {}
            Some(Finished::Action(outcome)) => {
                state.report_outcome(outcome);
                refresh_wanted = true;
                dirty = true;
            }
            Some(Finished::Story(subject, told)) => {
                state.apply_story(&subject, told);
                dirty = true;
            }
            Some(Finished::EndedBans(ended)) => {
                state.since.ended = Some(ended);
                dirty = true;
            }
            None => {}
        }

        let (outcome, any_input) = drain_key_events(state);
        dirty |= any_input;
        match outcome {
            KeyOutcome::Quit => return Ok(()),
            KeyOutcome::ExportSnapshot => handle_export_snapshot(state),
            KeyOutcome::ConfirmUnban(target) => {
                state.set_toast(ToastKind::Info, format!("Lifting the ban on {target}..."));
                worker.unban(target);
            }
            KeyOutcome::ConfirmRequeue => {
                state.set_toast(ToastKind::Info, "Sending again...");
                worker.requeue_dead_letters();
            }
            KeyOutcome::Refresh => {
                refresh_wanted = true;
                worker.poll();
                last_poll = Instant::now();
            }
            KeyOutcome::ReadStory(subject) => {
                story_outdated = false;
                worker.read_story(subject);
            }
            KeyOutcome::Continue | KeyOutcome::ReplayDemo => {}
        }
        if story_outdated && !worker.is_reading() {
            story_outdated = false;
            if let Some(subject) = state.open_subject() {
                worker.read_story(subject);
            }
        }
        if !state.paused && !worker.is_polling() && last_poll.elapsed() >= interval {
            worker.poll();
            last_poll = Instant::now();
        }
        if dirty {
            guard.draw(state)?;
        }
    }
}

/// `NO_COLOR` counts only if it is not empty (https://no-color.org).
pub(crate) fn use_colors() -> bool {
    std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
}

pub(crate) fn handle_export_snapshot(state: &mut TuiState) {
    let dir = std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir());
    let outcome = export_snapshot_json(state, &dir)
        .map(|path| format!("Saved {}", path.display()))
        .map_err(|err| format!("Export failed: {err}"));
    state.report_outcome(outcome);
}
