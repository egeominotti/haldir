use std::collections::{HashSet, VecDeque};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::error::CliError;
use crate::runtime_wiring::wait_for_shutdown_signal;

use super::client::{http_get, now_unix_ms, poll_metrics};
use super::demo::{
    DEFAULT_DEMO_STEPS, DEMO_AGENT_IP, DEMO_TIMEOUT, DemoOptions, DemoReport, DemoRig, build_maze,
    extract_hidden_audit_trap, extract_href_paths, format_demo_summary,
};
use super::discovery::read_store_view;
use super::input::KeyOutcome;
use super::state::TuiState;
use super::tui::{TerminalGuard, UI_TICK, drain_key_events, handle_export_snapshot};
use super::write_frame;

const DEFAULT_DEMO_HOP_MS: u64 = 35;

/// The one shutdown listener of the session, shared by its loops so no signal is missed.
type Shutdown = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Launches the interactive `ratatui` demo on `[4] Live Maze`, animates the real
/// 90-hop crawl, and holds for inspection/replay until the user exits cleanly.
pub(crate) async fn run_demo_tui(opts: DemoOptions) -> Result<DemoReport, CliError> {
    let target_steps = if opts.steps == 0 { DEFAULT_DEMO_STEPS } else { opts.steps };
    let hop_ms = if opts.interval_ms == 1000 {
        DEFAULT_DEMO_HOP_MS
    } else {
        opts.interval_ms.clamp(10, 250)
    };
    let mut guard = TerminalGuard::enter()?;
    let mut shutdown: Shutdown = Box::pin(wait_for_shutdown_signal());
    let report = loop {
        let rig = tokio::select! {
            biased;
            () = shutdown.as_mut() => return Err(CliError::Sim("demo interrupted".to_owned())),
            rig = DemoRig::start() => rig?,
        };
        let metrics_url = format!("http://{}/metrics", rig.admin_addr);
        let mut state = TuiState::new_demo(metrics_url.clone(), hop_ms, now_unix_ms());
        state.sqlite_label = Some("in-memory temp WAL".to_owned());

        let (report, quit_now, replay_now) =
            run_single_session(&mut guard, &rig, &mut state, &mut shutdown, target_steps, hop_ms)
                .await?;
        rig.shutdown().await;

        if quit_now || !replay_now {
            break report;
        }
    };

    drop(guard);
    if !report.hidden_comment.is_empty() {
        let _ = write_frame(&format_demo_summary(
            &report.hidden_comment,
            report.requests_in,
            report.remaining_fake_links,
            report.upstream_hits,
        ));
    }
    Ok(report)
}

async fn run_single_session(
    guard: &mut TerminalGuard,
    rig: &DemoRig,
    state: &mut TuiState,
    shutdown: &mut Shutdown,
    target_steps: usize,
    hop_ms: u64,
) -> Result<(DemoReport, bool, bool), CliError> {
    let hdr = [("X-Forwarded-For", DEMO_AGENT_IP)];
    let metrics_url = state.source_label.clone();
    let docs =
        http_get(&format!("http://{}/docs", rig.http_addr), "text/html", &hdr, DEMO_TIMEOUT).await?;
    if docs.status != 200 {
        return Err(CliError::Sim(format!("demo GET /docs returned HTTP {}", docs.status)));
    }
    let (hidden_comment, entry_trap_path) = extract_hidden_audit_trap(&docs.body)
        .ok_or_else(|| CliError::Sim("hidden HTML canary comment missing from /docs".to_owned()))?;

    let mut frontier = VecDeque::from([entry_trap_path.clone()]);
    let mut seen = HashSet::from([entry_trap_path.clone()]);
    let (mut requests_in, mut last_node_path) = (0usize, entry_trap_path.clone());
    let mut quit_now = false;
    let delay = Duration::from_millis(hop_ms);

    state.demo_html_trap_hits = 1;
    state.maze = Some(build_maze(
        0,
        target_steps,
        frontier.len(),
        rig.upstream_hits.load(Ordering::Relaxed),
        &hidden_comment,
        &entry_trap_path,
        &last_node_path,
    ));
    guard.draw(state)?;

    while requests_in < target_steps {
        let ticked = state.tick(now_unix_ms());
        let (outcome, any_input) = drain_key_events(state);
        match outcome {
            KeyOutcome::Quit => {
                quit_now = true;
                break;
            }
            KeyOutcome::ExportSnapshot => handle_export_snapshot(state),
            _ => {}
        }
        if state.paused {
            if ticked || any_input {
                guard.draw(state)?;
            }
            tokio::select! {
                () = tokio::time::sleep(UI_TICK) => {}
                () = shutdown.as_mut() => { quit_now = true; break; }
            }
            continue;
        }
        let Some(path) = frontier.pop_front() else { break };
        let resp = http_get(&format!("http://{}{path}", rig.http_addr), "text/html", &hdr, DEMO_TIMEOUT).await?;
        if resp.status != 200 {
            return Err(CliError::Sim(format!("maze hop '{path}' returned HTTP {}", resp.status)));
        }
        requests_in = requests_in.saturating_add(1);
        let mut added = 0usize;
        for link in extract_href_paths(&resp.body) {
            if seen.insert(link.clone()) {
                frontier.push_back(link);
                added = added.saturating_add(1);
            }
        }
        last_node_path = path.clone();
        state.demo_tarpit_hits = requests_in as u64;
        state.last_updated_ms = now_unix_ms();
        state.push_hop(format!("#{requests_in:02} {path}  (+{added} links, queue={})", frontier.len()));
        state.push_sparkline(frontier.len() as u64);
        state.maze = Some(build_maze(
            requests_in,
            target_steps,
            frontier.len(),
            rig.upstream_hits.load(Ordering::Relaxed),
            &hidden_comment,
            &entry_trap_path,
            &last_node_path,
        ));
        if requests_in == 1 || requests_in % 5 == 0 || requests_in == target_steps {
            refresh_demo_telemetry(state, rig, &metrics_url).await;
        }
        guard.draw(state)?;

        if requests_in < target_steps {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                () = shutdown.as_mut() => { quit_now = true; break; }
            }
        }
    }

    refresh_demo_telemetry(state, rig, &metrics_url).await;
    state.demo_done = true;
    state.paused = false;
    state.hop_scroll = state.demo_hop_log.len().saturating_sub(1);
    let report = DemoReport {
        requests_in,
        remaining_fake_links: frontier.len(),
        llm_calls: 0,
        upstream_hits: rig.upstream_hits.load(Ordering::Relaxed),
        hidden_comment,
        entry_trap_path,
        last_node_path,
    };
    if quit_now {
        return Ok((report, true, false));
    }

    guard.draw(state)?;
    let mut replay_now = false;
    loop {
        tokio::select! {
            () = tokio::time::sleep(UI_TICK) => {}
            () = shutdown.as_mut() => { quit_now = true; break; }
        }
        let ticked = state.tick(now_unix_ms());
        let (outcome, any_input) = drain_key_events(state);
        match outcome {
            KeyOutcome::Quit => {
                quit_now = true;
                break;
            }
            KeyOutcome::ReplayDemo => {
                replay_now = true;
                break;
            }
            KeyOutcome::ExportSnapshot => handle_export_snapshot(state),
            _ => {}
        }
        if ticked || any_input {
            guard.draw(state)?;
        }
    }
    Ok((report, quit_now, replay_now))
}

async fn refresh_demo_telemetry(state: &mut TuiState, rig: &DemoRig, metrics_url: &str) {
    let (online, metrics, _) = poll_metrics(metrics_url).await;
    if online {
        state.metrics = metrics;
    }
    let view = read_store_view(&rig.store).await;
    state.apply_store_view(view.ok());
}
