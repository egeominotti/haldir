use std::collections::{HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::error::CliError;
use crate::runtime_wiring::wait_for_shutdown_signal;

use super::client::http_get;
pub(crate) use super::demo_rig::{DemoRig, extract_hidden_audit_trap, extract_href_paths};
use super::discovery::read_store_view;
use super::plain::{RenderOptions, parse_prometheus_metrics, render_dashboard, should_use_color};
use super::state::{DashboardState, MazeProgress, MetricsSnapshot};
use super::write_frame;

pub(crate) const DEFAULT_DEMO_STEPS: usize = 90;
pub(crate) const DEMO_AGENT_IP: &str = "198.51.100.77";
pub(crate) const DEMO_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration options for the self-contained zero-LLM live maze demo.
#[derive(Debug, Clone, Copy)]
pub struct DemoOptions {
    pub steps: usize,
    pub interval_ms: u64,
    pub once: bool,
}

/// Exact telemetry captured from a real in-process `haldir top --demo` execution.
#[derive(Debug, Clone)]
pub struct DemoReport {
    pub requests_in: usize,
    pub remaining_fake_links: usize,
    pub llm_calls: u64,
    pub upstream_hits: u64,
    pub hidden_comment: String,
    pub entry_trap_path: String,
    pub last_node_path: String,
}

/// Launches a real loopback upstream + `HaldirHttpServer` (`Inline`, zero LLM),
/// triggers the hidden HTML comment trap, and renders plain/ANSI frames.
pub async fn run_demo(opts: DemoOptions) -> Result<DemoReport, CliError> {
    let target_steps = if opts.steps == 0 { DEFAULT_DEMO_STEPS } else { opts.steps };
    let use_color = should_use_color();
    let clear_screen = !opts.once && use_color;
    let rig = DemoRig::start().await?;
    let result = execute_plain_crawl(&rig, target_steps, opts, use_color, clear_screen).await;
    rig.shutdown().await;
    result
}

async fn execute_plain_crawl(
    rig: &DemoRig,
    target_steps: usize,
    opts: DemoOptions,
    use_color: bool,
    clear_screen: bool,
) -> Result<DemoReport, CliError> {
    let hdr = [("X-Forwarded-For", DEMO_AGENT_IP)];
    let mut shutdown = std::pin::pin!(wait_for_shutdown_signal());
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
    let delay = if opts.once {
        Duration::ZERO
    } else {
        Duration::from_millis(opts.interval_ms.min(150))
    };

    for step in 1..=target_steps {
        let Some(path) = frontier.pop_front() else { break };
        let resp =
            http_get(&format!("http://{}{path}", rig.http_addr), "text/html", &hdr, DEMO_TIMEOUT)
                .await?;
        if resp.status != 200 {
            return Err(CliError::Sim(format!("maze hop '{path}' returned HTTP {}", resp.status)));
        }
        requests_in = requests_in.saturating_add(1);
        last_node_path = path;
        for link in extract_href_paths(&resp.body) {
            if seen.insert(link.clone()) {
                frontier.push_back(link);
            }
        }
        if !opts.once && (use_color || step == 1 || step % 10 == 0 || step == target_steps) {
            let maze = build_maze(
                step,
                target_steps,
                frontier.len(),
                rig.upstream_hits.load(Ordering::Relaxed),
                &hidden_comment,
                &entry_trap_path,
                &last_node_path,
            );
            render_demo_frame(rig, maze, requests_in, use_color, clear_screen).await;
        }
        if !delay.is_zero() && step < target_steps {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                () = &mut shutdown => break,
            }
        }
    }

    let remaining_fake_links = frontier.len();
    let hits = rig.upstream_hits.load(Ordering::Relaxed);
    let final_maze = build_maze(
        requests_in,
        target_steps,
        remaining_fake_links,
        hits,
        &hidden_comment,
        &entry_trap_path,
        &last_node_path,
    );
    render_demo_frame(rig, final_maze, requests_in, use_color, false).await;
    let _ = write_frame(&format_demo_summary(&hidden_comment, requests_in, remaining_fake_links, hits));
    Ok(DemoReport {
        requests_in,
        remaining_fake_links,
        llm_calls: 0,
        upstream_hits: hits,
        hidden_comment,
        entry_trap_path,
        last_node_path,
    })
}

pub(crate) fn format_demo_summary(
    comment: &str,
    requests_in: usize,
    remaining: usize,
    hits: u64,
) -> String {
    format!(
        "hidden comment: {comment}\ndemo summary: requests_in={requests_in} remaining_fake_links={remaining} llm_calls=0 upstream_hits={hits}\n"
    )
}

pub(crate) fn build_maze(
    step: usize,
    total_steps: usize,
    remaining_fake_links: usize,
    upstream_hits: u64,
    comment: &str,
    entry: &str,
    last: &str,
) -> MazeProgress {
    MazeProgress {
        step,
        total_steps,
        remaining_fake_links,
        llm_calls: 0,
        upstream_hits,
        bait_comment: Some(comment.to_owned()),
        entry_trap_path: Some(entry.to_owned()),
        last_node_path: Some(last.to_owned()),
    }
}

async fn render_demo_frame(
    rig: &DemoRig,
    maze: MazeProgress,
    requests_in: usize,
    use_color: bool,
    clear_screen: bool,
) {
    let metrics_url = format!("http://{}/metrics", rig.admin_addr);
    let mut metrics = match http_get(&metrics_url, "text/plain", &[], Duration::from_secs(1)).await {
        Ok(resp) if resp.status == 200 => parse_prometheus_metrics(&resp.body),
        _ => MetricsSnapshot::default(),
    };
    metrics.check_tarpit = metrics.check_tarpit.max(requests_in as u64);
    let view = read_store_view(&rig.store).await;
    let store_snap = view.ok().map(|v| v.summary);
    let events = store_snap.as_ref().map(|s| s.recent_events.clone()).unwrap_or_default();
    let state = DashboardState {
        title: "HALDIR TOP :: ZERO-LLM MAZE DEMO".to_owned(),
        online: true,
        mode_label: "demo/zero-LLM".to_owned(),
        source_label: metrics_url,
        error_note: None,
        metrics,
        store: store_snap,
        maze: Some(maze),
        events,
    };
    let _ = write_frame(&render_dashboard(&state, RenderOptions { use_color, clear_screen }));
}
