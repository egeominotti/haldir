use std::fmt::Write as _;
use std::io::IsTerminal;

pub use super::metrics_parse::parse_prometheus_metrics;
use super::sanitize::clean_text;
use super::state::DashboardState;

const BOX_INNER_WIDTH: usize = 76;
const BAR_WIDTH: usize = 12;

/// Terminal rendering flags respecting `NO_COLOR` and non-TTY streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderOptions {
    pub use_color: bool,
    pub clear_screen: bool,
}

/// Returns `true` when stdout is an interactive color-capable terminal and `NO_COLOR` is unset.
pub fn should_use_color() -> bool {
    std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").ok().as_deref() != Some("dumb")
        && std::io::stdout().is_terminal()
}

/// Renders the Haldir telemetry snapshot as a box-drawn ANSI or plain-text frame.
pub fn render_dashboard(state: &DashboardState, opts: RenderOptions) -> String {
    let mut out = String::with_capacity(1600);
    if opts.clear_screen {
        out.push_str("\x1b[2J\x1b[H");
    }
    let (white, green, red, yellow, reset) = if opts.use_color {
        ("\x1b[1;37m", "\x1b[32m", "\x1b[31m", "\x1b[33m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };
    let border = "═".repeat(BOX_INNER_WIDTH);
    let _ = writeln!(out, "{white}╔{border}╗{reset}");
    push_box_line(&mut out, &format!("[>] {}", state.title), white, white, reset);
    let _ = writeln!(out, "{white}╠{border}╣{reset}");

    let status_word = if state.online { "UP" } else { "OFFLINE" };
    let status_color = if state.online { green } else { red };
    let status_line =
        format!("STATUS: {status_word}  |  MODE: {}  |  SOURCE: {}", state.mode_label, state.source_label);
    push_box_line(&mut out, &status_line, status_color, white, reset);
    if !state.online {
        let hint = "HINT: start with 'haldir run --config haldir.toml' or 'haldir top --demo'";
        push_box_line(&mut out, hint, yellow, white, reset);
    }
    for note in state.error_note.iter().flat_map(|notes| notes.lines()) {
        let text: Vec<char> = format!("NOTE: {note}").chars().collect();
        for part in text.chunks(BOX_INNER_WIDTH.saturating_sub(2)) {
            push_box_line(&mut out, &part.iter().collect::<String>(), yellow, white, reset);
        }
    }

    let m = &state.metrics;
    let campaigns = state.store.as_ref().map_or(0, |s| s.coordinated_campaigns.len());
    let landlock = if m.landlock_enforced.is_some_and(|v| v > 0.0) { "ENFORCED" } else { "host-only" };
    let _ = writeln!(out, "{white}╠{border}╣{reset}");
    let rows = [
        format!(
            "DECISIONS   allow={}  tarpit={}  block={}  rehydrated={}",
            m.check_allow, m.check_tarpit, m.check_block, m.rehydrated_enforcements
        ),
        format!(
            "TRAPS HIT   mcp={}  vlm={}  waf={}  exploit={}  ingest={}  ssh={}",
            m.mcp_bait_trips, m.vlm_trap_trips, m.waf_bridge_alerts, m.exploit_traps, m.ingest_canary_trips, m.ssh_tarpit_sessions
        ),
        format!(
            "DECEPTION   z_waf={} dlp={} api={} decoy_tcp={} (r={} m={} e={} p={}) ssh_lat={}",
            m.waf_detections, m.response_dlp_blocks, m.internal_api_decoys, m.decoy_service_events, m.decoy_redis, m.decoy_mysql, m.decoy_elastic, m.decoy_postgres, m.ssh_lateral_movement
        ),
        format!(
            "KERNEL/ENF  tetragon_ev={}  tet_trips={}  enforcer_ok={}  err={}",
            m.tetragon_events, m.tetragon_trips, m.enforcer_ok, m.enforcer_err
        ),
        format!(
            "PROTO/XDP   h3={}  ws={}  llm_h={}  llm_s={}  xdp_drop={}",
            m.http3_requests, m.websocket_upgrades, m.llm_calls_http, m.llm_calls_ssh, m.xdp_drop_v4.saturating_add(m.xdp_drop_v6)
        ),
        format!(
            "SANDBOX/KC  landlock={landlock}  campaigns={campaigns}"
        ),
        format!(
            "BACKPRESS   fail_open={}  tarpit_shed={}  inline_shed={}  persist_drop={}",
            m.inline_fail_open, m.tarpit_shed, m.inline_shed, m.persist_dropped
        ),
    ];
    for row in &rows {
        push_box_line(&mut out, row, "", white, reset);
    }
    if m.sentinel_connected.is_some()
        || m.sentinel_events_sent > 0
        || m.sentinel_events_dropped > 0
        || m.sentinel_verdicts > 0
        || m.sentinel_verdict_rejected > 0
    {
        let up = if m.sentinel_connected.is_some_and(|v| v > 0.0) { "UP" } else { "DOWN" };
        let line = format!(
            "SENTINEL    {up}  sent={}  drop={}  verdicts={}  rej={}",
            m.sentinel_events_sent, m.sentinel_events_dropped, m.sentinel_verdicts, m.sentinel_verdict_rejected
        );
        push_box_line(&mut out, &line, "", white, reset);
    }
    if let Some(store) = &state.store {
        let c = store.counts;
        let _ = writeln!(out, "{white}╠{border}╣{reset}");
        let wal = format!(
            "SQLITE WAL  canaries={}/{}  trips={}  active_bans={}  audits={}",
            c.canaries_active, c.canaries_total, c.canary_trips, store.active_enforcements, c.audit_events
        );
        let outbox = format!(
            "OUTBOX      pending={}  delivered={}  dead_letter={}",
            c.outbox_pending, c.outbox_delivered, c.outbox_dead_letter
        );
        push_box_line(&mut out, &wal, "", white, reset);
        push_box_line(&mut out, &outbox, "", white, reset);
    }
    if let Some(maze) = &state.maze {
        let _ = writeln!(out, "{white}╠{border}╣{reset}");
        let bar = render_bar(maze.step, maze.total_steps);
        let progress = format!(
            "MAZE [{bar}] step {}/{} | unexplored fake links: {}",
            maze.step, maze.total_steps, maze.remaining_fake_links
        );
        let cost = format!("ZERO-LLM    LLM calls: {}  |  upstream hits: {}", maze.llm_calls, maze.upstream_hits);
        push_box_line(&mut out, &progress, green, white, reset);
        push_box_line(&mut out, &cost, "", white, reset);
        if let Some(path) = maze.entry_trap_path.as_deref() {
            push_box_line(&mut out, &format!("ENTRY TRAP  {path}"), yellow, white, reset);
        }
        if let Some(path) = maze.last_node_path.as_deref() {
            push_box_line(&mut out, &format!("LAST HOP    {path}"), "", white, reset);
        }
    }

    let _ = writeln!(out, "{white}╠{border}╣{reset}");
    push_box_line(&mut out, "RECENT EVENTS", white, white, reset);
    if state.events.is_empty() {
        push_box_line(&mut out, "  (waiting for telemetry events...)", "", white, reset);
    } else {
        for ev in state.events.iter().take(6) {
            push_box_line(&mut out, &format!("  - {ev}"), "", white, reset);
        }
    }
    let _ = writeln!(out, "{white}╚{border}╝{reset}");
    out
}

fn push_box_line(out: &mut String, text: &str, color: &str, border: &str, reset: &str) {
    let max_text = BOX_INNER_WIDTH.saturating_sub(2);
    let trimmed = truncate_chars(text, max_text);
    let pad = max_text.saturating_sub(trimmed.chars().count());
    let b_reset = if border.is_empty() { "" } else { reset };
    let t_reset = if color.is_empty() { "" } else { reset };
    let _ = writeln!(out, "{border}║{b_reset} {color}{trimmed}{t_reset}{} {border}║{b_reset}", " ".repeat(pad));
}

fn render_bar(done: usize, total: usize) -> String {
    let filled = done.saturating_mul(BAR_WIDTH).checked_div(total).unwrap_or(0).min(BAR_WIDTH);
    format!("{}{}", "█".repeat(filled), "░".repeat(BAR_WIDTH.saturating_sub(filled)))
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    let clean = clean_text(input);
    if clean.chars().count() <= max_chars {
        return clean.into_owned();
    }
    if max_chars <= 3 {
        return clean.chars().take(max_chars).collect();
    }
    let mut out: String = clean.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}
