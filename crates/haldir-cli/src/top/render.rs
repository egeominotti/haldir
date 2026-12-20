use std::fmt::Write as _;
use std::io::IsTerminal;

use haldir_storage::StoreCounts;

const BOX_INNER_WIDTH: usize = 76;
const BAR_WIDTH: usize = 12;

/// Parsed Prometheus counters and gauges exposed by Haldir's `/metrics` endpoint.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MetricsSnapshot {
    pub runtime_up: Option<f64>,
    pub rehydrated_enforcements: u64,
    pub check_allow: u64,
    pub check_tarpit: u64,
    pub check_block: u64,
    pub inline_fail_open: u64,
    pub inline_shed: u64,
    pub tarpit_shed: u64,
    pub vlm_trap_trips: u64,
    pub mcp_bait_trips: u64,
    pub ingest_canary_trips: u64,
    pub ingest_auth_failed: u64,
    pub persist_dropped: u64,
    pub ssh_tarpit_sessions: u64,
    pub ssh_tarpit_shed: u64,
    pub http_connections_shed: u64,
    pub proxy_v2_rejected: u64,
    pub tls_handshake_errors: u64,
}

/// Optional snapshot queried from Haldir's SQLite WAL database.
#[derive(Debug, Clone, Default)]
pub struct StoreSnapshot {
    pub counts: StoreCounts,
    pub active_enforcements: usize,
    pub recent_events: Vec<String>,
}

/// Progress telemetry for the self-contained deterministic zero-LLM maze demo.
#[derive(Debug, Clone, Default)]
pub struct MazeProgress {
    pub step: usize,
    pub total_steps: usize,
    pub remaining_fake_links: usize,
    pub llm_calls: u64,
    pub upstream_hits: u64,
    pub bait_comment: Option<String>,
    pub entry_trap_path: Option<String>,
    pub last_node_path: Option<String>,
}

/// Complete view model rendered by [`render_dashboard`].
#[derive(Debug, Clone)]
pub struct DashboardState {
    pub title: String,
    pub online: bool,
    pub mode_label: String,
    pub source_label: String,
    pub error_note: Option<String>,
    pub metrics: MetricsSnapshot,
    pub store: Option<StoreSnapshot>,
    pub maze: Option<MazeProgress>,
    pub events: Vec<String>,
}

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

/// Parses Prometheus exposition text into a [`MetricsSnapshot`].
pub fn parse_prometheus_metrics(text: &str) -> MetricsSnapshot {
    let mut s = MetricsSnapshot::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, labels, value)) = parse_sample_line(line) else {
            continue;
        };
        if !value.is_finite() || value < 0.0 {
            continue;
        }
        let n = f64_to_u64_sat(value);
        let add = |slot: &mut u64| *slot = slot.saturating_add(n);
        match name {
            "haldir_runtime_up" => s.runtime_up = Some(value),
            "haldir_rehydrated_enforcements_total" => add(&mut s.rehydrated_enforcements),
            "haldir_check_decisions_total" => match extract_label(labels, "decision") {
                Some("allow") => add(&mut s.check_allow),
                Some("tarpit") => add(&mut s.check_tarpit),
                Some("block") => add(&mut s.check_block),
                _ => {}
            },
            "haldir_inline_fail_open_total" => add(&mut s.inline_fail_open),
            "haldir_inline_shed_total" => add(&mut s.inline_shed),
            "haldir_tarpit_shed_total" => add(&mut s.tarpit_shed),
            "haldir_vlm_trap_trips_total" => add(&mut s.vlm_trap_trips),
            "haldir_mcp_bait_trips_total" => add(&mut s.mcp_bait_trips),
            "haldir_ingest_canary_trips_total" => add(&mut s.ingest_canary_trips),
            "haldir_ingest_auth_failed_total" => add(&mut s.ingest_auth_failed),
            "haldir_persist_dropped_total" => add(&mut s.persist_dropped),
            "haldir_ssh_tarpit_sessions_total" => add(&mut s.ssh_tarpit_sessions),
            "haldir_ssh_tarpit_shed_total" => add(&mut s.ssh_tarpit_shed),
            "haldir_http_connections_shed_total" => add(&mut s.http_connections_shed),
            "haldir_proxy_v2_rejected_total" => add(&mut s.proxy_v2_rejected),
            "haldir_http_tls_handshake_errors_total" => add(&mut s.tls_handshake_errors),
            _ => {}
        }
    }
    s
}

/// Renders the Haldir live telemetry dashboard as a clean box-drawn ANSI or plain-text frame.
pub fn render_dashboard(state: &DashboardState, opts: RenderOptions) -> String {
    let mut out = String::with_capacity(1400);
    if opts.clear_screen {
        out.push_str("\x1b[2J\x1b[H");
    }
    let (cyan, green, red, yellow, reset) = if opts.use_color {
        ("\x1b[36m", "\x1b[32m", "\x1b[31m", "\x1b[33m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };
    let border = "═".repeat(BOX_INNER_WIDTH);
    let _ = writeln!(out, "{cyan}╔{border}╗{reset}");
    push_box_line(&mut out, &format!("[>] {}", state.title), cyan, reset);
    let _ = writeln!(out, "{cyan}╠{border}╣{reset}");

    let status_word = if state.online { "UP" } else { "OFFLINE" };
    let status_color = if state.online { green } else { red };
    let status_line = format!(
        "STATUS: {status_word}  |  MODE: {}  |  SOURCE: {}",
        state.mode_label, state.source_label
    );
    push_box_line(&mut out, &status_line, status_color, reset);
    if let Some(err) = state.error_note.as_deref() {
        push_box_line(&mut out, &format!("NOTE: {err}"), yellow, reset);
    }

    let m = &state.metrics;
    let _ = writeln!(out, "{cyan}╠{border}╣{reset}");
    let rows = [
        format!("DECISIONS   allow={}  tarpit={}  block={}  rehydrated={}", m.check_allow, m.check_tarpit, m.check_block, m.rehydrated_enforcements),
        format!("TRAPS HIT   mcp={}  vlm={}  ingest={}  ssh_tarpit={}", m.mcp_bait_trips, m.vlm_trap_trips, m.ingest_canary_trips, m.ssh_tarpit_sessions),
        format!("BACKPRESS   fail_open={}  tarpit_shed={}  inline_shed={}  persist_drop={}", m.inline_fail_open, m.tarpit_shed, m.inline_shed, m.persist_dropped),
    ];
    for row in &rows {
        push_box_line(&mut out, row, "", "");
    }
    if let Some(store) = &state.store {
        let c = store.counts;
        let _ = writeln!(out, "{cyan}╠{border}╣{reset}");
        push_box_line(&mut out, &format!("SQLITE WAL  canaries={}/{}  trips={}  active_bans={}  audits={}", c.canaries_active, c.canaries_total, c.canary_trips, store.active_enforcements, c.audit_events), "", "");
        push_box_line(&mut out, &format!("OUTBOX      pending={}  delivered={}  dead_letter={}", c.outbox_pending, c.outbox_delivered, c.outbox_dead_letter), "", "");
    }

    if let Some(maze) = &state.maze {
        let _ = writeln!(out, "{cyan}╠{border}╣{reset}");
        let bar = render_bar(maze.step, maze.total_steps);
        let maze_line = format!(
            "MAZE [{bar}] step {}/{} | unexplored fake links: {}",
            maze.step, maze.total_steps, maze.remaining_fake_links
        );
        let cost_line = format!(
            "ZERO-LLM    LLM calls: {}  |  upstream hits: {}",
            maze.llm_calls, maze.upstream_hits
        );
        push_box_line(&mut out, &maze_line, green, reset);
        push_box_line(&mut out, &cost_line, "", "");
        if let Some(path) = maze.entry_trap_path.as_deref() {
            push_box_line(&mut out, &format!("ENTRY TRAP  {path}"), yellow, reset);
        }
        if let Some(path) = maze.last_node_path.as_deref() {
            push_box_line(&mut out, &format!("LAST HOP    {path}"), "", "");
        }
    }

    let _ = writeln!(out, "{cyan}╠{border}╣{reset}");
    push_box_line(&mut out, "RECENT EVENTS", cyan, reset);
    if state.events.is_empty() {
        push_box_line(&mut out, "  (waiting for telemetry events...)", "", "");
    } else {
        for ev in state.events.iter().take(6) {
            push_box_line(&mut out, &format!("  - {ev}"), "", "");
        }
    }
    let _ = writeln!(out, "{cyan}╚{border}╝{reset}");
    out
}

fn push_box_line(out: &mut String, text: &str, color: &str, reset: &str) {
    let max_text = BOX_INNER_WIDTH.saturating_sub(2);
    let trimmed = truncate_chars(text, max_text);
    let pad = max_text.saturating_sub(trimmed.chars().count());
    let _ = writeln!(out, "║ {color}{trimmed}{reset}{} ║", " ".repeat(pad));
}

fn render_bar(done: usize, total: usize) -> String {
    let filled = done.saturating_mul(BAR_WIDTH).checked_div(total).unwrap_or(0).min(BAR_WIDTH);
    format!("{}{}", "█".repeat(filled), "░".repeat(BAR_WIDTH.saturating_sub(filled)))
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    let clean: String = input
        .chars()
        .map(|ch| if matches!(ch, '\n' | '\r' | '\t') { ' ' } else { ch })
        .collect();
    if clean.chars().count() <= max_chars {
        return clean;
    }
    if max_chars <= 3 {
        return clean.chars().take(max_chars).collect();
    }
    let mut out: String = clean.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn parse_sample_line(line: &str) -> Option<(&str, &str, f64)> {
    let (name, labels, rest) = if let Some(open) = line.find('{') {
        let after = line.get(open.saturating_add(1)..)?;
        let close = find_closing_brace(after)?;
        let end = open.saturating_add(1).saturating_add(close);
        (
            line.get(..open)?.trim(),
            line.get(open.saturating_add(1)..end)?,
            line.get(end.saturating_add(1)..)?.trim_start(),
        )
    } else {
        let split = line.find(char::is_whitespace)?;
        (line.get(..split)?, "", line.get(split..)?.trim_start())
    };
    let value = rest.split_whitespace().next()?.parse::<f64>().ok()?;
    Some((name, labels, value))
}

fn find_closing_brace(input: &str) -> Option<usize> {
    let (mut in_quotes, mut escaped) = (false, false);
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
        } else if in_quotes && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && ch == '}' {
            return Some(idx);
        }
    }
    None
}

fn extract_label<'a>(labels: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=\"");
    let mut offset = 0usize;
    while let Some(rel) = labels.get(offset..)?.find(&prefix) {
        let idx = offset.saturating_add(rel);
        let boundary = idx == 0 || labels.as_bytes().get(idx - 1).is_some_and(|b| matches!(b, b',' | b' ' | b'\t'));
        if boundary {
            let rest = labels.get(idx.saturating_add(prefix.len())..)?;
            return rest.get(..rest.find('"')?);
        }
        offset = idx.saturating_add(prefix.len());
    }
    None
}

fn f64_to_u64_sat(val: f64) -> u64 {
    if !val.is_finite() || val <= 0.0 {
        0
    } else if val >= u64::MAX as f64 {
        u64::MAX
    } else {
        val.round() as u64
    }
}
