use std::fmt::Write as _;
use std::io::IsTerminal;

use super::state::{DashboardState, MetricsSnapshot};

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
            "haldir_waf_bridge_alerts_total" => {
                add(&mut s.waf_bridge_alerts);
                match extract_label(labels, "source") {
                    Some("coraza") => add(&mut s.waf_coraza),
                    Some("modsecurity") => add(&mut s.waf_modsecurity),
                    Some("cloudflare") => add(&mut s.waf_cloudflare),
                    _ => add(&mut s.waf_other),
                }
                match extract_label(labels, "action") {
                    Some("tarpit") => add(&mut s.waf_action_tarpit),
                    Some("drop") => add(&mut s.waf_action_drop),
                    _ => {}
                }
            }
            "haldir_exploit_traps_total" => add(&mut s.exploit_traps),
            "haldir_ingest_canary_trips_total" => add(&mut s.ingest_canary_trips),
            "haldir_ingest_auth_failed_total" => add(&mut s.ingest_auth_failed),
            "haldir_persist_dropped_total" => add(&mut s.persist_dropped),
            "haldir_ssh_tarpit_sessions_total" => add(&mut s.ssh_tarpit_sessions),
            "haldir_ssh_tarpit_shed_total" => add(&mut s.ssh_tarpit_shed),
            "haldir_ssh_connections_shed_total" => add(&mut s.ssh_connections_shed),
            "haldir_ssh_sessions_shed_total" => add(&mut s.ssh_sessions_shed),
            "haldir_ssh_proxy_v2_rejected_total" => add(&mut s.ssh_proxy_v2_rejected),
            "haldir_ssh_sanitizer_blocked_total" => add(&mut s.ssh_sanitizer_blocked),
            "haldir_http_connections_shed_total" => add(&mut s.http_connections_shed),
            "haldir_proxy_v2_rejected_total" => add(&mut s.proxy_v2_rejected),
            "haldir_http_tls_handshake_errors_total" => add(&mut s.tls_handshake_errors),
            _ => {}
        }
    }
    s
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
    if let Some(err) = state.error_note.as_deref() {
        push_box_line(&mut out, &format!("NOTE: {err}"), yellow, white, reset);
    }

    let m = &state.metrics;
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
            "BACKPRESS   fail_open={}  tarpit_shed={}  inline_shed={}  persist_drop={}",
            m.inline_fail_open, m.tarpit_shed, m.inline_shed, m.persist_dropped
        ),
    ];
    for row in &rows {
        push_box_line(&mut out, row, "", white, reset);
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
        let boundary = idx == 0
            || labels.as_bytes().get(idx - 1).is_some_and(|b| matches!(b, b',' | b' ' | b'\t'));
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
