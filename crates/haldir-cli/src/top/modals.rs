use std::fs;
use std::path::{Path, PathBuf};

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap};
use serde::Serialize;

use crate::error::CliError;

use super::filters::InspectTarget;
use super::state::{BanRow, EventRow, MetricsSnapshot, TuiState};
use super::ui::{BRAND, CRIT, DEMO, FG, MUTED, OK, WARN, decision_color};

#[derive(Serialize)]
struct SnapshotExport<'a> {
    exported_at_ms: u64,
    mode: &'a str,
    online: bool,
    is_demo: bool,
    source: &'a str,
    filter: &'static str,
    search_query: &'a str,
    current_rps: f64,
    peak_rps: f64,
    metrics: &'a MetricsSnapshot,
    active_bans: Vec<&'a BanRow>,
    filtered_events: Vec<&'a EventRow>,
}

/// Writes a passive read-only JSON telemetry snapshot (`haldir-snapshot-<unix_ms>.json`).
pub fn export_snapshot_json(state: &TuiState, dir: &Path) -> Result<PathBuf, CliError> {
    let ts = state.last_updated_ms;
    let path = dir.join(format!("haldir-snapshot-{ts}.json"));
    let payload = SnapshotExport {
        exported_at_ms: ts,
        mode: state.mode_label.as_str(),
        online: state.online,
        is_demo: state.is_demo,
        source: state.source_label.as_str(),
        filter: state.filter.label(),
        search_query: state.search_query.as_str(),
        current_rps: state.current_rps,
        peak_rps: state.peak_rps,
        metrics: &state.metrics,
        active_bans: state.filtered_bans(),
        filtered_events: state.filtered_events(),
    };
    let json = serde_json::to_string_pretty(&payload)?;
    fs::write(&path, json.as_bytes()).map_err(|err| CliError::io(&path, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

/// Renders the centered double-bordered Help modal overlay (`?`).
pub(crate) fn render_help_modal(frame: &mut Frame<'_>, area: Rect) {
    let popup = centered_rect(area, 76, 22);
    frame.render_widget(Clear, popup);
    let block = modal_block(" HELP — Haldir SOC Dashboard ", BRAND);
    let lines = vec![
        section_header("NAVIGATION & SOC CONTROLS"),
        help_line("1 / 2 / 3 / 4", "Jump to Overview, Active Bans, Traps, or Live Maze"),
        help_line("Tab / Shift-Tab", "Cycle tabs forward or backward (also ←/→ or h/l)"),
        help_line("↑ / ↓ or j / k", "Move cursor row (PgUp/PgDn jump 10, g/G top/end)"),
        help_line("/", "Live case-insensitive search across events & bans"),
        help_line("f / c", "Cycle quick filter (All/Tarpit/Block/WAF/Shadow); c clears"),
        help_line("Enter", "Open Incident Inspector modal for selected event or ban"),
        help_line("e", "Export read-only JSON telemetry snapshot to current dir"),
        help_line("Space / r", "Pause/resume polling; r refreshes (live) or replays (demo)"),
        help_line("? / Esc / q", "Toggle help; Esc/q/Ctrl-C exits cleanly"),
        Line::from(""),
        section_header("METRICS GUIDE"),
        help_line("DECISIONS", "Allow, Tarpit, Block, rehydrated, and live delta req/s"),
        help_line("TRAPS HIT", "SQLite/HTML canaries, MCP, VLM SVG, WAF bridge, exploit, SSH"),
        help_line("ZERO-LLM MAZE", "Deterministic fake graph trapping AI bots at 0 LLM cost"),
        help_line("OUTBOX", "Atomic SQLite WAL queue: pending, delivered, dead-letter"),
        Line::from(""),
        Line::from(Span::styled(
            "Press ?, Esc, Enter, Space, or q to close",
            Style::default().fg(MUTED),
        )),
    ];
    frame.render_widget(Paragraph::new(lines).block(block).wrap(Wrap { trim: false }), popup);
}

/// Renders the centered double-bordered Incident Inspector modal (`Enter`).
pub(crate) fn render_detail_modal(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let popup = centered_rect(area, 78, 18);
    frame.render_widget(Clear, popup);
    let (title, accent, lines) = match state.selected_inspect_target() {
        Some(InspectTarget::Event(ev)) => {
            let dec_color = decision_color(&ev.decision);
            let shadow_text = if ev.shadow_mode { "YES (shadow / observe-only)" } else { "NO (enforced)" };
            let shadow_color = if ev.shadow_mode { WARN } else { OK };
            (
                " INCIDENT INSPECTOR — AUDIT EVENT ",
                dec_color,
                vec![
                    detail_line("Timestamp (UTC)", &ev.time, BRAND),
                    detail_line("Decision", &ev.decision, dec_color),
                    detail_line("Actor Class", &ev.actor_class, DEMO),
                    detail_line("Actor Key", &ev.actor, FG),
                    detail_line("Shadow Mode", shadow_text, shadow_color),
                    Line::from(""),
                    Line::from(Span::styled(
                        "REASON / URI / WAF RULE",
                        Style::default().fg(WARN).add_modifier(Modifier::BOLD),
                    )),
                    Line::from(Span::styled(ev.reason.as_str(), Style::default().fg(FG))),
                    Line::from(""),
                    close_hint_line(),
                ],
            )
        }
        Some(InspectTarget::Ban(ban)) => {
            let act_color = decision_color(&ban.action);
            (
                " INCIDENT INSPECTOR — ACTIVE ENFORCEMENT ",
                act_color,
                vec![
                    detail_line("Enforcement ID", &ban.id, BRAND),
                    detail_line("Action", &ban.action, act_color),
                    detail_line("Target", &ban.target, FG),
                    detail_line("Status / TTL", &ban.status, OK),
                    detail_line("Created (UTC)", &ban.created, Color::Gray),
                    Line::from(""),
                    close_hint_line(),
                ],
            )
        }
        None => (
            " INCIDENT INSPECTOR ",
            CRIT,
            vec![
                Line::from(Span::styled(
                    "No record is currently selected in the active view.",
                    Style::default().fg(MUTED),
                )),
                Line::from(""),
                close_hint_line(),
            ],
        ),
    };
    let block = modal_block(title, accent);
    frame.render_widget(Paragraph::new(lines).block(block).wrap(Wrap { trim: false }), popup);
}

fn modal_block(title: &str, border_color: Color) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(Color::Black))
        .title(Span::styled(title, Style::default().fg(border_color).add_modifier(Modifier::BOLD)))
}

fn section_header(title: &str) -> Line<'_> {
    Line::from(Span::styled(title, Style::default().fg(WARN).add_modifier(Modifier::BOLD)))
}

fn help_line<'a>(key: &'a str, desc: &'a str) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("  {key:<16}"), Style::default().fg(OK).add_modifier(Modifier::BOLD)),
        Span::styled(desc, Style::default().fg(FG)),
    ])
}

fn detail_line<'a>(label: &'a str, value: &'a str, color: Color) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("{label:<18} "), Style::default().fg(Color::Gray)),
        Span::styled(value, Style::default().fg(color).add_modifier(Modifier::BOLD)),
    ])
}

fn close_hint_line() -> Line<'static> {
    Line::from(Span::styled(
        "Press Enter, Esc, Space, or q to close",
        Style::default().fg(MUTED),
    ))
}

fn centered_rect(area: Rect, max_width: u16, max_height: u16) -> Rect {
    let w = max_width.min(area.width.saturating_sub(2)).max(16);
    let h = max_height.min(area.height.saturating_sub(2)).max(8);
    let x = area.x.saturating_add(area.width.saturating_sub(w) / 2);
    let y = area.y.saturating_add(area.height.saturating_sub(h) / 2);
    Rect::new(x, y, w, h)
}
