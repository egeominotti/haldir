use std::fs;
use std::path::{Path, PathBuf};

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Wrap};
use serde::Serialize;

use crate::error::CliError;

use super::modals::{centered_rect, modal_block, section_header};
use super::state::{BanRow, EventRow, MetricsSnapshot, TuiState};
use super::ui::{BRAND, FG, OK, SUBTLE, WARN};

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
pub(crate) fn render_help_modal(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let popup = centered_rect(area, 78, 24);
    state.hitboxes.modal_rect = Some(popup);
    frame.render_widget(Clear, popup);
    let block = modal_block("HELP — Haldir SOC Dashboard (Keyboard & Mouse)", BRAND);
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let parts = Layout::vertical([Constraint::Min(4), Constraint::Length(1)]).split(inner);
    let lines = vec![
        section_header("NAVIGATION & MOUSE CONTROLS"),
        help_line("1-4 / Tab / Click", "Switch Overview, Active Bans, Traps, or Live Maze"),
        help_line("↑↓ / jk / Wheel", "Move row cursor or scroll smoothly (PgUp/PgDn, g/G)"),
        help_line("Click / Dbl-Click", "Select row; double-click or right-click opens Inspector"),
        help_line("/  /  f  /  c", "Live search, cycle filter (All/Tarpit/Block/WAF/Shadow), clear"),
        help_line("Enter", "Open Forensic Kill-Chain Inspector for selected row"),
        help_line("u / x", "Unban selected IP live [y/N]; requeue dead-letter outbox"),
        help_line("e / Space / r", "Export JSON snapshot; pause/resume; refresh or replay"),
        help_line("? / Esc / q", "Toggle help; click outside or press Esc/q to close/quit"),
        Line::from(""),
        section_header("METRICS GUIDE"),
        help_line("DECISIONS", "Allow, Tarpit, Block, rehydrated, and live delta req/s"),
        help_line("TRAPS & TETRAGON", "Canaries, MCP, VLM, WAF, SIMD exploits, SSH, Tetragon gRPC"),
        help_line("ACTIVE BANS", "Live RAM BanTable (instant unban) or SQLite WAL fallback"),
        help_line("OUTBOX & XDP", "Atomic outbox queue + enforcer delivery & XDP sync stats"),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), parts[0]);
    let close_rect = Rect::new(parts[1].x, parts[1].y, 24.min(parts[1].width), 1);
    state.hitboxes.modal_secondary_btn = Some(close_rect);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            " [ Esc / Click: Close ] ",
            Style::default().fg(Color::Black).bg(SUBTLE).add_modifier(Modifier::BOLD),
        ))),
        parts[1],
    );
}

/// Renders the confirmation modal for destructive live SOC actions (`u` unban / `x` requeue).
pub(crate) fn render_confirm_modal(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let (title, prompt, yes_lbl) = if let Some(ip) = state.confirm_unban {
        (
            "CONFIRM LIVE UNBAN",
            format!("Immediately remove all active RAM + SQLite bans for {ip}?"),
            " [ y / Click: YES, UNBAN ] ",
        )
    } else if state.confirm_requeue {
        let dead = state.store.as_ref().map_or(0, |s| s.counts.outbox_dead_letter);
        (
            "CONFIRM DEAD-LETTER REQUEUE",
            format!("Requeue {dead} dead-letter outbox row(s) back to pending for retry?"),
            " [ y / Click: YES, REQUEUE ] ",
        )
    } else {
        return;
    };

    let popup = centered_rect(area, 68, 9);
    state.hitboxes.modal_rect = Some(popup);
    frame.render_widget(Clear, popup);
    let block = modal_block(title, WARN);
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let parts = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).split(inner);
    let body = vec![
        Line::from(Span::styled(prompt, Style::default().fg(FG).add_modifier(Modifier::BOLD))),
        Line::from(""),
        Line::from(Span::styled(
            "Applies live without restarting Haldir.",
            Style::default().fg(SUBTLE),
        )),
    ];
    frame.render_widget(Paragraph::new(body).wrap(Wrap { trim: true }), parts[0]);

    let yw = u16::try_from(yes_lbl.chars().count()).unwrap_or(26).min(parts[1].width);
    state.hitboxes.modal_primary_btn = Some(Rect::new(parts[1].x, parts[1].y, yw, 1));
    let cancel_lbl = " [ n / Esc: CANCEL ] ";
    let cx = parts[1].x.saturating_add(yw).saturating_add(2);
    let cw = u16::try_from(cancel_lbl.chars().count())
        .unwrap_or(21)
        .min(parts[1].x.saturating_add(parts[1].width).saturating_sub(cx));
    state.hitboxes.modal_secondary_btn = Some(Rect::new(cx, parts[1].y, cw, 1));
    let btns = Line::from(vec![
        Span::styled(yes_lbl, Style::default().fg(Color::Black).bg(OK).add_modifier(Modifier::BOLD)),
        Span::raw("  "),
        Span::styled(
            cancel_lbl,
            Style::default().fg(Color::Black).bg(SUBTLE).add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(Paragraph::new(btns), parts[1]);
}

fn help_line<'a>(key: &'a str, desc: &'a str) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("  {key:<18}"), Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
        Span::styled(desc, Style::default().fg(SUBTLE)),
    ])
}
