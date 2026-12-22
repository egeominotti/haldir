use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use haldir_storage::StoreCounts;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Wrap};
use serde::Serialize;

use crate::error::CliError;

use super::modals::{centered_rect, modal_block, section_header};
use super::state::{BanRow, EventRow, MetricsSnapshot, TuiState};
use super::timefmt::format_full_time;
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
    store_counts: Option<StoreCounts>,
    data_read_at_utc: String,
    bans_source: &'static str,
    active_bans: &'a [BanRow],
    filtered_events: Vec<&'a EventRow>,
}

/// Writes a JSON telemetry snapshot (`haldir-snapshot-<unix_ms>.json`) readable only by its owner:
/// every active ban, and the events that match the current filter. Never replaces a file.
pub fn export_snapshot_json(state: &TuiState, dir: &Path) -> Result<PathBuf, CliError> {
    let ts = state.clock_ms();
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
        store_counts: state.store.as_ref().map(|s| s.counts),
        data_read_at_utc: format_full_time(state.last_updated_ms),
        bans_source: if state.bans_live_ram { "daemon" } else { "sqlite" },
        active_bans: &state.bans,
        filtered_events: state.filtered_events(),
    };
    let json = serde_json::to_string_pretty(&payload)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&path)
        .and_then(|mut file| file.write_all(json.as_bytes()))
        .map_err(|err| CliError::io(&path, err))?;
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
        help_line("↑↓ / jk / Wheel", "Move row cursor or scroll the Traps panel (PgUp/PgDn, g/G)"),
        help_line("Click / Dbl-Click", "Select row; double-click or right-click opens Inspector"),
        help_line("/  /  f  /  c", "Search, cycle filter (bans: All/Tarpit/Block), clear both"),
        help_line("Enter", "Open Forensic Kill-Chain Inspector for selected row"),
        help_line("u / x", "Unban selected address or network [y/N]; requeue dead letters"),
        help_line("e / Space / r", "Export JSON snapshot; pause/resume; refresh or replay"),
        help_line("? / Esc / q", "Help; Esc closes a window or clears filters; q quits"),
        Line::from(""),
        section_header("METRICS GUIDE"),
        help_line("DECISIONS", "Requests by verdict and req/s; rehyd = bans restored at start"),
        help_line("TRAPS & TETRAGON", "Each hit counted once: canaries, WAF, DLP, decoys, SSH, ..."),
        help_line("ACTIVE BANS", "Bans in the daemon's memory, or the saved ones if unavailable"),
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
    let (title, prompt, yes_lbl) = if let Some(target) = state.confirm_unban {
        (
            "CONFIRM LIVE UNBAN",
            format!("Remove every active and saved ban on {target}?"),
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
