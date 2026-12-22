use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState, Wrap};

use super::filters::render_filter_bar;
use super::sanitize::clean_text;
use super::state::{BanRow, TuiState};
use super::ui::{
    BRAND, CRIT, FG, MUTED, SUBTLE, WARN, card_block, decision_color, double_block, fit_title,
    viewport_window,
};

/// Below this width the table keeps only what identifies a ban; the rest is in the detail box.
pub(crate) const ALL_COLUMNS_WIDTH: u16 = 100;

/// Renders Tab 2 (`[2] Active Bans`): summary strip, filter bar, selectable Table, and detail bar.
pub(crate) fn render_bans(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let show_filter = state.has_active_filter();
    let note = state.bans_note.clone().filter(|_| !state.connecting);
    let mut constraints = vec![Constraint::Length(3)];
    if note.is_some() {
        constraints.push(Constraint::Length(1));
    }
    if show_filter {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(5));
    constraints.push(Constraint::Length(4));
    let chunks = Layout::vertical(constraints).split(area);

    render_summary(frame, chunks[0], state);
    let mut idx = 1usize;
    if let Some(note) = note {
        let line = Span::styled(format!(" ! {}", clean_text(&note)), Style::default().fg(WARN));
        frame.render_widget(Paragraph::new(Line::from(line)), chunks[idx]);
        idx += 1;
    }
    if show_filter {
        render_filter_bar(frame, chunks[idx], state);
        idx += 1;
    }
    render_table(frame, chunks[idx], chunks[idx + 1], state);
}

fn render_summary(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let count = |matches: fn(&BanRow) -> bool| state.bans.iter().filter(|b| matches(b)).count();
    // Closer together on narrow terminals, so that all five totals stay on screen.
    let (gap, colon) = if area.width >= 76 { ("  ", ": ") } else { (" ", ":") };
    let mut spans = vec![
        Span::styled(format!(" ACTIVE{colon}"), Style::default().fg(SUBTLE)),
        bold_num(state.bans.len(), BRAND),
    ];
    for (label, n, color) in [
        ("drop", count(|b| b.action.starts_with("drop")), CRIT),
        ("tarpit", count(BanRow::is_tarpit), BRAND),
        ("revoke", count(|b| b.action.starts_with("revoke")), WARN),
        ("isolate", count(|b| b.action.starts_with("isolate")), CRIT),
    ] {
        spans.push(Span::styled(format!("{gap}{label}{colon}"), Style::default().fg(SUBTLE)));
        spans.push(bold_num(n, if n > 0 { color } else { SUBTLE }));
    }
    let block = card_block("ENFORCEMENT SUMMARY", SUBTLE);
    frame.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
}

fn render_table(frame: &mut Frame<'_>, area: Rect, detail_area: Rect, state: &mut TuiState) {
    let filtered = state.filtered_bans();
    let source = if state.bans_live_ram { "LIVE RAM" } else { "SQLite" };
    let counts = format!("[{source}]  [{}/{}]", filtered.len(), state.bans.len());
    let title = fit_title(area.width, &[
        format!("ACTIVE BANS {counts}  (Click/↑↓ · Enter inspect · u unban)"),
        format!("ACTIVE BANS {counts}"),
        format!("BANS {counts}"),
    ]);
    if filtered.is_empty() {
        let msg = if !state.bans.is_empty() {
            "No active bans match the current filter/search (press 'c' to clear)."
        } else if state.connecting {
            "Reading bans..."
        } else if state.bans_live_ram {
            "No active bans on the daemon."
        } else if state.store.is_none() {
            "No SQLite database connected. Start with --config haldir.toml or --sqlite-path <db>."
        } else {
            "No active delivered enforcements in SQLite outbox."
        };
        let muted = Style::default().fg(MUTED);
        frame.render_widget(
            Paragraph::new(msg).style(muted).wrap(Wrap { trim: true }).block(double_block(&title, SUBTLE)),
            area,
        );
        frame.render_widget(
            Paragraph::new("Select a row with ↑/↓ (j/k) and press Enter to inspect.")
                .style(muted)
                .block(card_block("DETAILS", MUTED)),
            detail_area,
        );
        return;
    }

    let block = double_block(&title, SUBTLE);
    let inner = block.inner(area);
    let body = Rect::new(inner.x, inner.y.saturating_add(1), inner.width, inner.height.saturating_sub(1));
    let (selected, start, end) =
        viewport_window(filtered.len(), state.ban_selected, usize::from(body.height), state.ban_view.start);
    let wide = area.width >= ALL_COLUMNS_WIDTH;
    // Only the rows on screen are built: the list can hold tens of thousands.
    let visible = filtered.get(start..end).unwrap_or(&[]);
    let rows = visible.iter().enumerate().map(|(i, ban)| table_row(ban, start + i == selected, wide));
    let (header, widths) = if wide {
        (
            Row::new(["ID", "Action", "Target", "Status", "Created"]),
            vec![
                Constraint::Length(8),
                Constraint::Length(12),
                Constraint::Min(18),
                Constraint::Length(18),
                Constraint::Length(14),
            ],
        )
    } else {
        (
            Row::new(["Action", "Target", "Status"]),
            vec![Constraint::Length(12), Constraint::Min(18), Constraint::Length(16)],
        )
    };
    let table = Table::new(rows, widths)
        .header(header.style(Style::default().fg(BRAND).add_modifier(Modifier::BOLD)))
        .block(block)
        .row_highlight_style(Style::default().bg(BRAND).fg(Color::Black).add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");
    let mut table_state = TableState::default().with_selected(Some(selected.saturating_sub(start)));
    frame.render_stateful_widget(table, area, &mut table_state);

    if let Some(ban) = filtered.get(selected) {
        let since = if state.bans_live_ram { "" } else { "since " };
        let lines = vec![
            Line::from(format!("target: {}", clean_text(&ban.target))),
            Line::from(format!(
                "{} | {} | {since}{} | id {} | [u] unban",
                ban.action, ban.status, ban.created, ban.id
            )),
        ];
        frame.render_widget(
            Paragraph::new(lines).style(Style::default().fg(FG)).block(card_block("SELECTED RECORD", SUBTLE)),
            detail_area,
        );
    }
    state.hitboxes.list_rect = Some(body);
    state.hitboxes.list_start_idx = start;
    state.ban_view.start = start;
}

fn table_row(ban: &BanRow, selected: bool, wide: bool) -> Row<'_> {
    let plain = |color: Color| {
        if selected { Style::default().fg(Color::Black).bg(BRAND) } else { Style::default().fg(color) }
    };
    let bold = |color: Color| plain(color).add_modifier(Modifier::BOLD);
    let mut cells = vec![
        Cell::from(ban.action.as_str()).style(bold(decision_color(&ban.action))),
        Cell::from(clean_text(&ban.target)).style(if selected { bold(FG) } else { plain(FG) }),
        Cell::from(ban.status.as_str()).style(plain(SUBTLE)),
    ];
    if wide {
        cells.insert(0, Cell::from(ban.id.as_str()).style(plain(MUTED)));
        cells.push(Cell::from(ban.created.as_str()).style(plain(MUTED)));
    }
    Row::new(cells)
}

fn bold_num(n: usize, color: Color) -> Span<'static> {
    Span::styled(n.to_string(), Style::default().fg(color).add_modifier(Modifier::BOLD))
}
