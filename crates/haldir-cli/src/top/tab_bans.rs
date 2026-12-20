use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState, Wrap};

use super::filters::render_filter_bar;
use super::state::TuiState;
use super::ui::{BRAND, CRIT, FG, MUTED, SUBTLE, WARN, card_block, decision_color, double_block};

/// Renders Tab 2 (`[2] Active Bans`): summary strip, filter bar, selectable Table, and detail bar.
pub(crate) fn render_bans(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let show_filter = state.has_active_filter();
    let mut constraints = Vec::with_capacity(4);
    constraints.push(Constraint::Length(3));
    if show_filter {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(5));
    constraints.push(Constraint::Length(4));
    let chunks = Layout::vertical(constraints).split(area);
    let mut idx = 0usize;

    let (mut drops, mut tarpits, mut revokes, mut isolates) = (0usize, 0usize, 0usize, 0usize);
    for b in &state.bans {
        match b.action.as_str() {
            "drop_ip" | "drop_cidr" => drops += 1,
            "tarpit_ip" => tarpits += 1,
            "revoke_cred" => revokes += 1,
            "isolate_pod" => isolates += 1,
            _ => {}
        }
    }
    let summary = Line::from(vec![
        Span::styled(" ACTIVE: ", Style::default().fg(SUBTLE)),
        bold_num(state.bans.len(), BRAND),
        Span::styled("   drop_ip: ", Style::default().fg(SUBTLE)),
        bold_num(drops, if drops > 0 { CRIT } else { SUBTLE }),
        Span::styled("   tarpit_ip: ", Style::default().fg(SUBTLE)),
        bold_num(tarpits, BRAND),
        Span::styled("   revoke_cred: ", Style::default().fg(SUBTLE)),
        bold_num(revokes, if revokes > 0 { WARN } else { SUBTLE }),
        Span::styled("   isolate_pod: ", Style::default().fg(SUBTLE)),
        bold_num(isolates, if isolates > 0 { CRIT } else { SUBTLE }),
    ]);
    frame.render_widget(
        Paragraph::new(summary).block(card_block("ENFORCEMENT SUMMARY", SUBTLE)),
        chunks[idx],
    );
    idx += 1;

    if show_filter {
        render_filter_bar(frame, chunks[idx], state);
        idx += 1;
    }

    let filtered = state.filtered_bans();
    let src_tag = if state.bans_live_ram { "LIVE RAM" } else { "SQLite" };
    let table_title = format!(
        "ACTIVE BANS [{src_tag}]  [{}/{}]  (Click/↑↓ · Enter inspect · u unban)",
        filtered.len(),
        state.bans.len()
    );
    if filtered.is_empty() {
        let msg = if state.store.is_none() && state.bans.is_empty() {
            "No SQLite database connected. Start with --config haldir.toml or --sqlite-path <db>."
        } else if !state.bans.is_empty() {
            "No active bans match the current filter/search (press 'c' to clear)."
        } else {
            "No active delivered enforcements in SQLite outbox."
        };
        frame.render_widget(
            Paragraph::new(msg)
                .style(Style::default().fg(MUTED))
                .block(double_block(&table_title, SUBTLE)),
            chunks[idx],
        );
        frame.render_widget(
            Paragraph::new("Select a row with ↑/↓ (j/k) and press Enter to inspect.")
                .style(Style::default().fg(MUTED))
                .block(card_block("DETAILS", MUTED)),
            chunks[idx + 1],
        );
        return;
    }

    let selected = state.ban_selected.min(filtered.len().saturating_sub(1));
    let header = Row::new(["ID", "Action", "Target", "Status", "Created"])
        .style(Style::default().fg(BRAND).add_modifier(Modifier::BOLD));
    let rows: Vec<Row<'_>> = filtered
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if i == selected {
                let inv = Style::default().fg(Color::Black).bg(BRAND);
                let inv_bold = inv.add_modifier(Modifier::BOLD);
                return Row::new([
                    Cell::from(b.id.as_str()).style(inv),
                    Cell::from(b.action.as_str()).style(inv_bold),
                    Cell::from(b.target.as_str()).style(inv_bold),
                    Cell::from(b.status.as_str()).style(inv),
                    Cell::from(b.created.as_str()).style(inv),
                ]);
            }
            let color = decision_color(&b.action);
            Row::new([
                Cell::from(b.id.as_str()).style(Style::default().fg(MUTED)),
                Cell::from(b.action.as_str()).style(Style::default().fg(color).add_modifier(Modifier::BOLD)),
                Cell::from(b.target.as_str()).style(Style::default().fg(FG)),
                Cell::from(b.status.as_str()).style(Style::default().fg(SUBTLE)),
                Cell::from(b.created.as_str()).style(Style::default().fg(MUTED)),
            ])
        })
        .collect();
    let block = double_block(&table_title, SUBTLE);
    let inner_tbl = block.inner(chunks[idx]);
    let body_rect = Rect::new(
        inner_tbl.x,
        inner_tbl.y.saturating_add(1),
        inner_tbl.width,
        inner_tbl.height.saturating_sub(1),
    );
    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(13),
            Constraint::Min(18),
            Constraint::Length(18),
            Constraint::Length(10),
        ],
    )
    .header(header)
    .block(block)
    .row_highlight_style(Style::default().bg(BRAND).fg(Color::Black).add_modifier(Modifier::BOLD))
    .highlight_symbol("▸ ");
    let mut table_state = TableState::default().with_selected(Some(selected));
    frame.render_stateful_widget(table, chunks[idx], &mut table_state);
    let detail = filtered.get(selected).map_or_else(
        || "(no row selected)".to_owned(),
        |b| {
            format!(
                "id={}  |  action={}  |  status={}  |  source={}  |  press [u] to unban\ntarget: {}",
                b.id, b.action, b.status, b.created, b.target
            )
        },
    );
    state.hitboxes.list_rect = Some(body_rect);
    state.hitboxes.list_start_idx = table_state.offset();
    frame.render_widget(
        Paragraph::new(detail)
            .style(Style::default().fg(FG))
            .wrap(Wrap { trim: true })
            .block(card_block("SELECTED RECORD", SUBTLE)),
        chunks[idx + 1],
    );
}

fn bold_num(n: usize, color: Color) -> Span<'static> {
    Span::styled(n.to_string(), Style::default().fg(color).add_modifier(Modifier::BOLD))
}
