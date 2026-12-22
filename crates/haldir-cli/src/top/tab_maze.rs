use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Gauge, List, ListItem, Paragraph, Row, Sparkline, Table, Wrap};

use super::filters::{ban_matches_query, render_filter_bar};
use super::kpi_cards::llm_calls_line;
use super::sanitize::clean_text;
use super::state::{MazeProgress, TuiState};
use super::tab_bans::ALL_COLUMNS_WIDTH;
use super::ui::{
    BRAND, CRIT, FG, MUTED, OK, SUBTLE, WARN, card_block, double_block, event_list_item, fit_title,
    hero_line, stat_line, viewport_window,
};

/// Renders Tab 4 (`[4] Live Maze`): deterministic demo maze OR production tarpit dashboard.
pub(crate) fn render_maze(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    match state.maze.clone() {
        Some(maze) => render_demo_maze(frame, area, state, &maze),
        None => render_live_tarpit_dashboard(frame, area, state),
    }
}

fn render_live_tarpit_dashboard(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let show_filter = state.has_active_filter();
    let mut constraints = Vec::with_capacity(5);
    if show_filter {
        constraints.push(Constraint::Length(1));
    }
    constraints.extend([Constraint::Length(5), Constraint::Length(7), Constraint::Min(4), Constraint::Length(1)]);
    let chunks = Layout::vertical(constraints).split(area);
    let mut idx = 0usize;

    if show_filter {
        render_filter_bar(frame, chunks[idx], state);
        idx += 1;
    }

    render_live_tarpit_kpis(frame, chunks[idx], state);
    idx += 1;
    render_active_tarpit_actors(frame, chunks[idx], state);
    idx += 1;
    render_live_tarpit_stream(frame, chunks[idx], state);
    idx += 1;

    let tip = Paragraph::new(Line::from(vec![
        Span::styled(" Tip: ", Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
        Span::styled("'haldir top --demo' runs the 90-hop HTML comment animation", Style::default().fg(MUTED)),
    ]));
    frame.render_widget(tip, chunks[idx]);
}

fn render_live_tarpit_kpis(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let cols = Layout::horizontal([Constraint::Percentage(34), Constraint::Percentage(33), Constraint::Percentage(33)]).split(area);
    let m = &state.metrics;
    let active_tarpits = state.bans.iter().filter(|b| b.is_tarpit()).count();
    let total_shed = m.tarpit_shed.saturating_add(m.ssh_tarpit_shed);

    let bold = |n: u64, color: Color| {
        Span::styled(n.to_string(), Style::default().fg(color).add_modifier(Modifier::BOLD))
    };
    // The second half of a line is left out rather than clipped in the middle of a number.
    let with_extra = |mut line: Line<'static>, column: Rect, extra: String| {
        if line.width() + extra.chars().count() <= usize::from(column.width.saturating_sub(2)) {
            line.push_span(Span::styled(extra, Style::default().fg(MUTED)));
        }
        line
    };
    let ssh = Line::from(vec![
        Span::styled("ssh tarpit: ", Style::default().fg(SUBTLE)),
        bold(m.ssh_tarpit_sessions, BRAND),
    ]);
    let absorbed = vec![
        hero_line(&m.check_tarpit.to_string(), "requests", BRAND),
        with_extra(ssh, cols[0], format!(" · all {:.1} req/s", state.current_rps)),
    ];
    let title = |long: &str, short: &str| fit_title(cols[1].width, &[long.to_owned(), short.to_owned()]);
    let name = title("TARPIT REQUESTS ABSORBED", "ABSORBED");
    frame.render_widget(Paragraph::new(absorbed).block(card_block(&name, SUBTLE)), cols[0]);

    let actors = vec![
        hero_line(&active_tarpits.to_string(), "trapped", if active_tarpits > 0 { WARN } else { BRAND }),
        Line::from(Span::styled(
            if active_tarpits == 0 { "perimeter quiet" } else { "active tarpit bans" },
            Style::default().fg(if active_tarpits == 0 { MUTED } else { SUBTLE }),
        )),
    ];
    let name = title("ACTIVE TRAPPED ACTORS", "TRAPPED");
    frame.render_widget(Paragraph::new(actors).block(card_block(&name, SUBTLE)), cols[1]);

    let shed = Line::from(vec![
        Span::styled("shed: ", Style::default().fg(SUBTLE)),
        bold(total_shed, if total_shed > 0 { CRIT } else { OK }),
    ]);
    let by_protocol = format!(" (http:{} ssh:{})", m.tarpit_shed, m.ssh_tarpit_shed);
    let cost = vec![llm_calls_line(state.llm_calls()), with_extra(shed, cols[2], by_protocol)];
    let name = title("ZERO-LLM / BACKPRESSURE", "LLM / SHED");
    frame.render_widget(Paragraph::new(cost).block(card_block(&name, SUBTLE)), cols[2]);
}

fn render_active_tarpit_actors(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let all_tarpit: Vec<_> = state.bans.iter().filter(|b| b.is_tarpit()).collect();
    let shown: Vec<_> = all_tarpit
        .iter()
        .copied()
        .filter(|b| ban_matches_query(b, &state.search_query))
        .collect();
    let title = format!("ACTIVE TARPITTED ACTORS  [{}/{}]", shown.len(), all_tarpit.len());

    if shown.is_empty() {
        let msg = if all_tarpit.is_empty() {
            "  Perimeter quiet — no actor is trapped in the tarpit right now."
        } else {
            "  No tarpitted actors match the active search query (press 'c' to clear)."
        };
        frame.render_widget(
            Paragraph::new(msg).style(Style::default().fg(MUTED)).block(card_block(&title, SUBTLE)),
            area,
        );
        return;
    }

    let header = Row::new(["ID", "Trapped Actor (IP / Session)", "Remaining TTL", "Since"])
        .style(Style::default().fg(BRAND).add_modifier(Modifier::BOLD));
    let rows: Vec<Row<'_>> = shown
        .iter()
        .take(usize::from(area.height))
        .map(|b| {
            Row::new([
                Cell::from(b.id.as_str()).style(Style::default().fg(MUTED)),
                Cell::from(clean_text(&b.target)).style(Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
                Cell::from(b.status.as_str()).style(Style::default().fg(SUBTLE)),
                Cell::from(b.created.as_str()).style(Style::default().fg(MUTED)),
            ])
        })
        .collect();
    // Narrow terminals give the room of the ID and date columns to the actor.
    let [id, status, since] = if area.width >= ALL_COLUMNS_WIDTH { [8, 18, 14] } else { [0, 16, 0] };
    let widths = [Constraint::Length(id), Constraint::Min(22), Constraint::Length(status), Constraint::Length(since)];
    let table = Table::new(rows, widths).header(header).block(card_block(&title, SUBTLE));
    frame.render_widget(table, area);
}

fn render_live_tarpit_stream(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let events = state.live_maze_events();
    let total = events.len();
    let inner_h = usize::from(area.height.saturating_sub(2)).max(1);
    let (selected, start, end) = viewport_window(total, state.hop_scroll, inner_h, state.hop_view.start);
    let title = if total == 0 {
        "LIVE TARPIT & AI AGENT STREAM".to_owned()
    } else {
        let range = format!("{}-{end} of {total}", start.saturating_add(1));
        fit_title(area.width, &[
            format!("LIVE TARPIT & AI AGENT STREAM  [{range} · Click/Enter inspect · u unban]"),
            format!("LIVE TARPIT & AI AGENT STREAM  [{range}]"),
            format!("TARPIT STREAM [{range}]"),
        ])
    };

    let items: Vec<ListItem<'_>> = if total == 0 {
        let hint = if state.has_active_filter() {
            "  No tarpit or AI agent events match the current filter (press 'c' to clear)."
        } else {
            "  Waiting for live tarpit, AI agent, WAF bridge, or exploit trap events..."
        };
        vec![ListItem::new(Line::from(Span::styled(hint, Style::default().fg(MUTED))))]
    } else {
        events
            .iter()
            .enumerate()
            .skip(start)
            .take(inner_h)
            .map(|(idx, ev)| event_list_item(ev, idx == selected))
            .collect()
    };
    let block = double_block(&title, SUBTLE);
    let list_inner = block.inner(area);
    frame.render_widget(List::new(items).block(block), area);
    state.hitboxes.list_rect = Some(list_inner);
    state.hitboxes.list_start_idx = start;
    state.hop_view.start = start;
}

fn render_demo_maze(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState, maze: &MazeProgress) {
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(5),
        Constraint::Length(5),
        Constraint::Min(4),
    ])
    .split(area);

    let ratio = if maze.total_steps == 0 {
        0.0
    } else {
        (maze.step as f64 / maze.total_steps as f64).clamp(0.0, 1.0)
    };
    let status_tag = if state.demo_done {
        "COMPLETE — press [r] to replay"
    } else if state.paused {
        "PAUSED"
    } else {
        "CRAWLING"
    };
    let gauge_title = format!("ZERO-LLM MAZE PROGRESS — {status_tag}");
    let gauge = Gauge::default()
        .block(double_block(&gauge_title, if state.demo_done { OK } else { SUBTLE }))
        .ratio(ratio)
        .gauge_style(Style::default().fg(if state.demo_done { OK } else { BRAND }).bg(Color::Black))
        .label(Span::styled(
            format!(
                "step {}/{} ({:.0}%) · {} unexplored fake links",
                maze.step,
                maze.total_steps,
                ratio * 100.0,
                maze.remaining_fake_links
            ),
            Style::default().add_modifier(Modifier::BOLD),
        ));
    frame.render_widget(gauge, chunks[0]);

    let comment_lines = vec![
        Line::from(vec![
            Span::styled("HTML BAIT   ", Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
            Span::styled(
                maze.bait_comment.as_deref().unwrap_or("(pending initial GET /docs...)"),
                Style::default().fg(SUBTLE),
            ),
        ]),
        Line::from(vec![
            Span::styled("ENTRY TRAP  ", Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
            Span::styled(maze.entry_trap_path.as_deref().unwrap_or("-"), Style::default().fg(FG)),
        ]),
        Line::from(vec![
            Span::styled("LAST HOP    ", Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
            Span::styled(maze.last_node_path.as_deref().unwrap_or("-"), Style::default().fg(SUBTLE)),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(comment_lines)
            .wrap(Wrap { trim: true })
            .block(card_block("CAPTURED TRAP & COORDINATES", SUBTLE)),
        chunks[1],
    );

    let mid = Layout::horizontal([Constraint::Percentage(58), Constraint::Percentage(42)]).split(chunks[2]);
    let columns = usize::from(mid[0].width.saturating_sub(2));
    let skip = state.sparkline.len().saturating_sub(columns);
    let data: Vec<u64> = state.sparkline.iter().skip(skip).copied().collect();
    let spark = Sparkline::default()
        .block(card_block("DISCOVERED FAKE LINKS (GROWTH)", SUBTLE))
        .data(&data)
        .style(Style::default().fg(BRAND).bg(Color::Black));
    frame.render_widget(spark, mid[0]);

    let up_col = if maze.upstream_hits > 1 { WARN } else { BRAND };
    let cost_lines = vec![
        stat_line("ZERO LLM CALLS", &maze.llm_calls.to_string(), OK),
        stat_line("REAL UPSTREAM HITS", &maze.upstream_hits.to_string(), up_col),
        stat_line("REQUESTS ABSORBED", &maze.step.to_string(), BRAND),
    ];
    frame.render_widget(Paragraph::new(cost_lines).block(card_block("COST ASYMMETRY", SUBTLE)), mid[1]);

    let total = state.demo_hop_log.len();
    let inner_h = usize::from(chunks[3].height.saturating_sub(2)).max(1);
    let view_start = if state.demo_done {
        state.hop_scroll.min(total.saturating_sub(inner_h))
    } else {
        total.saturating_sub(inner_h)
    };
    let shown_end = view_start.saturating_add(inner_h).min(total);
    let active_hop = if state.demo_done {
        state.hop_scroll.min(total.saturating_sub(1))
    } else {
        total.saturating_sub(1)
    };
    let hop_title = if total == 0 {
        "LIVE HOP LOG".to_owned()
    } else {
        format!("LIVE HOP LOG  [hops {}-{} of {total}]", view_start.saturating_add(1), shown_end)
    };
    let hop_items: Vec<ListItem<'_>> = if total == 0 {
        vec![ListItem::new(Line::from(Span::styled("  Waiting for first trap hop...", Style::default().fg(MUTED))))]
    } else {
        state.demo_hop_log.iter().enumerate().skip(view_start).take(inner_h).map(|(idx, h)| {
            if idx == active_hop {
                let inv = Style::default().fg(Color::Black).bg(BRAND);
                ListItem::new(Line::from(Span::styled(format!("▸ {h}"), inv.add_modifier(Modifier::BOLD)))).style(inv)
            } else {
                ListItem::new(Line::from(Span::styled(format!("  {h}"), Style::default().fg(SUBTLE))))
            }
        }).collect()
    };
    let block = double_block(&hop_title, SUBTLE);
    let hop_inner = block.inner(chunks[3]);
    frame.render_widget(List::new(hop_items).block(block), chunks[3]);
    state.hitboxes.list_rect = Some(hop_inner);
    state.hitboxes.list_start_idx = view_start;
}
