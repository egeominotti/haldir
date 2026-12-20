use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Cell, List, ListItem, Paragraph, Row, Sparkline, Table, TableState, Wrap,
};

use super::state::TuiState;
use super::ui::{BRAND, CRIT, DEMO, FG, MUTED, OFFLINE_BANNER, OK, WARN, card_block, decision_color};

/// Renders Tab 1 (`[1] Overview`): KPI cards, activity sparkline, and scrollable event stream.
pub(crate) fn render_overview(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let show_offline = !state.online && !state.is_demo;
    let kpi_height = if area.width >= 78 { 6 } else { 12 };
    let mut constraints = Vec::with_capacity(4);
    if show_offline {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Length(kpi_height));
    constraints.push(Constraint::Length(4));
    constraints.push(Constraint::Min(4));
    let rows = Layout::vertical(constraints).split(area);
    let mut idx = 0usize;

    if show_offline {
        let banner = Paragraph::new(Line::from(vec![
            Span::styled(" ! ", Style::default().fg(Color::Black).bg(CRIT).add_modifier(Modifier::BOLD)),
            Span::styled(format!(" {OFFLINE_BANNER}"), Style::default().fg(WARN).add_modifier(Modifier::BOLD)),
        ]));
        frame.render_widget(banner, rows[idx]);
        idx += 1;
    }

    render_kpi_cards(frame, rows[idx], state);
    idx += 1;
    render_activity_sparkline(frame, rows[idx], state);
    idx += 1;
    render_event_stream(frame, rows[idx], state);
}

fn render_kpi_cards(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let cells = if area.width >= 78 {
        let c = Layout::horizontal([Constraint::Percentage(25); 4]).split(area);
        [c[0], c[1], c[2], c[3]]
    } else {
        let v = Layout::vertical([Constraint::Percentage(50); 2]).split(area);
        let t = Layout::horizontal([Constraint::Percentage(50); 2]).split(v[0]);
        let b = Layout::horizontal([Constraint::Percentage(50); 2]).split(v[1]);
        [t[0], t[1], b[0], b[1]]
    };
    render_decisions_card(frame, cells[0], state);
    render_traps_card(frame, cells[1], state);
    render_maze_card(frame, cells[2], state);
    render_health_card(frame, cells[3], state);
}

fn render_decisions_card(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let tarpit = state.effective_tarpit();
    let lines = vec![
        hero_line(&state.total_decisions().to_string(), "total", BRAND),
        kv_line("allow", m.check_allow, OK, "block", m.check_block, CRIT),
        kv_line("tarpit", tarpit, DEMO, "rehyd", m.rehydrated_enforcements, WARN),
        Line::from(Span::styled(
            if state.is_demo { "demo maze tarpit live" } else { "inline + check path" },
            Style::default().fg(MUTED),
        )),
    ];
    frame.render_widget(Paragraph::new(lines).block(card_block("DECISIONS", BRAND)), area);
}

fn render_traps_card(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let lines = vec![
        hero_line(&state.total_traps().to_string(), "trips", DEMO),
        kv_line("html", state.demo_html_trap_hits, WARN, "mcp", m.mcp_bait_trips, DEMO),
        kv_line("vlm", m.vlm_trap_trips, BRAND, "waf", m.waf_bridge_alerts, CRIT),
        kv_line("expl", m.exploit_traps, WARN, "ssh", m.ssh_tarpit_sessions, OK),
    ];
    frame.render_widget(Paragraph::new(lines).block(card_block("TRAPS HIT", DEMO)), area);
}

fn render_maze_card(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let lines = match &state.maze {
        Some(mz) => vec![
            hero_line(&format!("{}/{}", mz.step, mz.total_steps), "step", OK),
            kv_line("links", mz.remaining_fake_links as u64, BRAND, "up", mz.upstream_hits, WARN),
            Line::from(vec![
                Span::styled("LLM calls: ", Style::default().fg(Color::Gray)),
                Span::styled(mz.llm_calls.to_string(), Style::default().fg(OK).add_modifier(Modifier::BOLD)),
                Span::styled(" (zero-LLM)", Style::default().fg(MUTED)),
            ]),
            Line::from(Span::styled("press [4] for live maze", Style::default().fg(MUTED))),
        ],
        None => vec![
            hero_line("STANDBY", "idle", MUTED),
            kv_line("shed", state.metrics.tarpit_shed, WARN, "ssh_s", state.metrics.ssh_tarpit_shed, WARN),
            Line::from(Span::styled("try: haldir top --demo", Style::default().fg(Color::Gray))),
            Line::from(Span::styled("press [4] for maze tab", Style::default().fg(MUTED))),
        ],
    };
    frame.render_widget(Paragraph::new(lines).block(card_block("AI MAZE", OK)), area);
}

fn render_health_card(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let shed = m.inline_fail_open.saturating_add(m.tarpit_shed).saturating_add(m.inline_shed);
    let lines = match &state.store {
        Some(st) => {
            let c = st.counts;
            let revoked = c.canaries_total.saturating_sub(c.canaries_active);
            vec![
                hero_line(&format!("{}/{}", c.canaries_active, c.canaries_total), "canaries", BRAND),
                kv_line("trips", c.canary_trips, DEMO, "bans", st.active_enforcements as u64, CRIT),
                kv_line("pend", c.outbox_pending, WARN, "dlvr", c.outbox_delivered, OK),
                kv_line("dead", c.outbox_dead_letter, CRIT, "rev", revoked, WARN),
            ]
        }
        None => vec![
            hero_line(if state.online { "NO DB" } else { "DOWN" }, "sqlite", if state.online { WARN } else { CRIT }),
            kv_line("f_open", m.inline_fail_open, WARN, "shed", shed, CRIT),
            Line::from(Span::styled("pass --sqlite-path or", Style::default().fg(MUTED))),
            Line::from(Span::styled("--config haldir.toml", Style::default().fg(MUTED))),
        ],
    };
    let color = if state.store.is_some() { OK } else { WARN };
    frame.render_widget(Paragraph::new(lines).block(card_block("STORAGE & HEALTH", color)), area);
}

fn render_activity_sparkline(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let data: Vec<u64> = state.sparkline.iter().copied().collect();
    let peak = data.iter().copied().max().unwrap_or(0);
    let last = data.last().copied().unwrap_or(0);
    let title = format!("{}  [now:{last} peak:{peak}]", state.sparkline_title);
    let spark = Sparkline::default()
        .block(card_block(&title, BRAND))
        .data(&data)
        .style(Style::default().fg(if state.is_demo { DEMO } else { OK }));
    frame.render_widget(spark, area);
}

fn render_event_stream(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let total = state.events.len();
    let inner_h = usize::from(area.height.saturating_sub(2)).max(1);
    let start = state.event_scroll.min(total.saturating_sub(1));
    let end = start.saturating_add(inner_h).min(total);
    let title = if total == 0 {
        "LIVE EVENT STREAM".to_owned()
    } else {
        format!("LIVE EVENT STREAM  [{}-{} of {total}]", start.saturating_add(1), end)
    };

    let items: Vec<ListItem<'_>> = if total == 0 {
        let hint = if let Some(err) = state.error_note.as_deref() {
            format!("  No events yet · last poll error: {err}")
        } else {
            "  Waiting for telemetry events...".to_owned()
        };
        vec![ListItem::new(Line::from(Span::styled(hint, Style::default().fg(MUTED))))]
    } else {
        state
            .events
            .iter()
            .skip(start)
            .take(inner_h)
            .map(|ev| {
                let color = decision_color(&ev.decision);
                let shadow = if ev.shadow_mode { " [shadow]" } else { "" };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{} ", ev.time), Style::default().fg(MUTED)),
                    Span::styled(
                        format!("[{}]{shadow} ", ev.decision),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(format!("{} ", ev.actor_class), Style::default().fg(BRAND)),
                    Span::styled(format!("{} ", ev.actor), Style::default().fg(FG)),
                    Span::styled(ev.reason.as_str(), Style::default().fg(Color::Gray)),
                ]))
            })
            .collect()
    };
    frame.render_widget(List::new(items).block(card_block(&title, BRAND)), area);
}

/// Renders Tab 2 (`[2] Active Bans`): summary strip, selectable Table, and detail bar.
pub(crate) fn render_bans(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(5),
        Constraint::Length(4),
    ])
    .split(area);

    let (mut drops, mut tarpits, mut revokes, mut isolates) = (0usize, 0usize, 0usize, 0usize);
    for b in &state.bans {
        match b.action.as_str() {
            "drop_ip" => drops += 1,
            "tarpit_ip" => tarpits += 1,
            "revoke_cred" => revokes += 1,
            "isolate_pod" => isolates += 1,
            _ => {}
        }
    }
    let summary = Line::from(vec![
        Span::styled(" ACTIVE: ", Style::default().fg(Color::Gray)),
        bold_num(state.bans.len(), FG),
        Span::styled("   drop_ip: ", Style::default().fg(Color::Gray)),
        bold_num(drops, CRIT),
        Span::styled("   tarpit_ip: ", Style::default().fg(Color::Gray)),
        bold_num(tarpits, DEMO),
        Span::styled("   revoke_cred: ", Style::default().fg(Color::Gray)),
        bold_num(revokes, WARN),
        Span::styled("   isolate_pod: ", Style::default().fg(Color::Gray)),
        bold_num(isolates, BRAND),
    ]);
    frame.render_widget(Paragraph::new(summary).block(card_block("ENFORCEMENT SUMMARY", CRIT)), chunks[0]);

    if state.bans.is_empty() {
        let msg = if state.store.is_none() {
            "No SQLite database connected. Start with --config haldir.toml or --sqlite-path <db>."
        } else {
            "No active delivered enforcements in SQLite outbox."
        };
        frame.render_widget(
            Paragraph::new(msg).style(Style::default().fg(MUTED)).block(card_block("ACTIVE BANS", BRAND)),
            chunks[1],
        );
        frame.render_widget(
            Paragraph::new("Select a row with ↑/↓ (j/k) once bans are recorded.")
                .style(Style::default().fg(MUTED))
                .block(card_block("DETAILS", MUTED)),
            chunks[2],
        );
        return;
    }

    let header = Row::new(["ID", "Action", "Target", "Status", "Created"])
        .style(Style::default().fg(BRAND).add_modifier(Modifier::BOLD));
    let rows: Vec<Row<'_>> = state
        .bans
        .iter()
        .map(|b| {
            let color = decision_color(&b.action);
            Row::new([
                Cell::from(b.id.as_str()).style(Style::default().fg(MUTED)),
                Cell::from(b.action.as_str()).style(Style::default().fg(color).add_modifier(Modifier::BOLD)),
                Cell::from(b.target.as_str()).style(Style::default().fg(FG)),
                Cell::from(b.status.as_str()).style(Style::default().fg(OK)),
                Cell::from(b.created.as_str()).style(Style::default().fg(Color::Gray)),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [Constraint::Length(10), Constraint::Length(13), Constraint::Min(18), Constraint::Length(18), Constraint::Length(10)],
    )
    .header(header)
    .block(card_block("ACTIVE BANS (↑↓/jk to select)", BRAND))
    .row_highlight_style(Style::default().bg(Color::DarkGray).fg(FG).add_modifier(Modifier::BOLD))
    .highlight_symbol("▸ ");
    let mut table_state = TableState::default().with_selected(Some(state.ban_selected));
    frame.render_stateful_widget(table, chunks[1], &mut table_state);
    let detail = state.bans.get(state.ban_selected).map_or_else(
        || "(no row selected)".to_owned(),
        |b| format!("id={}  |  action={}  |  status={}  |  created={} UTC\ntarget: {}", b.id, b.action, b.status, b.created, b.target),
    );
    frame.render_widget(Paragraph::new(detail).wrap(Wrap { trim: true }).block(card_block("SELECTED RECORD", OK)), chunks[2]);
}

fn bold_num(n: usize, color: Color) -> Span<'static> {
    Span::styled(n.to_string(), Style::default().fg(color).add_modifier(Modifier::BOLD))
}

fn hero_line(value: &str, unit: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(value.to_owned(), Style::default().fg(color).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" {unit}"), Style::default().fg(MUTED)),
    ])
}

fn kv_line(k1: &str, v1: u64, c1: Color, k2: &str, v2: u64, c2: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{k1}:"), Style::default().fg(Color::Gray)),
        Span::styled(format!("{v1:<4} "), Style::default().fg(c1).add_modifier(Modifier::BOLD)),
        Span::styled(format!("{k2}:"), Style::default().fg(Color::Gray)),
        Span::styled(v2.to_string(), Style::default().fg(c2).add_modifier(Modifier::BOLD)),
    ])
}
