use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Gauge, List, ListItem, Paragraph, Sparkline, Wrap};

use super::state::TuiState;
use super::ui::{BRAND, CRIT, DEMO, FG, MUTED, OK, WARN, card_block};

/// Renders Tab 3 (`[3] Traps & Canaries`): surface gauges, canary counts, outbox & backpressure.
pub(crate) fn render_traps(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let cols = if area.width >= 76 {
        Layout::horizontal([Constraint::Percentage(52), Constraint::Percentage(48)]).split(area)
    } else {
        Layout::vertical([Constraint::Percentage(52), Constraint::Percentage(48)]).split(area)
    };
    render_trap_surfaces(frame, cols[0], state);
    render_canary_and_outbox(frame, cols[1], state);
}

fn render_trap_surfaces(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let route_env_note = state.store.as_ref().map_or(0, |s| s.counts.canary_trips);
    let surfaces: [(&str, u64, Color); 8] = [
        ("HTML Comment", state.demo_html_trap_hits, WARN),
        ("Route / Env", route_env_note, OK),
        ("MCP Bait", m.mcp_bait_trips, DEMO),
        ("VLM Optical SVG", m.vlm_trap_trips, BRAND),
        ("Exploit Traps", m.exploit_traps, WARN),
        ("WAF Bridge", m.waf_bridge_alerts, CRIT),
        ("PQ-SSH Tarpit", m.ssh_tarpit_sessions, OK),
        ("Tetragon/Ingest", m.ingest_canary_trips, BRAND),
    ];
    let peak = surfaces.iter().map(|(_, v, _)| *v).max().unwrap_or(0).max(1);
    let block = card_block("TRAP SURFACES", DEMO);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut constraints: Vec<Constraint> = surfaces.iter().map(|_| Constraint::Length(2)).collect();
    constraints.push(Constraint::Min(0));
    let rows = Layout::vertical(constraints).split(inner);

    for (i, (name, count, color)) in surfaces.iter().enumerate() {
        let Some(row_area) = rows.get(i).copied() else { break };
        if row_area.height == 0 {
            break;
        }
        let ratio = (*count as f64 / peak as f64).clamp(0.0, 1.0);
        let label = format!("{name:<16} {count}");
        if row_area.height >= 2 {
            let gauge = Gauge::default()
                .ratio(ratio)
                .label(Span::styled(label, Style::default().fg(FG).add_modifier(Modifier::BOLD)))
                .gauge_style(Style::default().fg(*color).bg(Color::Black));
            let line_area = Rect::new(row_area.x, row_area.y, row_area.width, 1);
            frame.render_widget(gauge, line_area);
        } else {
            let bar = compact_bar(*count, peak, 10);
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(format!("{name:<16} "), Style::default().fg(FG)),
                    Span::styled(bar, Style::default().fg(*color)),
                    Span::styled(format!(" {count}"), Style::default().fg(*color).add_modifier(Modifier::BOLD)),
                ])),
                row_area,
            );
        }
    }
}

fn render_canary_and_outbox(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let mut lines = vec![Line::from(Span::styled(
        "CANARY REGISTRY (SQLite WAL)",
        Style::default().fg(BRAND).add_modifier(Modifier::BOLD),
    ))];
    match &state.store {
        Some(st) => {
            let c = st.counts;
            let revoked = c.canaries_total.saturating_sub(c.canaries_active);
            lines.push(stat_line("Active / Total", &format!("{} / {}", c.canaries_active, c.canaries_total), OK));
            lines.push(stat_line("Revoked Canaries", &revoked.to_string(), WARN));
            lines.push(stat_line("Recorded Trips", &c.canary_trips.to_string(), DEMO));
            lines.push(stat_line("Audit Events", &c.audit_events.to_string(), FG));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "TRANSACTIONAL OUTBOX",
                Style::default().fg(BRAND).add_modifier(Modifier::BOLD),
            )));
            lines.push(stat_line("Pending", &c.outbox_pending.to_string(), WARN));
            lines.push(stat_line("Delivered", &c.outbox_delivered.to_string(), OK));
            lines.push(stat_line("Dead-Letter", &c.outbox_dead_letter.to_string(), CRIT));
        }
        None => {
            lines.push(Line::from(Span::styled(
                "  (no SQLite DB — pass --config or --sqlite-path)",
                Style::default().fg(MUTED),
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "BACKPRESSURE & GUARDS",
        Style::default().fg(BRAND).add_modifier(Modifier::BOLD),
    )));
    lines.push(stat_line(
        "Fail-open / Inline shed",
        &format!("{} / {}", m.inline_fail_open, m.inline_shed),
        WARN,
    ));
    lines.push(stat_line(
        "Tarpit shed (HTTP/SSH)",
        &format!("{} / {}", m.tarpit_shed, m.ssh_tarpit_shed),
        WARN,
    ));
    lines.push(stat_line(
        "Conn shed (HTTP/SSH)",
        &format!("{} / {}", m.http_connections_shed, m.ssh_connections_shed),
        CRIT,
    ));
    lines.push(stat_line(
        "PROXYv2 rej (HTTP/SSH)",
        &format!("{} / {}", m.proxy_v2_rejected, m.ssh_proxy_v2_rejected),
        CRIT,
    ));
    lines.push(stat_line(
        "TLS / Auth / Sanitizer",
        &format!("{} / {} / {}", m.tls_handshake_errors, m.ingest_auth_failed, m.ssh_sanitizer_blocked),
        DEMO,
    ));
    lines.push(stat_line("Persist Dropped", &m.persist_dropped.to_string(), CRIT));
    if let Some(check) = state.check_addr.as_deref() {
        lines.push(stat_line("Check Listener", check, OK));
    }

    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(card_block("CANARIES & HEALTH", OK)),
        area,
    );
}

/// Renders Tab 4 (`[4] Live Maze`): progress gauge, hidden comment, sparkline, cost card, hop log.
pub(crate) fn render_maze(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(5),
        Constraint::Length(5),
        Constraint::Min(4),
    ])
    .split(area);

    let Some(maze) = &state.maze else {
        let msg = vec![
            Line::from(Span::styled(
                "LIVE ZERO-LLM MAZE STANDBY",
                Style::default().fg(DEMO).add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "Run 'haldir top --demo' to watch a real AI scraper trip a hidden HTML comment",
                Style::default().fg(FG),
            )),
            Line::from(Span::styled(
                "and crawl 90 deterministic fake pages with 0 LLM calls and 1 upstream hit.",
                Style::default().fg(Color::Gray),
            )),
        ];
        frame.render_widget(Paragraph::new(msg).block(card_block("LIVE MAZE", DEMO)), area);
        return;
    };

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
        .block(card_block(&gauge_title, DEMO))
        .ratio(ratio)
        .gauge_style(Style::default().fg(if state.demo_done { OK } else { DEMO }).bg(Color::Black))
        .label(Span::styled(
            format!(
                "step {}/{} ({:.0}%) · {} unexplored fake links",
                maze.step,
                maze.total_steps,
                ratio * 100.0,
                maze.remaining_fake_links
            ),
            Style::default().fg(FG).add_modifier(Modifier::BOLD),
        ));
    frame.render_widget(gauge, chunks[0]);

    let comment_lines = vec![
        Line::from(vec![
            Span::styled("HTML BAIT   ", Style::default().fg(WARN).add_modifier(Modifier::BOLD)),
            Span::styled(
                maze.bait_comment.as_deref().unwrap_or("(pending initial GET /docs...)"),
                Style::default().fg(FG),
            ),
        ]),
        Line::from(vec![
            Span::styled("ENTRY TRAP  ", Style::default().fg(DEMO).add_modifier(Modifier::BOLD)),
            Span::styled(maze.entry_trap_path.as_deref().unwrap_or("-"), Style::default().fg(BRAND)),
        ]),
        Line::from(vec![
            Span::styled("LAST HOP    ", Style::default().fg(OK).add_modifier(Modifier::BOLD)),
            Span::styled(maze.last_node_path.as_deref().unwrap_or("-"), Style::default().fg(FG)),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(comment_lines)
            .wrap(Wrap { trim: true })
            .block(card_block("CAPTURED TRAP & COORDINATES", WARN)),
        chunks[1],
    );

    let mid = Layout::horizontal([Constraint::Percentage(58), Constraint::Percentage(42)]).split(chunks[2]);
    let data: Vec<u64> = state.sparkline.iter().copied().collect();
    let spark = Sparkline::default()
        .block(card_block("DISCOVERED FAKE LINKS (GROWTH)", BRAND))
        .data(&data)
        .style(Style::default().fg(BRAND));
    frame.render_widget(spark, mid[0]);

    let cost_lines = vec![
        stat_line("ZERO LLM CALLS", &maze.llm_calls.to_string(), OK),
        stat_line("REAL UPSTREAM HITS", &maze.upstream_hits.to_string(), WARN),
        stat_line("REQUESTS ABSORBED", &maze.step.to_string(), DEMO),
    ];
    frame.render_widget(Paragraph::new(cost_lines).block(card_block("COST ASYMMETRY", OK)), mid[1]);

    let total = state.demo_hop_log.len();
    let inner_h = usize::from(chunks[3].height.saturating_sub(2)).max(1);
    let view_start = if state.demo_done {
        state.hop_scroll.min(total.saturating_sub(inner_h))
    } else {
        total.saturating_sub(inner_h)
    };
    let shown_end = view_start.saturating_add(inner_h).min(total);
    let hop_title = if total == 0 {
        "LIVE HOP LOG".to_owned()
    } else {
        format!("LIVE HOP LOG  [hops {}-{} of {total}]", view_start.saturating_add(1), shown_end)
    };
    let hop_items: Vec<ListItem<'_>> = if total == 0 {
        vec![ListItem::new(Line::from(Span::styled("  Waiting for first trap hop...", Style::default().fg(MUTED))))]
    } else {
        state
            .demo_hop_log
            .iter()
            .skip(view_start)
            .take(inner_h)
            .map(|h| ListItem::new(Line::from(Span::styled(format!("  ▸ {h}"), Style::default().fg(FG)))))
            .collect()
    };
    frame.render_widget(List::new(hop_items).block(card_block(&hop_title, BRAND)), chunks[3]);
}

fn stat_line(label: &str, value: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {label:<24} "), Style::default().fg(Color::Gray)),
        Span::styled(value.to_owned(), Style::default().fg(color).add_modifier(Modifier::BOLD)),
    ])
}

fn compact_bar(val: u64, peak: u64, width: usize) -> String {
    let filled = usize::try_from(val.saturating_mul(width as u64).checked_div(peak).unwrap_or(0))
        .unwrap_or(width)
        .min(width);
    format!("{}{}", "█".repeat(filled), "░".repeat(width.saturating_sub(filled)))
}
