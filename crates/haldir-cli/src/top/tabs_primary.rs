use std::collections::BTreeSet;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{List, ListItem, Paragraph, Sparkline};

use super::filters::render_filter_bar;
use super::state::TuiState;
use super::ui::{
    BRAND, CRIT, MUTED, OFFLINE_BANNER, OK, SUBTLE, WARN, card_block, double_block,
    event_list_item, hero_line, kv_line, viewport_window,
};

/// Renders Tab 1 (`[1] Overview`): KPI cards, activity sparkline, filter bar, and event stream.
pub(crate) fn render_overview(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let show_offline = !state.online && !state.is_demo;
    let show_filter = state.has_active_filter();
    let show_campaigns = !state.campaigns.is_empty();
    let m = &state.metrics;
    let show_sentinel = m.sentinel_connected.is_some()
        || m.sentinel_events_sent > 0
        || m.sentinel_events_dropped > 0
        || m.sentinel_verdicts > 0
        || m.sentinel_verdict_rejected > 0;
    let kpi_height = if area.width >= 78 { 6 } else { 12 };
    let mut constraints = Vec::with_capacity(7);
    if show_offline {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Length(kpi_height));
    constraints.push(Constraint::Length(4));
    if show_filter {
        constraints.push(Constraint::Length(1));
    }
    if show_campaigns {
        constraints.push(Constraint::Length(1));
    }
    if show_sentinel {
        constraints.push(Constraint::Length(1));
    }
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
    if show_filter {
        render_filter_bar(frame, rows[idx], state);
        idx += 1;
    }
    if show_campaigns {
        render_campaign_alert_line(frame, rows[idx], state);
        idx += 1;
    }
    if show_sentinel {
        let up = m.sentinel_connected.is_some_and(|v| v > 0.0);
        let badge_col = if up { OK } else { WARN };
        let line = Line::from(vec![
            Span::styled(" Sentinel: ", Style::default().fg(Color::Black).bg(badge_col).add_modifier(Modifier::BOLD)),
            Span::styled(
                format!(
                    " {}  sent={}  drop={}  verdicts={}  rej={}",
                    if up { "UP" } else { "DOWN" },
                    m.sentinel_events_sent, m.sentinel_events_dropped, m.sentinel_verdicts, m.sentinel_verdict_rejected
                ),
                Style::default().fg(badge_col),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), rows[idx]);
        idx += 1;
    }
    render_event_stream(frame, rows[idx], state);
}

fn render_campaign_alert_line(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let total = state.campaigns.len();
    let critical = state.campaigns.iter().filter(|c| c.severity == "critical").count();
    let layers: BTreeSet<&str> =
        state.campaigns.iter().flat_map(|c| c.layers.iter().map(|l| l.as_str())).collect();
    let layer_list = layers.into_iter().collect::<Vec<_>>().join(", ");
    let badge_bg = if critical > 0 { CRIT } else { WARN };
    let text_col = if critical > 0 { CRIT } else { WARN };
    let line = Line::from(vec![
        Span::styled(" ! ", Style::default().fg(Color::Black).bg(badge_bg).add_modifier(Modifier::BOLD)),
        Span::styled(
            format!(" CAMPAIGNS: {total} coordinated ({critical} critical) · layers: {layer_list}"),
            Style::default().fg(text_col).add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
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
    let rate_line = if state.is_demo {
        Line::from(Span::styled("demo maze tarpit live", Style::default().fg(MUTED)))
    } else {
        Line::from(vec![
            Span::styled(
                format!("{:.1} req/s", state.current_rps),
                Style::default().fg(BRAND).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" live", Style::default().fg(OK)),
        ])
    };
    let block_col = if m.check_block > 0 { CRIT } else { SUBTLE };
    let rehyd_col = if m.rehydrated_enforcements > 0 { WARN } else { SUBTLE };
    let lines = vec![
        hero_line(&state.total_decisions().to_string(), "total", BRAND),
        kv_line("allow", m.check_allow, BRAND, "block", m.check_block, block_col),
        kv_line("tarpit", state.effective_tarpit(), BRAND, "rehyd", m.rehydrated_enforcements, rehyd_col),
        rate_line,
    ];
    frame.render_widget(Paragraph::new(lines).block(card_block("DECISIONS", SUBTLE)), area);
}

fn render_traps_card(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let canary_label = if state.is_demo { "html" } else { "cnry" };
    let zwaf_col = if m.waf_detections > 0 { CRIT } else { SUBTLE };
    let decoy_col = if m.decoy_service_events > 0 { WARN } else { SUBTLE };
    let api_col = if m.internal_api_decoys > 0 { WARN } else { SUBTLE };
    let ssh_total = m.ssh_tarpit_sessions.saturating_add(m.ssh_lateral_movement);
    let waf_expl = m.waf_bridge_alerts.saturating_add(m.exploit_traps);
    let waf_col = if waf_expl > 0 { CRIT } else { SUBTLE };
    let lines = vec![
        hero_line(&state.total_traps().to_string(), "trips", BRAND),
        kv_line(canary_label, state.effective_canary_trips(), BRAND, "z-waf", m.waf_detections, zwaf_col),
        kv_line("decoy", m.decoy_service_events, decoy_col, "api", m.internal_api_decoys, api_col),
        kv_line("ssh", ssh_total, BRAND, "waf", waf_expl, waf_col),
    ];
    frame.render_widget(Paragraph::new(lines).block(card_block("TRAPS HIT", SUBTLE)), area);
}

fn render_maze_card(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let lines = match &state.maze {
        Some(mz) => vec![
            hero_line(&format!("{}/{}", mz.step, mz.total_steps), "step", if state.demo_done { OK } else { BRAND }),
            kv_line("links", mz.remaining_fake_links as u64, BRAND, "up", mz.upstream_hits, if mz.upstream_hits > 1 { WARN } else { SUBTLE }),
            Line::from(vec![
                Span::styled("LLM calls: ", Style::default().fg(SUBTLE)),
                Span::styled(mz.llm_calls.to_string(), Style::default().fg(OK).add_modifier(Modifier::BOLD)),
                Span::styled(" (zero-LLM)", Style::default().fg(MUTED)),
            ]),
            Line::from(Span::styled("press [4] for live maze", Style::default().fg(MUTED))),
        ],
        None => {
            let trapped = state.bans.iter().filter(|b| b.action == "tarpit_ip").count() as u64;
            let shed_col = if state.metrics.tarpit_shed > 0 { WARN } else { SUBTLE };
            vec![
                hero_line(&state.metrics.check_tarpit.to_string(), "tarpit", BRAND),
                kv_line("act", trapped, if trapped > 0 { WARN } else { BRAND }, "shed", state.metrics.tarpit_shed, shed_col),
                Line::from(Span::styled("0 LLM calls (Tier-0)", Style::default().fg(OK))),
                Line::from(Span::styled("press [4] for tarpit tab", Style::default().fg(MUTED))),
            ]
        }
    };
    frame.render_widget(Paragraph::new(lines).block(card_block("AI MAZE", SUBTLE)), area);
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
                kv_line("trips", c.canary_trips, BRAND, "bans", st.active_enforcements as u64, if st.active_enforcements > 0 { CRIT } else { SUBTLE }),
                kv_line("pend", c.outbox_pending, if c.outbox_pending > 0 { WARN } else { SUBTLE }, "dlvr", c.outbox_delivered, BRAND),
                kv_line("dead", c.outbox_dead_letter, if c.outbox_dead_letter > 0 { CRIT } else { SUBTLE }, "rev", revoked, if revoked > 0 { WARN } else { SUBTLE }),
            ]
        }
        None => vec![
            hero_line(if state.online { "NO DB" } else { "DOWN" }, "sqlite", if state.online { WARN } else { CRIT }),
            kv_line("f_open", m.inline_fail_open, if m.inline_fail_open > 0 { WARN } else { SUBTLE }, "shed", shed, if shed > 0 { CRIT } else { SUBTLE }),
            Line::from(Span::styled("pass --sqlite-path or", Style::default().fg(MUTED))),
            Line::from(Span::styled("--config haldir.toml", Style::default().fg(MUTED))),
        ],
    };
    let border = if !state.online && !state.is_demo { CRIT } else { SUBTLE };
    frame.render_widget(Paragraph::new(lines).block(card_block("STORAGE & HEALTH", border)), area);
}

fn render_activity_sparkline(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let data: Vec<u64> = state.sparkline.iter().copied().collect();
    let title = if state.is_demo {
        let peak = data.iter().copied().max().unwrap_or(0);
        let last = data.last().copied().unwrap_or(0);
        format!("{}  [now:{last} peak:{peak}]", state.sparkline_title)
    } else {
        format!(
            "{}  [rate:{:.1}/s peak:{:.1}/s]",
            state.sparkline_title, state.current_rps, state.peak_rps
        )
    };
    let spark = Sparkline::default()
        .block(card_block(&title, SUBTLE))
        .data(&data)
        .style(Style::default().fg(BRAND).bg(Color::Black));
    frame.render_widget(spark, area);
}

fn render_event_stream(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let filtered = state.filtered_events();
    let total = state.events.len();
    let shown = filtered.len();
    let inner_h = usize::from(area.height.saturating_sub(2)).max(1);
    let (selected, start, end) = viewport_window(shown, state.event_scroll, inner_h);
    let title = if shown == 0 && total == 0 {
        "LIVE EVENT STREAM (newest first)".to_owned()
    } else if state.has_active_filter() {
        format!("LIVE EVENT STREAM  [{shown}/{total} filtered · Click/Enter inspect · u unban]")
    } else {
        format!(
            "LIVE EVENT STREAM  [{}-{} of {shown} · newest first · Click/Enter inspect · u unban]",
            start.saturating_add(1),
            end
        )
    };

    let items: Vec<ListItem<'_>> = if shown == 0 {
        let hint = if total > 0 {
            "  No events match the active filter/search (press 'c' to clear).".to_owned()
        } else if let Some(err) = state.error_note.as_deref() {
            format!("  No events yet · last poll error: {err}")
        } else {
            "  Waiting for telemetry events...".to_owned()
        };
        vec![ListItem::new(Line::from(Span::styled(hint, Style::default().fg(MUTED))))]
    } else {
        filtered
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
}
