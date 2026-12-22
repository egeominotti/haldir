use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::state::TuiState;
use super::ui::{
    BRAND, CRIT, MUTED, OK, SUBTLE, WARN, card_block, compact_num, fit_title, hero_line, kv_line,
};

/// Renders the four Overview cards, side by side or two by two on narrow terminals.
pub(crate) fn render_kpi_cards(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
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
    let w = area.width.saturating_sub(2);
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
        kv_line(w, ("allow", m.check_allow, BRAND), ("block", m.check_block, block_col)),
        kv_line(w, ("tarpit", state.effective_tarpit(), BRAND), ("rehyd", m.rehydrated_enforcements, rehyd_col)),
        rate_line,
    ];
    frame.render_widget(Paragraph::new(lines).block(card_block("DECISIONS", SUBTLE)), area);
}

fn render_traps_card(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let w = area.width.saturating_sub(2);
    let hot = |n: u64, color: Color| if n > 0 { color } else { SUBTLE };
    let canary_label = if state.is_demo { "html" } else { "cnry" };
    let ssh_total = m.ssh_tarpit_sessions.saturating_add(m.ssh_lateral_movement);
    let waf_expl = m.waf_bridge_alerts.saturating_add(m.exploit_traps);
    let dlp = m.response_dlp_blocks;
    let mut hero = hero_line(&state.total_traps().to_string(), "trips", BRAND);
    hero.push_span(Span::styled("  dlp:", Style::default().fg(SUBTLE)));
    hero.push_span(Span::styled(
        compact_num(dlp),
        Style::default().fg(hot(dlp, CRIT)).add_modifier(Modifier::BOLD),
    ));
    let lines = vec![
        hero,
        kv_line(w, (canary_label, state.effective_canary_trips(), BRAND), ("z-waf", m.waf_detections, hot(m.waf_detections, CRIT))),
        kv_line(w, ("decoy", m.decoy_service_events, hot(m.decoy_service_events, WARN)), ("api", m.internal_api_decoys, hot(m.internal_api_decoys, WARN))),
        kv_line(w, ("ssh", ssh_total, BRAND), ("waf", waf_expl, hot(waf_expl, CRIT))),
    ];
    frame.render_widget(Paragraph::new(lines).block(card_block("TRAPS HIT", SUBTLE)), area);
}

/// The tarpit is meant to run without a model, so any call is worth noticing.
pub(crate) fn llm_calls_line(calls: u64) -> Line<'static> {
    let color = if calls == 0 { OK } else { WARN };
    Line::from(vec![
        Span::styled("LLM calls: ", Style::default().fg(SUBTLE)),
        Span::styled(calls.to_string(), Style::default().fg(color).add_modifier(Modifier::BOLD)),
    ])
}

fn render_maze_card(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let w = area.width.saturating_sub(2);
    let lines = match &state.maze {
        Some(mz) => vec![
            hero_line(&format!("{}/{}", mz.step, mz.total_steps), "step", if state.demo_done { OK } else { BRAND }),
            kv_line(w, ("links", mz.remaining_fake_links as u64, BRAND), ("up", mz.upstream_hits, if mz.upstream_hits > 1 { WARN } else { SUBTLE })),
            llm_calls_line(mz.llm_calls),
            Line::from(Span::styled("[4] live maze", Style::default().fg(MUTED))),
        ],
        None => {
            let trapped = state.bans.iter().filter(|b| b.is_tarpit()).count() as u64;
            let shed = state.metrics.tarpit_shed;
            vec![
                hero_line(&state.metrics.check_tarpit.to_string(), "tarpit", BRAND),
                kv_line(w, ("act", trapped, if trapped > 0 { WARN } else { BRAND }), ("shed", shed, if shed > 0 { WARN } else { SUBTLE })),
                llm_calls_line(state.llm_calls()),
                Line::from(Span::styled("[4] tarpit tab", Style::default().fg(MUTED))),
            ]
        }
    };
    frame.render_widget(Paragraph::new(lines).block(card_block("AI MAZE", SUBTLE)), area);
}

fn render_health_card(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let w = area.width.saturating_sub(2);
    let hot = |n: u64, color: Color| if n > 0 { color } else { SUBTLE };
    let shed = m.inline_fail_open.saturating_add(m.tarpit_shed).saturating_add(m.inline_shed);
    let bans = state.bans.len() as u64;
    let down = !state.online && !state.is_demo && !state.connecting;
    let lines = match &state.store {
        Some(st) => {
            let c = st.counts;
            let revoked = c.canaries_total.saturating_sub(c.canaries_active);
            vec![
                hero_line(&format!("{}/{}", c.canaries_active, c.canaries_total), "canaries", BRAND),
                kv_line(w, ("trips", c.canary_trips, BRAND), ("bans", bans, hot(bans, CRIT))),
                kv_line(w, ("pend", c.outbox_pending, hot(c.outbox_pending, WARN)), ("dlvr", c.outbox_delivered, BRAND)),
                kv_line(w, ("dead", c.outbox_dead_letter, hot(c.outbox_dead_letter, CRIT)), ("rev", revoked, hot(revoked, WARN))),
            ]
        }
        None => vec![
            hero_line(if down { "DOWN" } else { "NO DB" }, "sqlite", if down { CRIT } else { WARN }),
            kv_line(w, ("f_open", m.inline_fail_open, hot(m.inline_fail_open, WARN)), ("shed", shed, hot(shed, CRIT))),
            kv_line(w, ("bans", bans, hot(bans, CRIT)), ("dlp", m.response_dlp_blocks, hot(m.response_dlp_blocks, CRIT))),
            Line::from(Span::styled("use --sqlite-path", Style::default().fg(MUTED))),
        ],
    };
    let title = fit_title(area.width, &["STORAGE & HEALTH".to_owned(), "HEALTH".to_owned()]);
    let border = if down { CRIT } else { SUBTLE };
    frame.render_widget(Paragraph::new(lines).block(card_block(&title, border)), area);
}
