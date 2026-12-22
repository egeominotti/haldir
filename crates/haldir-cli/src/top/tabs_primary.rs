use std::collections::BTreeSet;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{List, ListItem, Paragraph, Sparkline};

use super::filters::render_filter_bar;
use super::kpi_cards::render_kpi_cards;
use super::sanitize::clean_text;
use super::state::TuiState;
use super::ui::{
    BRAND, CRIT, MUTED, OFFLINE_HINT, OK, SUBTLE, WARN, card_block, double_block,
    event_list_item, fit_title, viewport_window,
};

/// Renders Tab 1 (`[1] Overview`): KPI cards, activity sparkline, filter bar, and event stream.
pub(crate) fn render_overview(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let show_offline = !state.online && !state.is_demo && !state.connecting;
    let show_filter = state.has_active_filter();
    let show_campaigns = !state.campaigns.is_empty();
    let sentinel = sentinel_status(state);
    let notes: Vec<&String> = state.startup_notes.iter().chain(&state.store_note).collect();
    let kpi_height = if area.width >= 78 { 6 } else { 12 };
    let mut constraints = Vec::with_capacity(7 + notes.len());
    if show_offline {
        constraints.push(Constraint::Length(1));
    }
    constraints.extend(notes.iter().map(|_| Constraint::Length(1)));
    constraints.push(Constraint::Length(kpi_height));
    constraints.push(Constraint::Length(4));
    if show_filter {
        constraints.push(Constraint::Length(1));
    }
    if show_campaigns {
        constraints.push(Constraint::Length(1));
    }
    if sentinel.is_some() {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(4));
    let rows = Layout::vertical(constraints).split(area);
    let mut idx = 0usize;

    if show_offline {
        let why = state.error_note.as_ref().map_or(String::new(), |reason| format!("{reason} — "));
        let text = format!("OFFLINE — {why}{OFFLINE_HINT}");
        frame.render_widget(alert_line(&text, CRIT), rows[idx]);
        idx += 1;
    }
    for note in notes {
        frame.render_widget(alert_line(note, WARN), rows[idx]);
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
    if let Some((up, text)) = sentinel {
        let color = if up { OK } else { WARN };
        let line = Line::from(vec![
            Span::styled(" Sentinel: ", Style::default().fg(Color::Black).bg(color).add_modifier(Modifier::BOLD)),
            Span::styled(format!(" {text}"), Style::default().fg(color)),
        ]);
        frame.render_widget(Paragraph::new(line), rows[idx]);
        idx += 1;
    }
    render_event_stream(frame, rows[idx], state);
}

/// Whether the edge sentinel is connected and what it did, or `None` when it is not in use.
pub(crate) fn sentinel_status(state: &TuiState) -> Option<(bool, String)> {
    let m = &state.metrics;
    let used = m.sentinel_connected.is_some()
        || m.sentinel_events_sent > 0
        || m.sentinel_events_dropped > 0
        || m.sentinel_verdicts > 0
        || m.sentinel_verdict_rejected > 0;
    let up = m.sentinel_connected.is_some_and(|v| v > 0.0);
    used.then(|| {
        let word = if up { "UP" } else { "DOWN" };
        (up, format!(
            "{word}  sent={}  drop={}  verdicts={}  rej={}",
            m.sentinel_events_sent, m.sentinel_events_dropped, m.sentinel_verdicts, m.sentinel_verdict_rejected
        ))
    })
}

fn alert_line(text: &str, badge: Color) -> Paragraph<'static> {
    Paragraph::new(Line::from(vec![
        Span::styled(" ! ", Style::default().fg(Color::Black).bg(badge).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" {}", clean_text(text)), Style::default().fg(WARN).add_modifier(Modifier::BOLD)),
    ]))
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

fn render_activity_sparkline(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    // One column per sample; when the box is narrower than the history, keep the newest.
    let columns = usize::from(area.width.saturating_sub(2));
    let skip = state.sparkline.len().saturating_sub(columns);
    let data: Vec<u64> = state.sparkline.iter().skip(skip).copied().collect();
    let title = if state.is_demo {
        let peak = data.iter().copied().max().unwrap_or(0);
        let last = data.last().copied().unwrap_or(0);
        format!("{}  [now:{last} peak:{peak}]", state.sparkline_title)
    } else {
        let rate = format!("[rate:{:.1}/s peak:{:.1}/s]", state.current_rps, state.peak_rps);
        fit_title(area.width, &[format!("{}  {rate}", state.sparkline_title), format!("REQUESTS {rate}"), rate])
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
    let (selected, start, end) = viewport_window(shown, state.event_scroll, inner_h, state.event_view.start);
    let range = format!("{}-{end}", start.saturating_add(1).min(end));
    let counts = if state.has_active_filter() {
        format!("{shown}/{total} filtered")
    } else {
        format!("{range} of {shown} · newest first")
    };
    let title = if total == 0 {
        "LIVE EVENT STREAM (newest first)".to_owned()
    } else {
        fit_title(area.width, &[
            format!("LIVE EVENT STREAM  [{counts} · Click/Enter inspect · u unban]"),
            format!("LIVE EVENT STREAM  [{counts}]"),
            format!("EVENTS [{counts}]"),
        ])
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
    state.event_view.start = start;
}
