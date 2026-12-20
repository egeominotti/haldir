use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph};

use super::discovery::{format_clock_hms, format_elapsed};
use super::modals::{render_confirm_modal, render_detail_modal, render_help_modal};
use super::mouse::FooterAction;
use super::state::{ActiveTab, EventRow, TuiState};
use super::tab_bans::render_bans;
use super::tab_maze::render_maze;
use super::tabs_detail::render_traps;
use super::tabs_primary::render_overview;

pub(crate) const BRAND: Color = Color::White;
pub(crate) const SUBTLE: Color = Color::Gray;
pub(crate) const MUTED: Color = Color::DarkGray;
pub(crate) const FG: Color = Color::White;
pub(crate) const DEMO: Color = Color::White;
pub(crate) const OK: Color = Color::Green;
pub(crate) const WARN: Color = Color::Yellow;
pub(crate) const CRIT: Color = Color::Red;

pub(crate) const OFFLINE_BANNER: &str =
    "OFFLINE — start with 'haldir run --config haldir.toml' or try 'haldir top --demo'";

/// Renders the full interactive `haldir top` layout onto a `ratatui` frame.
pub fn render_root(frame: &mut Frame<'_>, state: &mut TuiState) {
    state.hitboxes.reset_frame();
    let area = frame.area();
    if area.width < 20 || area.height < 8 {
        let msg = Paragraph::new("Terminal too small (min 20x8). Resize or press q.")
            .style(Style::default().fg(WARN));
        frame.render_widget(msg, area);
        return;
    }

    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(1),
        Constraint::Min(4),
        Constraint::Length(1),
    ])
    .split(area);

    let [header_area, tab_area, body_area, footer_area] =
        [chunks[0], chunks[1], chunks[2], chunks[3]];

    render_header(frame, header_area, state);
    render_tab_bar(frame, tab_area, state);

    match state.tab {
        ActiveTab::Overview => render_overview(frame, body_area, state),
        ActiveTab::Bans => render_bans(frame, body_area, state),
        ActiveTab::Traps => render_traps(frame, body_area, state),
        ActiveTab::Maze => render_maze(frame, body_area, state),
    }

    render_footer(frame, footer_area, state);
    if state.confirm_unban.is_some() || state.confirm_requeue {
        render_confirm_modal(frame, area, state);
    } else if state.show_help {
        render_help_modal(frame, area, state);
    } else if state.show_detail {
        render_detail_modal(frame, area, state);
    }
}

fn title_line(title: &str, border_color: Color) -> Line<'_> {
    let is_alert = border_color == CRIT || border_color == WARN || border_color == OK;
    let title_color = if is_alert { border_color } else { BRAND };
    Line::from(vec![
        Span::styled(" // ", Style::default().fg(SUBTLE)),
        Span::styled(title, Style::default().fg(title_color).add_modifier(Modifier::BOLD)),
        Span::raw(" "),
    ])
}

pub(crate) fn card_block(title: &str, border_color: Color) -> Block<'_> {
    Block::default().borders(Borders::ALL).border_type(BorderType::Plain)
        .border_style(Style::default().fg(border_color)).title(title_line(title, border_color))
}

pub(crate) fn double_block(title: &str, border_color: Color) -> Block<'_> {
    Block::default().borders(Borders::ALL).border_type(BorderType::Double)
        .border_style(Style::default().fg(border_color)).title(title_line(title, border_color))
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let (badge, badge_color) = if state.is_demo {
        ("◆ DEMO", DEMO)
    } else if state.online {
        ("● LIVE", OK)
    } else {
        ("○ OFFLINE", CRIT)
    };
    let uptime = format_elapsed(state.last_updated_ms.saturating_sub(state.started_at_ms) / 1_000);
    let clock = format_clock_hms(state.last_updated_ms);
    let refresh = if state.is_demo {
        if state.demo_done { "done".to_owned() } else { format!("{}ms/hop", state.interval_ms) }
    } else {
        format!("{}ms", state.interval_ms)
    };

    let mut left_spans = vec![
        Span::styled("[>] HALDIR", Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
        Span::styled(" :: ", Style::default().fg(MUTED)),
        Span::styled(badge, Style::default().fg(badge_color).add_modifier(Modifier::BOLD)),
        Span::styled(" :: ", Style::default().fg(MUTED)),
        Span::styled(state.mode_label.as_str(), Style::default().fg(FG)),
        Span::styled(" :: ", Style::default().fg(MUTED)),
        Span::styled(format!("up {uptime} ({refresh})"), Style::default().fg(SUBTLE)),
    ];
    if state.paused {
        left_spans.push(Span::raw("  "));
        left_spans.push(Span::styled(
            " PAUSED ",
            Style::default().fg(Color::Black).bg(WARN).add_modifier(Modifier::BOLD),
        ));
    }

    let inner_cols = Layout::horizontal([Constraint::Min(10), Constraint::Length(12)]);
    let block = double_block("PERIMETER TELEMETRY", BRAND);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let cols = inner_cols.split(inner);
    frame.render_widget(Paragraph::new(Line::from(left_spans)), cols[0]);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(clock, Style::default().fg(BRAND))))
            .alignment(Alignment::Right),
        cols[1],
    );
}

fn render_tab_bar(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let mut spans = Vec::with_capacity(ActiveTab::ALL.len().saturating_mul(2));
    let mut x = area.x;
    for (i, tab) in ActiveTab::ALL.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" :: ", Style::default().fg(MUTED)));
            x = x.saturating_add(4);
        }
        let text = format!(" [{}] ", tab.label());
        let w = u16::try_from(text.chars().count()).unwrap_or(14);
        if x < area.x.saturating_add(area.width) {
            let clamped = w.min(area.x.saturating_add(area.width).saturating_sub(x));
            state.hitboxes.tab_rects.push((*tab, Rect::new(x, area.y, clamped, 1)));
        }
        x = x.saturating_add(w);
        let style = if *tab == state.tab {
            Style::default().fg(Color::Black).bg(BRAND).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(SUBTLE)
        };
        spans.push(Span::styled(text, style));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let spans = if state.search_editing {
        vec![
            key_span("[Type]"),
            Span::styled(" Query ", Style::default().fg(SUBTLE)),
            key_span("[Enter]"),
            Span::styled(" Apply ", Style::default().fg(SUBTLE)),
            key_span("[Esc]"),
            Span::styled(" Cancel", Style::default().fg(SUBTLE)),
        ]
    } else {
        let op_btn = if state.tab == ActiveTab::Traps {
            ("[x]", " Requeue ", FooterAction::Requeue)
        } else {
            ("[u]", " Unban ", FooterAction::Unban)
        };
        let items: [(&str, &str, FooterAction); 8] = [
            ("[/]", " Search ", FooterAction::Search),
            ("[f]", " Filter ", FooterAction::Filter),
            ("[Enter]", " Inspect ", FooterAction::Inspect),
            op_btn,
            ("[e]", " Export ", FooterAction::Export),
            ("[Spc]", " Pause ", FooterAction::Pause),
            ("[?]", " Help ", FooterAction::Help),
            ("[q]", " Quit", FooterAction::Quit),
        ];
        let mut out = Vec::with_capacity(items.len().saturating_mul(2));
        let mut x = area.x;
        let max_x = area.x.saturating_add(area.width);
        for (k, lbl, act) in items {
            let w = u16::try_from(k.chars().count().saturating_add(lbl.chars().count())).unwrap_or(10);
            if x < max_x {
                let cw = w.min(max_x.saturating_sub(x));
                state.hitboxes.footer_buttons.push((Rect::new(x, area.y, cw, 1), act));
            }
            x = x.saturating_add(w);
            out.push(key_span(k));
            out.push(Span::styled(lbl, Style::default().fg(SUBTLE)));
        }
        out
    };

    if let Some(toast) = state.active_toast(state.last_updated_ms) {
        let toast_w = u16::try_from(toast.chars().count().saturating_add(2))
            .unwrap_or(28).min(area.width / 2).max(8);
        let cols = Layout::horizontal([Constraint::Min(10), Constraint::Length(toast_w)]).split(area);
        frame.render_widget(Paragraph::new(Line::from(spans)), cols[0]);
        let badge = Span::styled(format!(" {toast} "), Style::default().fg(Color::Black).bg(OK).add_modifier(Modifier::BOLD));
        frame.render_widget(Paragraph::new(Line::from(badge)).alignment(Alignment::Right), cols[1]);
    } else {
        frame.render_widget(Paragraph::new(Line::from(spans)), area);
    }
}

fn key_span(label: &str) -> Span<'_> {
    Span::styled(label, Style::default().fg(BRAND).add_modifier(Modifier::BOLD))
}

pub(crate) fn hero_line(value: &str, unit: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(value.to_owned(), Style::default().fg(color).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" {unit}"), Style::default().fg(MUTED)),
    ])
}

pub(crate) fn kv_line(k1: &str, v1: u64, c1: Color, k2: &str, v2: u64, c2: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{k1}:"), Style::default().fg(SUBTLE)),
        Span::styled(format!("{v1:<4} "), Style::default().fg(c1).add_modifier(Modifier::BOLD)),
        Span::styled(format!("{k2}:"), Style::default().fg(SUBTLE)),
        Span::styled(v2.to_string(), Style::default().fg(c2).add_modifier(Modifier::BOLD)),
    ])
}

pub(crate) fn stat_line(label: &str, value: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {label:<24} "), Style::default().fg(SUBTLE)),
        Span::styled(value.to_owned(), Style::default().fg(color).add_modifier(Modifier::BOLD)),
    ])
}

pub(crate) fn viewport_window(total: usize, cursor: usize, height: usize) -> (usize, usize, usize) {
    let inner_h = height.max(1);
    let selected = cursor.min(total.saturating_sub(1));
    let start = if selected >= inner_h { selected.saturating_add(1).saturating_sub(inner_h) } else { 0 };
    let end = start.saturating_add(inner_h).min(total);
    (selected, start, end)
}

pub(crate) fn event_list_item(ev: &EventRow, selected: bool) -> ListItem<'_> {
    let prefix = if selected { "▸ " } else { "  " };
    let shadow = if ev.shadow_mode { " [shadow]" } else { "" };
    if selected {
        let inv = Style::default().fg(Color::Black).bg(BRAND).add_modifier(Modifier::BOLD);
        let inv_plain = Style::default().fg(Color::Black).bg(BRAND);
        return ListItem::new(Line::from(vec![
            Span::styled(prefix, inv),
            Span::styled(format!("{} ", ev.time), inv_plain),
            Span::styled(format!("[{}]{shadow} ", ev.decision), inv),
            Span::styled(format!("{} ", ev.actor_class), inv),
            Span::styled(format!("{} ", ev.actor), inv_plain),
            Span::styled(ev.reason.as_str(), inv_plain),
        ]))
        .style(inv_plain);
    }
    let color = decision_color(&ev.decision);
    ListItem::new(Line::from(vec![
        Span::styled(prefix, Style::default().fg(MUTED)),
        Span::styled(format!("{} ", ev.time), Style::default().fg(MUTED)),
        Span::styled(
            format!("[{}]{shadow} ", ev.decision),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("{} ", ev.actor_class), Style::default().fg(BRAND)),
        Span::styled(format!("{} ", ev.actor), Style::default().fg(FG)),
        Span::styled(ev.reason.as_str(), Style::default().fg(SUBTLE)),
    ]))
}

pub(crate) fn decision_color(decision: &str) -> Color {
    let d = decision.to_ascii_lowercase();
    if d.contains("drop") || d.contains("block") || d.contains("isolate") {
        CRIT
    } else if d.contains("revoke") || d.contains("audit") || d.contains("waf") {
        WARN
    } else if d.contains("allow") || d.contains("pass") {
        OK
    } else {
        BRAND
    }
}
