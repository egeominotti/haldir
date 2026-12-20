use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph, Tabs};

use super::discovery::{format_clock_hms, format_elapsed};
use super::modals::{render_detail_modal, render_help_modal};
use super::state::{ActiveTab, EventRow, TuiState};
use super::tab_bans::render_bans;
use super::tab_maze::render_maze;
use super::tabs_detail::render_traps;
use super::tabs_primary::render_overview;

pub(crate) const BRAND: Color = Color::Cyan;
pub(crate) const OK: Color = Color::Green;
pub(crate) const WARN: Color = Color::Yellow;
pub(crate) const CRIT: Color = Color::Red;
pub(crate) const DEMO: Color = Color::Magenta;
pub(crate) const MUTED: Color = Color::DarkGray;
pub(crate) const FG: Color = Color::White;

pub(crate) const OFFLINE_BANNER: &str =
    "OFFLINE — start with 'haldir run --config haldir.toml' or try 'haldir top --demo'";

/// Renders the full interactive `haldir top` layout onto a `ratatui` frame.
pub fn render_root(frame: &mut Frame<'_>, state: &mut TuiState) {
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
    render_tab_bar(frame, tab_area, state.tab);

    match state.tab {
        ActiveTab::Overview => render_overview(frame, body_area, state),
        ActiveTab::Bans => render_bans(frame, body_area, state),
        ActiveTab::Traps => render_traps(frame, body_area, state),
        ActiveTab::Maze => render_maze(frame, body_area, state),
    }

    render_footer(frame, footer_area, state);
    if state.show_help {
        render_help_modal(frame, area);
    } else if state.show_detail {
        render_detail_modal(frame, area, state);
    }
}

pub(crate) fn card_block(title: &str, border_color: Color) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(border_color).add_modifier(Modifier::BOLD),
        ))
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
        Span::styled("[>] HALDIR ", Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
        Span::styled(badge, Style::default().fg(badge_color).add_modifier(Modifier::BOLD)),
        Span::styled("  ·  ", Style::default().fg(MUTED)),
        Span::styled(state.mode_label.as_str(), Style::default().fg(FG)),
        Span::styled("  ·  ", Style::default().fg(MUTED)),
        Span::styled(format!("up {uptime} ({refresh})"), Style::default().fg(Color::Gray)),
    ];
    if state.paused {
        left_spans.push(Span::raw("  "));
        left_spans.push(Span::styled(
            " PAUSED ",
            Style::default().fg(Color::Black).bg(WARN).add_modifier(Modifier::BOLD),
        ));
    }

    let inner_cols = Layout::horizontal([Constraint::Min(10), Constraint::Length(12)]);
    let block = card_block("PERIMETER TELEMETRY", BRAND);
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

fn render_tab_bar(frame: &mut Frame<'_>, area: Rect, active: ActiveTab) {
    let titles: Vec<Line<'_>> = ActiveTab::ALL
        .iter()
        .map(|tab| {
            let text = format!(" [{}] ", tab.label());
            if *tab == active {
                Line::from(Span::styled(
                    text,
                    Style::default().fg(Color::Black).bg(BRAND).add_modifier(Modifier::BOLD),
                ))
            } else {
                Line::from(Span::styled(text, Style::default().fg(Color::Gray)))
            }
        })
        .collect();
    let tabs = Tabs::new(titles)
        .select(active.index())
        .divider(Span::styled(" ", Style::default().fg(MUTED)))
        .highlight_style(Style::default().fg(Color::Black).bg(BRAND).add_modifier(Modifier::BOLD));
    frame.render_widget(tabs, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let spans = if state.search_editing {
        vec![
            key_span("[Type]"),
            Span::styled(" Search query  ", Style::default().fg(Color::Gray)),
            key_span("[Backspace]"),
            Span::styled(" Delete  ", Style::default().fg(Color::Gray)),
            key_span("[Enter]"),
            Span::styled(" Apply  ", Style::default().fg(Color::Gray)),
            key_span("[Esc]"),
            Span::styled(" Clear & Cancel", Style::default().fg(Color::Gray)),
        ]
    } else {
        vec![
            key_span("[1-4/Tab]"),
            Span::styled(" Tabs  ", Style::default().fg(Color::Gray)),
            key_span("[/]"),
            Span::styled(" Search  ", Style::default().fg(Color::Gray)),
            key_span("[f]"),
            Span::styled(" Filter  ", Style::default().fg(Color::Gray)),
            key_span("[Enter]"),
            Span::styled(" Inspect  ", Style::default().fg(Color::Gray)),
            key_span("[e]"),
            Span::styled(" Export  ", Style::default().fg(Color::Gray)),
            key_span("[?]"),
            Span::styled(" Help  ", Style::default().fg(Color::Gray)),
            key_span("[q]"),
            Span::styled(" Quit", Style::default().fg(Color::Gray)),
        ]
    };

    if let Some(toast) = state.active_toast(state.last_updated_ms) {
        let toast_w = u16::try_from(toast.chars().count().saturating_add(2))
            .unwrap_or(28)
            .min(area.width / 2)
            .max(8);
        let cols = Layout::horizontal([Constraint::Min(10), Constraint::Length(toast_w)]).split(area);
        frame.render_widget(Paragraph::new(Line::from(spans)), cols[0]);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!(" {toast} "),
                Style::default().fg(Color::Black).bg(OK).add_modifier(Modifier::BOLD),
            )))
            .alignment(Alignment::Right),
            cols[1],
        );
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
        Span::styled(format!("{k1}:"), Style::default().fg(Color::Gray)),
        Span::styled(format!("{v1:<4} "), Style::default().fg(c1).add_modifier(Modifier::BOLD)),
        Span::styled(format!("{k2}:"), Style::default().fg(Color::Gray)),
        Span::styled(v2.to_string(), Style::default().fg(c2).add_modifier(Modifier::BOLD)),
    ])
}

pub(crate) fn stat_line(label: &str, value: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {label:<24} "), Style::default().fg(Color::Gray)),
        Span::styled(value.to_owned(), Style::default().fg(color).add_modifier(Modifier::BOLD)),
    ])
}

pub(crate) fn viewport_window(total: usize, cursor: usize, height: usize) -> (usize, usize, usize) {
    let inner_h = height.max(1);
    let selected = cursor.min(total.saturating_sub(1));
    let start = if selected >= inner_h {
        selected.saturating_add(1).saturating_sub(inner_h)
    } else {
        0
    };
    let end = start.saturating_add(inner_h).min(total);
    (selected, start, end)
}

pub(crate) fn event_list_item(ev: &EventRow, selected: bool) -> ListItem<'_> {
    let prefix = if selected { "▸ " } else { "  " };
    let color = decision_color(&ev.decision);
    let shadow = if ev.shadow_mode { " [shadow]" } else { "" };
    let item = ListItem::new(Line::from(vec![
        Span::styled(prefix, Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
        Span::styled(format!("{} ", ev.time), Style::default().fg(MUTED)),
        Span::styled(
            format!("[{}]{shadow} ", ev.decision),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("{} ", ev.actor_class), Style::default().fg(BRAND)),
        Span::styled(format!("{} ", ev.actor), Style::default().fg(FG)),
        Span::styled(ev.reason.as_str(), Style::default().fg(Color::Gray)),
    ]));
    if selected { item.style(Style::default().bg(Color::DarkGray)) } else { item }
}

pub(crate) fn decision_color(decision: &str) -> Color {
    let d = decision.to_ascii_lowercase();
    if d.contains("drop") || d.contains("block") || d.contains("isolate") {
        CRIT
    } else if d.contains("tarpit") {
        DEMO
    } else if d.contains("revoke") || d.contains("audit") {
        WARN
    } else if d.contains("waf") {
        BRAND
    } else if d.contains("allow") || d.contains("pass") {
        OK
    } else {
        FG
    }
}
