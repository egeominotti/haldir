use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Tabs, Wrap};

use super::discovery::{format_clock_hms, format_elapsed};
use super::state::{ActiveTab, TuiState};
use super::tabs_detail::{render_maze, render_traps};
use super::tabs_primary::{render_bans, render_overview};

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
    let refresh_hint = if state.is_demo { "Replay" } else { "Refresh" };
    let spans = vec![
        key_span("[1-4/Tab]"),
        Span::styled(" Tabs  ", Style::default().fg(Color::Gray)),
        key_span("[↑↓/jk]"),
        Span::styled(" Scroll  ", Style::default().fg(Color::Gray)),
        key_span("[Space]"),
        Span::styled(
            if state.paused { " Resume  " } else { " Pause  " },
            Style::default().fg(Color::Gray),
        ),
        key_span("[r]"),
        Span::styled(format!(" {refresh_hint}  "), Style::default().fg(Color::Gray)),
        key_span("[?]"),
        Span::styled(" Help  ", Style::default().fg(Color::Gray)),
        key_span("[q/Esc]"),
        Span::styled(" Quit", Style::default().fg(Color::Gray)),
    ];
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn key_span(label: &str) -> Span<'_> {
    Span::styled(label, Style::default().fg(BRAND).add_modifier(Modifier::BOLD))
}

fn render_help_modal(frame: &mut Frame<'_>, area: Rect) {
    let popup = centered_rect(area, 72, 18);
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(BRAND))
        .style(Style::default().bg(Color::Black))
        .title(Span::styled(
            " HELP — Haldir Live Dashboard ",
            Style::default().fg(BRAND).add_modifier(Modifier::BOLD),
        ));
    let lines = vec![
        Line::from(Span::styled("NAVIGATION", Style::default().fg(WARN).add_modifier(Modifier::BOLD))),
        help_line("1 / 2 / 3 / 4", "Jump directly to Overview, Active Bans, Traps, or Live Maze"),
        help_line("Tab / Shift-Tab", "Cycle tabs forward or backward (also ← / → or h / l)"),
        help_line("↑ / ↓ or j / k", "Scroll events/hops or select active ban row"),
        help_line("PgUp / PgDn", "Jump 10 rows; Home/g and End/G jump to top/bottom"),
        help_line("Space", "Pause or resume live polling / maze crawl animation"),
        help_line("r", "Force immediate refresh (live) or replay crawl (demo)"),
        help_line("? / Esc / q", "Toggle this help modal; Esc/q/Ctrl-C exits cleanly"),
        Line::from(""),
        Line::from(Span::styled("METRICS GUIDE", Style::default().fg(WARN).add_modifier(Modifier::BOLD))),
        help_line("DECISIONS", "Allow, Tarpit, Block, and startup-rehydrated enforcements"),
        help_line("TRAPS HIT", "Hidden HTML, MCP bait, VLM SVG, WAF bridge, exploit, SSH"),
        help_line("ZERO-LLM MAZE", "Deterministic fake graph trapping AI bots at 0 LLM cost"),
        help_line("OUTBOX", "Atomic SQLite WAL queue: pending, delivered, dead-letter"),
        Line::from(""),
        Line::from(Span::styled(
            "Press ?, Esc, Enter, Space, or q to close",
            Style::default().fg(MUTED),
        )),
    ];
    let paragraph = Paragraph::new(lines).block(block).wrap(Wrap { trim: false });
    frame.render_widget(paragraph, popup);
}

fn help_line<'a>(key: &'a str, desc: &'a str) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("  {key:<16}"), Style::default().fg(OK).add_modifier(Modifier::BOLD)),
        Span::styled(desc, Style::default().fg(FG)),
    ])
}

fn centered_rect(area: Rect, max_width: u16, max_height: u16) -> Rect {
    let w = max_width.min(area.width.saturating_sub(2)).max(16);
    let h = max_height.min(area.height.saturating_sub(2)).max(8);
    let x = area.x.saturating_add(area.width.saturating_sub(w) / 2);
    let y = area.y.saturating_add(area.height.saturating_sub(h) / 2);
    Rect::new(x, y, w, h)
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
