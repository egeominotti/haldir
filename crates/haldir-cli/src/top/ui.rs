use ratatui::Frame;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph};

use super::footer::render_footer;
use super::header::{render_header, render_tab_bar};
use super::modals::{render_confirm_modal, render_detail_modal, render_help_modal};
use super::sanitize::clean_text;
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

pub(crate) const OFFLINE_HINT: &str =
    "start with 'haldir run --config haldir.toml' or try 'haldir top --demo'";

/// Renders the full interactive `haldir top` layout onto a `ratatui` frame.
pub fn render_root(frame: &mut Frame<'_>, state: &mut TuiState) {
    state.hitboxes.reset_frame();
    let area = frame.area();
    // Own background and text colour: on a light terminal the default ones hide white text.
    frame.render_widget(Block::default().style(base_style()), area);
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

pub(crate) fn base_style() -> Style {
    Style::default().fg(FG).bg(Color::Black)
}

/// First title that fits a box of `width` columns, longest first.
pub(crate) fn fit_title(width: u16, titles: &[String]) -> String {
    let room = usize::from(width).saturating_sub(7);
    let fitting = titles.iter().find(|t| t.chars().count() <= room);
    fitting.or(titles.last()).cloned().unwrap_or_default()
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

pub(crate) fn hero_line(value: &str, unit: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(value.to_owned(), Style::default().fg(color).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" {unit}"), Style::default().fg(MUTED)),
    ])
}

/// Two labelled counters on one line of `width` columns. When they do not fit, the numbers are
/// shortened (`12.3k`) and then the labels, so a digit is never cut off.
pub(crate) fn kv_line(width: u16, left: (&str, u64, Color), right: (&str, u64, Color)) -> Line<'static> {
    let room = usize::from(width);
    let short = |label: &str| label.chars().take(3).collect::<String>();
    let (exact, compact) = ([left.1.to_string(), right.1.to_string()], [compact_num(left.1), compact_num(right.1)]);
    let full = [left.0.to_owned(), right.0.to_owned()];
    let choices = [(&full, &exact), (&full, &compact), (&[short(left.0), short(right.0)], &compact)];
    let size = |(l, n): (&[String; 2], &[String; 2])| {
        l.iter().chain(n).map(|s| s.chars().count()).sum::<usize>() + 3
    };
    let (labels, nums) = choices.into_iter().find(|c| size(*c) <= room).unwrap_or(choices[2]);
    let first = labels[0].chars().count() + 1 + nums[0].chars().count();
    // Columns line up at ten cells whenever that leaves room for the second counter.
    let gap = if size((labels, nums)) + 10usize.saturating_sub(first + 1) <= room {
        10usize.saturating_sub(first).max(1)
    } else {
        1
    };
    let value = |n: &str, c: Color| Span::styled(n.to_owned(), Style::default().fg(c).add_modifier(Modifier::BOLD));
    let label = |l: &str| Span::styled(format!("{l}:"), Style::default().fg(SUBTLE));
    Line::from(vec![
        label(&labels[0]),
        value(&nums[0], left.2),
        Span::raw(" ".repeat(gap)),
        label(&labels[1]),
        value(&nums[1], right.2),
    ])
}

/// At most four characters up to 999 billion: `9999`, `12k`, `1.2M`.
pub(crate) fn compact_num(n: u64) -> String {
    if n < 10_000 {
        return n.to_string();
    }
    let (unit, suffix) = match n {
        0..1_000_000 => (1_000, "k"),
        1_000_000..1_000_000_000 => (1_000_000, "M"),
        _ => (1_000_000_000, "G"),
    };
    let whole = n / unit;
    if whole < 10 {
        format!("{whole}.{}{suffix}", n % unit / (unit / 10))
    } else {
        format!("{whole}{suffix}")
    }
}

pub(crate) fn stat_line(label: &str, value: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {label:<24} "), Style::default().fg(SUBTLE)),
        Span::styled(value.to_owned(), Style::default().fg(color).add_modifier(Modifier::BOLD)),
    ])
}

/// Rows of a list to draw: `(selected, start, end)`. The list scrolls only when the cursor would
/// leave it, so a clicked row stays under the pointer.
pub(crate) fn viewport_window(
    total: usize, cursor: usize, height: usize, previous_start: usize,
) -> (usize, usize, usize) {
    let height = height.max(1);
    let selected = cursor.min(total.saturating_sub(1));
    let lowest = selected.saturating_add(1).saturating_sub(height);
    let start = previous_start.min(total.saturating_sub(height)).clamp(lowest, selected);
    (selected, start, start.saturating_add(height).min(total))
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
            Span::styled(format!("{} ", clean_text(&ev.actor)), inv_plain),
            Span::styled(clean_text(&ev.reason), inv_plain),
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
        Span::styled(format!("{} ", clean_text(&ev.actor)), Style::default().fg(FG)),
        Span::styled(clean_text(&ev.reason), Style::default().fg(SUBTLE)),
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
