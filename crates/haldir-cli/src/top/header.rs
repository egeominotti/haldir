use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::state::{ActiveTab, TuiState};
use super::timefmt::{format_clock_hms, format_elapsed};
use super::ui::{BRAND, CRIT, DEMO, FG, MUTED, OK, SUBTLE, WARN, double_block};

const SEPARATOR: &str = " :: ";

/// How tabs are written: the name of each one, and what goes between them.
type TabStyle = (fn(ActiveTab) -> &'static str, &'static str);

/// Renders the status line. The badges always stay; the mode and the session timer are shown
/// only when they fit whole.
pub(crate) fn render_header(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let (badge, badge_color) = if state.is_demo {
        ("◆ DEMO", DEMO)
    } else if state.connecting {
        ("◌ CONNECTING", WARN)
    } else if state.online {
        ("● LIVE", OK)
    } else {
        ("○ OFFLINE", CRIT)
    };
    let refresh = if !state.is_demo {
        format!("poll {}ms", state.interval_ms)
    } else if state.demo_done {
        "done".to_owned()
    } else {
        format!("{}ms/hop", state.interval_ms)
    };
    let elapsed = format_elapsed(state.clock_ms().saturating_sub(state.started_at_ms) / 1_000);

    let block = double_block("PERIMETER TELEMETRY", BRAND);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let cols = Layout::horizontal([Constraint::Min(10), Constraint::Length(12)]).split(inner);

    let bold = |color: Color| Style::default().fg(color).add_modifier(Modifier::BOLD);
    let mut spans = vec![
        Span::styled("[>] HALDIR", bold(BRAND)),
        Span::styled(SEPARATOR, Style::default().fg(MUTED)),
        Span::styled(badge, bold(badge_color)),
    ];
    if state.paused {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(" PAUSED ", bold(Color::Black).bg(WARN)));
    }
    for (text, color) in
        [(state.mode_label.clone(), FG), (format!("session {elapsed} ({refresh})"), SUBTLE)]
    {
        let used: usize = spans.iter().map(Span::width).sum();
        let item = Span::styled(text, Style::default().fg(color));
        if used + SEPARATOR.len() + item.width() < usize::from(cols[0].width) {
            spans.push(Span::styled(SEPARATOR, Style::default().fg(MUTED)));
            spans.push(item);
        }
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), cols[0]);

    let clock = format!("{} UTC", format_clock_hms(state.clock_ms()));
    let clock = Line::from(Span::styled(clock, Style::default().fg(BRAND)));
    frame.render_widget(Paragraph::new(clock).alignment(Alignment::Right), cols[1]);
}

/// Renders the clickable tabs, with shorter names when the full ones do not fit.
pub(crate) fn render_tab_bar(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let room = usize::from(area.width);
    let styles: [TabStyle; 3] = [
        (ActiveTab::label, SEPARATOR),
        (ActiveTab::short_label, " "),
        (|tab| tab.short_label().get(..1).unwrap_or_default(), ""),
    ];
    let width = |(label, separator): &TabStyle| {
        let labels: usize = ActiveTab::ALL.iter().map(|tab| label(*tab).len() + 4).sum();
        labels + separator.len() * (ActiveTab::ALL.len() - 1)
    };
    let (label, separator) = styles.iter().find(|s| width(s) <= room).unwrap_or(&styles[2]);

    let mut spans = Vec::with_capacity(ActiveTab::ALL.len() * 2);
    let mut x = area.x;
    for (i, tab) in ActiveTab::ALL.into_iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(*separator, Style::default().fg(MUTED)));
            x = x.saturating_add(cells(separator.len()));
        }
        let text = format!(" [{}] ", label(tab));
        let rect = Rect::new(x, area.y, cells(text.len()), 1).intersection(area);
        if !rect.is_empty() {
            state.hitboxes.tab_rects.push((tab, rect));
        }
        x = x.saturating_add(cells(text.len()));
        let style = if tab == state.tab {
            Style::default().fg(Color::Black).bg(BRAND).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(SUBTLE)
        };
        spans.push(Span::styled(text, style));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn cells(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}
