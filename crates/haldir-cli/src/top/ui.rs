use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};

use super::bans_view::render_bans;
use super::footer::{question_height, render_footer, render_question};
use super::health::{Level, Notice, assess};
use super::help::help_lines;
use super::home::render_home;
use super::look::{CRIT, FG, OK, SUBTLE, WARN, base_style, bold, cells, two_ends, width_of, wrap};
use super::sanitize::clean_text;
use super::state::{TuiState, View};
use super::story_view::story_lines;
use super::timefmt::format_clock_hms;
use super::totals::totals_lines;

const MIN_WIDTH: u16 = 20;
const MIN_HEIGHT: u16 = 8;

/// Draws one frame: what is the matter, the view, and what can be done.
pub fn render_root(frame: &mut Frame<'_>, state: &mut TuiState) {
    state.hitboxes.reset_frame();
    let area = frame.area();
    frame.render_widget(Block::default().style(base_style()), area);
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let text = "Terminal too small (min 20x8). Resize or press q.";
        frame.render_widget(Paragraph::new(text).style(Style::default().fg(WARN)), area);
    } else {
        render_views(frame, area, state);
    }
    if !state.color {
        for cell in &mut frame.buffer_mut().content {
            (cell.fg, cell.bg) = (Color::Reset, Color::Reset);
        }
    }
}

fn render_views(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let width = usize::from(area.width);
    let head = head_lines(state, width, usize::from(area.height / 3));
    let [head_area, _, body, question, footer] = Layout::vertical([
        Constraint::Length(cells(head.len())),
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(question_height(state, width)),
        Constraint::Length(1),
    ])
    .areas(area);
    frame.render_widget(Paragraph::new(head), head_area);
    match state.view() {
        View::Home => render_home(frame, body, state),
        View::Bans => render_bans(frame, body, state),
        View::Story => render_text(frame, body, state, story_lines(state, width)),
        View::Totals => render_text(frame, body, state, totals_lines(state, width)),
        View::Help => render_text(frame, body, state, help_lines(width)),
    }
    if state.question.is_some() {
        render_question(frame, question, footer, state);
    } else {
        render_footer(frame, footer, state);
    }
}

/// The state in words, the most urgent first, and the time of day.
fn head_lines(state: &TuiState, width: usize, room: usize) -> Vec<Line<'static>> {
    let paused = if state.paused { "PAUSED · " } else { "" };
    let clock = format!("{paused}{} UTC ", format_clock_hms(state.clock_ms()));
    let notices = assess(&state.vitals());
    let mut lines: Vec<Line<'static>> = Vec::new();
    for (n, notice) in notices.iter().enumerate() {
        let corner = if n == 0 { clock.as_str() } else { "" };
        let block = notice_lines(notice, corner, width);
        // The first one is always there. What does not fit is counted, never dropped in silence.
        if n > 0 && lines.len() + block.len() + usize::from(n + 1 < notices.len()) > room.max(3) {
            let more = format!(" {} more on the totals page (t)", notices.len() - n);
            lines.push(Line::from(Span::styled(more, Style::default().fg(WARN))));
            break;
        }
        lines.extend(block);
    }
    if state.view() == View::Home
        && let Some(text) = visit_text(state)
    {
        lines.push(Line::from(Span::styled(super::look::fit(&format!(" {text}"), width), Style::default().fg(SUBTLE))));
    }
    lines
}

fn visit_text(state: &TuiState) -> Option<String> {
    if state.is_demo {
        return state.demo_line.clone();
    }
    state.attackers.as_ref().map(|attackers| state.since.text(attackers))
}

/// `TITLE · advice` with `corner` at the right end, on more lines if it has to be.
pub(crate) fn notice_lines(notice: &Notice, corner: &str, width: usize) -> Vec<Line<'static>> {
    let color = match notice.level {
        Level::Act => CRIT,
        Level::Look => WARN,
        Level::Good => OK,
    };
    let (title, advice) = (clean_text(&notice.title), clean_text(&notice.advice));
    let first = format!(" {title}");
    let one_line = format!(" · {advice}");
    if width_of(&first) + width_of(&one_line) + width_of(corner) < width {
        let room = width - width_of(&first) - width_of(corner);
        let rest = super::look::pad(&one_line, room);
        return vec![Line::from(vec![
            Span::styled(first, bold(color)),
            Span::styled(rest, Style::default().fg(FG)),
            Span::styled(corner.to_owned(), Style::default().fg(SUBTLE)),
        ])];
    }
    let (left, right) = two_ends(&first, corner, width);
    let mut lines =
        vec![Line::from(vec![Span::styled(left, bold(color)), Span::styled(right, Style::default().fg(SUBTLE))])];
    lines.extend(wrap(&advice, width.saturating_sub(2)).into_iter().map(|part| Line::from(format!(" {part}"))));
    lines
}

/// Draws a view without rows from its scroll position on, and says if there is more.
fn render_text(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState, lines: Vec<Line<'static>>) {
    let height = usize::from(area.height);
    state.scroll_max = lines.len().saturating_sub(height);
    state.scroll = state.scroll.min(state.scroll_max);
    let below = state.scroll_max - state.scroll;
    let mut shown: Vec<Line<'static>> = lines.into_iter().skip(state.scroll).take(height).collect();
    if below > 0
        && height > 1
        && let Some(last) = shown.last_mut()
    {
        // The line under the note counts as well: it is not visible either.
        *last = Line::from(Span::styled(format!(" ↓ {} more lines", below + 1), Style::default().fg(SUBTLE)));
    }
    frame.render_widget(Paragraph::new(shown), area);
}
