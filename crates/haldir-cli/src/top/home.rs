//! The first screen: who touched a trap, one row for each.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::attackers::{Attacker, LetGo};
use super::health::Database;
use super::look::{SUBTLE, WARN, bold, marked, pad, row_of, two_ends, width_of, wrap};
use super::sanitize::clean_text;
use super::state::TuiState;
use super::timefmt::format_minute;

/// Below this the summary of a row says nothing any more, so other columns give way first.
const MIN_WHAT: usize = 14;

struct Cells {
    who: String,
    new: bool,
    what: String,
    count: String,
    state: String,
    short_state: String,
    warn: bool,
}

pub(crate) fn render_home(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let width = usize::from(area.width);
    let total = state.known_attackers().len();
    let shown = state.shown_attackers().len();
    let found = if state.search_query.is_empty() && !state.search_editing {
        if total == 0 { String::new() } else { format!("{total} in all ") }
    } else {
        format!("{shown} of {total} match ")
    };
    render_title(frame, area, state, "WHO TOUCHED A TRAP · last 24 h", &found);

    let note = state.window_starts_ms.map(|at| {
        format!(" Too many events for one list: it starts at {} UTC.", format_minute(at, state.clock_ms()))
    });
    let below = usize::from(note.is_some());
    let list = Rect { y: area.y + 1, height: area.height.saturating_sub(1 + below as u16), ..area };
    if let (Some(note), Some(row)) = (note, row_of(area, usize::from(area.height) - 1)) {
        frame.render_widget(Paragraph::new(note).style(Style::default().fg(WARN)), row);
    }
    if shown == 0 {
        render_lines(frame, list, &nobody(state, total), width);
        return;
    }
    let mut cursor = state.home_cursor;
    let range = cursor.window(shown, usize::from(list.height));
    state.home_cursor = cursor;
    let now = state.clock_ms();
    let visible: Vec<Cells> =
        state.shown_attackers().get(range.clone()).unwrap_or_default().iter().map(|a| cells_of(state, a, now)).collect();
    let lines = lay_out(&visible, width, cursor.row.checked_sub(range.start));
    frame.render_widget(Paragraph::new(lines), list);
    (state.hitboxes.list_rect, state.hitboxes.list_start_idx) = (Some(list), range.start);
}

/// The title of a list, or what is searched in it.
pub(crate) fn render_title(frame: &mut Frame<'_>, area: Rect, state: &TuiState, title: &str, right: &str) {
    let cursor = if state.search_editing { "_" } else { "" };
    let title = if state.search_editing || !state.search_query.is_empty() {
        format!(" SEARCH {}{cursor}", state.search_query)
    } else {
        format!(" {title}")
    };
    let (left, right) = two_ends(&title, right, usize::from(area.width));
    let line = Line::from(vec![Span::styled(left, bold(SUBTLE)), Span::styled(right, Style::default().fg(SUBTLE))]);
    if let Some(row) = row_of(area, 0) {
        frame.render_widget(Paragraph::new(line), row);
    }
}

pub(crate) fn render_lines(frame: &mut Frame<'_>, area: Rect, text: &str, width: usize) {
    let lines: Vec<Line<'_>> =
        wrap(text, width.saturating_sub(4)).into_iter().map(|part| Line::from(format!("   {part}"))).collect();
    frame.render_widget(Paragraph::new(lines), area);
}

/// Why the list is empty. "Nobody" is said only if that is known.
fn nobody(state: &TuiState, total: usize) -> String {
    if total > 0 {
        return "Nothing matches the search. Esc shows everybody again.".to_owned();
    }
    match (&state.database, &state.attackers) {
        (Database::Open, Some(_)) if state.window_starts_ms.is_some() => {
            "Nobody touched a trap since then. What came before is not in the list.".to_owned()
        }
        (Database::Open, Some(_)) => "Nobody touched a trap in the last 24 hours.".to_owned(),
        (Database::Open, None) => "Reading the last 24 hours...".to_owned(),
        _ => "Without the database nobody knows who touched a trap. Press b for the bans in force.".to_owned(),
    }
}

fn cells_of(state: &TuiState, attacker: &Attacker, now_ms: u64) -> Cells {
    let all = std::iter::once(&attacker.who).chain(&attacker.others);
    // A ban of the network does not say which addresses in it are let in, but the last contact does.
    let let_in = attacker.let_go == Some(LetGo::Allowlisted);
    let hold_of = |who| if let_in { state.ban_index.own(who, now_ms) } else { state.ban_index.on(who, now_ms) };
    let hold = all.filter_map(hold_of).max_by_key(|hold| (!hold.let_in, hold.end_ms()));
    let (text, short, warn) = match (hold, attacker.let_go) {
        (Some(hold), _) => (hold.text(now_ms), hold.word(), false),
        (None, Some(LetGo::WatchingOnly)) => ("only watched".to_owned(), "only watched", true),
        (None, Some(LetGo::Allowlisted)) => ("on the allowlist".to_owned(), "allowlist", false),
        (None, None) => ("not banned".to_owned(), "not banned", false),
    };
    let others = attacker.others.len();
    Cells {
        who: if others > 0 { format!("{} +{others}", attacker.who) } else { attacker.who.to_string() },
        new: state.since.is_new(attacker),
        what: clean_text(&attacker.what).into_owned(),
        count: format!("{} {}", attacker.contacts, if attacker.contacts == 1 { "event" } else { "events" }),
        state: text,
        short_state: short.to_owned(),
        warn,
    }
}

fn lay_out(rows: &[Cells], width: usize, selected: Option<usize>) -> Vec<Line<'static>> {
    let widest = |text: fn(&Cells) -> &str| rows.iter().map(|row| width_of(text(row))).max().unwrap_or(0);
    let new_width = if rows.iter().any(|row| row.new) { 5 } else { 0 };
    let who = widest(|row| &row.who).min(width.saturating_sub(4));
    let (count, long, short) = (widest(|row| &row.count), widest(|row| &row.state), widest(|row| &row.short_state));
    // Marker, address and gaps come first; then as many columns as leave room for the summary.
    let room = |others: usize| width.saturating_sub(3 + who + 2 + others);
    let choices = [(new_width, count + 2, long, false), (0, count + 2, long, false), (0, 0, long, false), (0, 0, short, true)];
    let (new_width, count_width, state_width, brief) =
        choices.into_iter().find(|(new, count, state, _)| room(new + count + state + 2) >= MIN_WHAT).unwrap_or(choices[3]);
    let what = room(new_width + count_width + state_width + 2);

    let line = |(n, row): (usize, &Cells)| {
        let mark = if selected == Some(n) { " > " } else { "   " };
        let state = if brief { &row.short_state } else { &row.state };
        let new = if new_width > 0 { pad(if row.new { "new" } else { "" }, new_width) } else { String::new() };
        let count = if count_width > 0 { format!("{:>w$}  ", row.count, w = count_width - 2) } else { String::new() };
        let text = [format!("{mark}{}  ", pad(&row.who, who)), new, pad(&row.what, what), "  ".to_owned(), count, pad(state, state_width)];
        if selected == Some(n) {
            return Line::from(Span::styled(pad(&text.concat(), width), marked()));
        }
        let [head, new, what, gap, count, state] = text;
        let state_style = if row.warn { Style::default().fg(WARN) } else { Style::default() };
        Line::from(vec![
            Span::raw(head),
            Span::styled(new, bold(super::look::FG)),
            Span::styled(what, Style::default().fg(SUBTLE)),
            Span::raw(gap),
            Span::styled(count, Style::default().fg(SUBTLE)),
            Span::styled(state, state_style),
        ])
    };
    rows.iter().enumerate().map(line).collect()
}
