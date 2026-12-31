//! Every ban in force, wherever it comes from.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::bans::Hold;
use super::home::{render_lines, render_title};
use super::look::{SUBTLE, marked, pad, width_of};
use super::sanitize::clean_text;
use super::state::TuiState;
use super::timefmt::format_minute;

pub(crate) fn render_bans(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let width = usize::from(area.width);
    let now = state.clock_ms();
    let active_total = state.bans.iter().filter(|ban| !Hold::of(ban).is_over(now)).count();
    let shown = state.shown_bans().len();
    let count = if shown < active_total { format!("{shown} of {active_total}") } else { active_total.to_string() };
    let let_in = state.bans.iter().filter(|ban| !Hold::of(ban).is_over(now) && ban.allowlisted).count();
    let right = if let_in > 0 {
        format!("{count} bans, {let_in} overruled by your allowlist ")
    } else if state.bans_live && state.online {
        format!("{count} in force ")
    } else if state.bans_live {
        format!("{count}, as of {} UTC ", format_minute(state.last_answer_ms.unwrap_or(0), now))
    } else {
        format!("{count} saved ")
    };
    render_title(frame, area, state, "ALL BANS", &right);
    let list = Rect { y: area.y + 1, height: area.height.saturating_sub(1), ..area };
    if shown == 0 {
        let text = match (active_total, state.bans_live, &state.bans_note) {
            (1.., _, _) => "Nothing matches the search. Esc shows all bans again.",
            (0, true, _) => "Nobody is banned.",
            (0, false, None) => "Reading the bans...",
            (0, false, Some(_)) => "No saved ban is in force. Haldir did not say whether it holds others.",
        };
        render_lines(frame, list, text, width);
        return;
    }
    let mut cursor = state.bans_cursor;
    let range = cursor.window(shown, usize::from(list.height));
    state.bans_cursor = cursor;

    let mut rows: Vec<[String; 4]> = state
        .shown_bans()
        .get(range.clone())
        .unwrap_or_default()
        .iter()
        .map(|ban| {
            let hold = Hold::of(ban);
            let state = match ban.action.as_str() {
                _ if hold.let_in => hold.text(now),
                "revoke_cred" => "revoked".to_owned(),
                "isolate_pod" => "isolated".to_owned(),
                _ => hold.text(now),
            };
            [clean_text(&ban.target).into_owned(), ban.kind().to_owned(), state, hold.left(now)]
        })
        .collect();
    let widest = |rows: &[[String; 4]], n: usize| rows.iter().filter_map(|r| r.get(n)).map(|t| width_of(t)).max().unwrap_or(0);
    let mut state_width = widest(&rows, 2);
    let mut kind_width = widest(&rows, 1) + 2;
    let who_width = widest(&rows, 0);
    // The whole target matters more than its kind, which can be told from it, and than the word "banned".
    if 3 + who_width + 2 + kind_width + state_width > width {
        kind_width = 0;
    }
    if 3 + who_width + 2 + state_width > width {
        for [_, _, state, left] in &mut rows {
            std::mem::swap(state, left);
        }
        state_width = widest(&rows, 2);
    }
    let who_width = who_width.min(width.saturating_sub(3 + 2 + kind_width + state_width));
    let lines: Vec<Line<'static>> = rows
        .iter()
        .enumerate()
        .map(|(n, [who, kind, state, _])| {
            let chosen = range.start + n == cursor.row;
            let head = format!("{}{}  ", if chosen { " > " } else { "   " }, pad(who, who_width));
            let kind = if kind_width > 0 { pad(kind, kind_width) } else { String::new() };
            if chosen {
                return Line::from(Span::styled(pad(&format!("{head}{kind}{state}"), width), marked()));
            }
            let state = pad(state, state_width);
            Line::from(vec![Span::raw(head), Span::styled(kind, Style::default().fg(SUBTLE)), Span::raw(state)])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), list);
    (state.hitboxes.list_rect, state.hitboxes.list_start_idx) = (Some(list), range.start);
}
