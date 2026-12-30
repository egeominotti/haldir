//! Colours, and text that fits: nothing on screen is cut without a sign of it.

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

pub(crate) const FG: Color = Color::White;
pub(crate) const SUBTLE: Color = Color::Gray;
pub(crate) const OK: Color = Color::Green;
pub(crate) const WARN: Color = Color::Yellow;
pub(crate) const CRIT: Color = Color::Red;
/// Column in which the text behind a label starts.
pub(crate) const LABEL_WIDTH: usize = 10;

/// Own background and text colour: on a light terminal the default ones hide white text.
pub(crate) fn base_style() -> Style {
    Style::default().fg(FG).bg(Color::Black)
}

pub(crate) fn bold(color: Color) -> Style {
    Style::default().fg(color).add_modifier(Modifier::BOLD)
}

/// A highlighted row or button. It stays visible without colours.
pub(crate) fn marked() -> Style {
    Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
}

pub(crate) fn width_of(text: &str) -> usize {
    Span::raw(text).width()
}

/// Cuts to `width` cells. The last one is `…` if anything is missing.
pub(crate) fn fit(text: &str, width: usize) -> String {
    if width_of(text) <= width {
        return text.to_owned();
    }
    let (mut out, mut used) = (String::new(), 1);
    for ch in text.chars() {
        let mut buf = [0u8; 4];
        used += width_of(ch.encode_utf8(&mut buf));
        if used > width {
            break;
        }
        out.push(ch);
    }
    if width > 0 {
        out.push('…');
    }
    out
}

/// [`fit`], filled with spaces up to `width`.
pub(crate) fn pad(text: &str, width: usize) -> String {
    let mut out = fit(text, width);
    out.push_str(&" ".repeat(width.saturating_sub(width_of(&out))));
    out
}

/// Breaks text between words, and inside a word only if it is longer than a line.
pub(crate) fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = vec![String::new()];
    let mut used = 0;
    for word in text.split_whitespace() {
        let gap = usize::from(used > 0);
        if used + gap + width_of(word) <= width {
            if let Some(line) = lines.last_mut() {
                line.push_str(if gap > 0 { " " } else { "" });
                line.push_str(word);
            }
            used += gap + width_of(word);
            continue;
        }
        if used > 0 {
            (used, _) = (0, lines.push(String::new()));
        }
        for ch in word.chars() {
            let mut buf = [0u8; 4];
            let cells = width_of(ch.encode_utf8(&mut buf));
            if used + cells > width && used > 0 {
                (used, _) = (0, lines.push(String::new()));
            }
            if let Some(line) = lines.last_mut() {
                line.push(ch);
            }
            used += cells;
        }
    }
    lines
}

/// `LABEL     text`, going on below the text if it is long.
pub(crate) fn labelled(label: &str, text: &str, width: usize, style: Style) -> Vec<Line<'static>> {
    let lines = wrap(text, width.saturating_sub(LABEL_WIDTH + 1)).into_iter().enumerate();
    lines
        .map(|(n, part)| {
            let label = if n == 0 { label } else { "" };
            Line::from(vec![
                Span::styled(format!(" {label:<LABEL_WIDTH$}"), bold(SUBTLE)),
                Span::styled(part, style),
            ])
        })
        .collect()
}

/// Text on the left and on the right of one row. The left one gives way.
pub(crate) fn two_ends(left: &str, right: &str, width: usize) -> (String, String) {
    let right = fit(right, width);
    let room = width.saturating_sub(width_of(&right) + usize::from(!right.is_empty()));
    let left = pad(left, room);
    (left, if room > 0 && !right.is_empty() { format!(" {right}") } else { right })
}

/// One row of `area`, or nothing below its end.
pub(crate) fn row_of(area: Rect, n: usize) -> Option<Rect> {
    let y = area.y.checked_add(u16::try_from(n).ok()?)?;
    (y < area.bottom()).then_some(Rect { y, height: 1, ..area })
}

pub(crate) fn cells(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}
