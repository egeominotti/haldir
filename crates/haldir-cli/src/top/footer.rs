use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::mouse::FooterAction;
use super::state::{ActiveTab, TuiState};
use super::toast::ToastKind;
use super::ui::{BRAND, CRIT, OK, SUBTLE, WARN};

struct Shortcut {
    key: &'static str,
    label: &'static str,
    action: FooterAction,
    /// The lowest value leaves first when the row is too narrow.
    keep: u8,
}

const fn shortcut(key: &'static str, label: &'static str, action: FooterAction, keep: u8) -> Shortcut {
    Shortcut { key, label, action, keep }
}

impl Shortcut {
    fn width(&self) -> usize {
        self.key.len() + self.label.len()
    }
}

/// Renders shortcuts on the left and the current message on the right. The message takes the
/// room it needs, and only shortcuts that are really on screen can be clicked.
pub(crate) fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let toast = toast_span(state, usize::from(area.width));
    let toast_width = toast.as_ref().map_or(0, |t| t.content.chars().count());
    let gap = usize::from(toast_width > 0);
    let room = usize::from(area.width).saturating_sub(toast_width + gap);

    let mut spans = Vec::new();
    let mut used = 0usize;
    if state.search_editing {
        for (key, label) in [("[Type]", " Query "), ("[Enter]", " Apply "), ("[Esc]", " Cancel")] {
            if used + key.len() + label.len() <= room {
                used += key.len() + label.len();
                spans.extend(shortcut_spans(key, label));
            }
        }
    } else {
        for item in fit(shortcuts(state), room) {
            let x = area.x.saturating_add(cells(used));
            let rect = Rect::new(x, area.y, cells(item.width()), 1);
            state.hitboxes.footer_buttons.push((rect, item.action));
            used += item.width();
            spans.extend(shortcut_spans(item.key, item.label));
        }
    }
    if let Some(toast) = toast {
        spans.push(Span::raw(" ".repeat(room.saturating_sub(used) + gap)));
        spans.push(toast);
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Shortcuts that do something on the current tab.
fn shortcuts(state: &TuiState) -> Vec<Shortcut> {
    let mut items = match state.tab {
        ActiveTab::Traps => vec![shortcut("[x]", " Requeue ", FooterAction::Requeue, 5)],
        _ => vec![
            shortcut("[/]", " Search ", FooterAction::Search, 4),
            shortcut("[f]", " Filter ", FooterAction::Filter, 3),
            shortcut("[Enter]", " Inspect ", FooterAction::Inspect, 5),
            shortcut("[u]", " Unban ", FooterAction::Unban, 6),
        ],
    };
    let pause = if state.paused { " Resume " } else { " Pause " };
    items.extend([
        shortcut("[e]", " Export ", FooterAction::Export, 1),
        shortcut("[Spc]", pause, FooterAction::Pause, 2),
        shortcut("[?]", " Help ", FooterAction::Help, 7),
        shortcut("[q]", " Quit", FooterAction::Quit, 8),
    ]);
    items
}

fn fit(mut items: Vec<Shortcut>, room: usize) -> Vec<Shortcut> {
    while items.iter().map(Shortcut::width).sum::<usize>() > room {
        let Some(least) = items.iter().enumerate().min_by_key(|(_, s)| s.keep).map(|(i, _)| i) else {
            break;
        };
        items.remove(least);
    }
    items
}

fn toast_span(state: &TuiState, width: usize) -> Option<Span<'static>> {
    let message = state.active_toast(state.clock_ms())?;
    let background = match state.toast.as_ref()?.kind {
        ToastKind::Info => BRAND,
        ToastKind::Done => OK,
        ToastKind::Refused => WARN,
        ToastKind::Failed => CRIT,
    };
    let mut text = format!(" {message} ");
    if text.chars().count() > width {
        text = text.chars().take(width.saturating_sub(2)).chain("… ".chars()).collect();
    }
    let style = Style::default().fg(Color::Black).bg(background).add_modifier(Modifier::BOLD);
    Some(Span::styled(text, style))
}

fn shortcut_spans(key: &'static str, label: &'static str) -> [Span<'static>; 2] {
    [
        Span::styled(key, Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
        Span::styled(label, Style::default().fg(SUBTLE)),
    ]
}

fn cells(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}
