use ipnet::IpNet;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::attackers::Who;
use super::bans::Hold;
use super::health::count;
use super::look::{CRIT, FG, OK, SUBTLE, WARN, bold, cells, fit, marked, width_of, wrap};
use super::mouse::FooterAction;
use super::state::{Question, TuiState, View};
use super::toast::ToastKind;
use super::unban::UnbanTarget;

const YES_LIFT: &str = " y  yes, lift the ban ";
const YES_SEND: &str = " y  yes, send again ";
const NO: &str = " Enter  no ";

struct Shortcut {
    key: &'static str,
    label: &'static str,
    action: FooterAction,
    /// The lowest value leaves first when the row is too narrow.
    keep: u8,
}

impl Shortcut {
    fn width(&self) -> usize {
        1 + width_of(self.key) + 1 + width_of(self.label) + 2
    }
}

/// Renders shortcuts on the left and the current message on the right. The message takes the
/// room it needs, and only shortcuts that are really on screen can be clicked.
pub(crate) fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let toast = toast_span(state, usize::from(area.width));
    let toast_width = toast.as_ref().map_or(0, |t| width_of(&t.content));
    let gap = usize::from(toast_width > 0);
    let room = usize::from(area.width).saturating_sub(toast_width + gap);

    let (mut spans, mut used) = (Vec::new(), 0);
    if state.search_editing {
        for (key, label) in [("Type", "what to look for"), ("Enter", "keep"), ("Esc", "show all")] {
            let text = format!(" {key} {label}  ");
            if used + width_of(&text) <= room {
                used += width_of(&text);
                spans.push(Span::styled(text, Style::default().fg(SUBTLE)));
            }
        }
    } else {
        for item in leave(shortcuts(state), room) {
            let rect = Rect::new(area.x.saturating_add(cells(used)), area.y, cells(item.width()), 1);
            state.hitboxes.footer_buttons.push((rect, item.action));
            used += item.width();
            spans.push(Span::styled(format!(" {}", item.key), bold(FG)));
            spans.push(Span::styled(format!(" {}  ", item.label), Style::default().fg(SUBTLE)));
        }
    }
    if let Some(toast) = toast {
        spans.push(Span::raw(" ".repeat(room.saturating_sub(used) + gap)));
        spans.push(toast);
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Shortcuts that do something in the current view.
fn shortcuts(state: &TuiState) -> Vec<Shortcut> {
    use FooterAction as Do;
    let key = |key, label, action, keep| Shortcut { key, label, action, keep };
    let mut items = match state.view() {
        View::Home => vec![
            key("Enter", "open", Do::Open, 9),
            key("/", "search", Do::Search, 6),
            key("b", "bans", Do::Bans, 7),
            key("t", "totals", Do::Totals, 5),
        ],
        View::Bans => vec![
            key("Enter", "why", Do::Open, 9),
            key("u", "lift the ban", Do::Lift, 7),
            key("/", "search", Do::Search, 6),
            key("Esc", "back", Do::Back, 8),
        ],
        View::Story if state.open_subject().is_some_and(|subject| state.liftable(&subject).is_ok()) => {
            vec![key("u", "lift the ban", Do::Lift, 9), key("Esc", "back", Do::Back, 8)]
        }
        View::Totals => vec![key("Esc", "back", Do::Back, 8), key("e", "export", Do::Export, 4)],
        View::Story | View::Help => vec![key("Esc", "back", Do::Back, 8)],
    };
    if state.view() == View::Home {
        items.push(key("u", "lift a ban", Do::Lift, 4));
    }
    if state.is_demo {
        items.retain(|item| item.action != Do::Lift);
    }
    if state.counts.is_some_and(|counts| counts.outbox_dead_letter > 0) {
        items.push(key("x", "send again", Do::Resend, 8));
    }
    if state.is_demo && state.demo_done {
        items.push(key("r", "play again", Do::Refresh, 8));
    }
    if state.view() == View::Home || state.paused {
        items.push(key("Space", if state.paused { "go on" } else { "pause" }, Do::Pause, if state.paused { 8 } else { 1 }));
    }
    items.push(key("?", "help", Do::Help, 10));
    items.push(key("q", "quit", Do::Quit, 11));
    items
}

fn leave(mut items: Vec<Shortcut>, room: usize) -> Vec<Shortcut> {
    while items.iter().map(Shortcut::width).sum::<usize>() > room {
        let Some(least) = items.iter().enumerate().min_by_key(|(_, s)| s.keep).map(|(i, _)| i) else { break };
        items.remove(least);
    }
    items
}

fn toast_span(state: &TuiState, width: usize) -> Option<Span<'static>> {
    let message = state.active_toast(state.clock_ms())?;
    let background = match state.toast.as_ref()?.kind {
        ToastKind::Info => Color::White,
        ToastKind::Done => OK,
        ToastKind::Refused => WARN,
        ToastKind::Failed => CRIT,
    };
    let text = format!(" {} ", fit(&super::sanitize::clean_text(message), width.saturating_sub(2)));
    let style = Style::default().fg(Color::Black).bg(background).add_modifier(Modifier::BOLD);
    Some(Span::styled(text, style))
}

fn question_text(state: &TuiState) -> Option<String> {
    Some(match state.question? {
        Question::Lift(target @ UnbanTarget::Ip(ip)) => {
            let now = state.clock_ms();
            let network = state.ban_index.around(ip, now);
            let own = state.ban_index.own(&Who::Address(ip), now);
            if let Some((net, hold)) = network.filter(|(_, hold)| !hold.let_in) {
                let then = match own {
                    Some(own_hold) if own_hold.let_in => format!(
                        "Your allowlist lets it in already, and the ban on its network {net} stays (press b to lift it too)."
                    ),
                    _ => format!(
                        "The ban on its network {net} stays, so the address stays {} until that network ban is lifted too (press b).",
                        if hold.tarpit { "in fake pages" } else { "blocked" }
                    ),
                };
                format!("Lift the ban on {target}? {then}")
            } else {
                let rest = network.map(|(net, _)| format!(" The ban on its network {net} stays.")).unwrap_or_default();
                let then = effect(own, "The address can use your site again at once.");
                format!("Lift the ban on {target}? {then}{rest}")
            }
        }
        Question::Lift(target @ UnbanTarget::Cidr(net)) => {
            let everybody = state.known_attackers().iter().flat_map(|a| std::iter::once(&a.who).chain(&a.others));
            let known = everybody.filter(|who| matches!(who, Who::Address(ip) if target.covers(*ip))).count() as u64;
            let size = match net {
                IpNet::V4(net) => format!("{} addresses, ", 1u64 << (32 - u32::from(net.prefix_len()))),
                IpNet::V6(_) => String::new(),
            };
            let known = count(known, "attacker", "attackers");
            let then = effect(state.ban_index.network(net, state.clock_ms()), "All can use your site again at once.");
            format!("Lift the ban on the whole network {target} ({size}{known} in the last 24 h)? {then}")
        }
        Question::Resend(n) => format!(
            "Send {} again to your firewall and services?",
            count(n, "message that was not delivered", "messages that were not delivered")
        ),
    })
}

fn effect(hold: Option<Hold>, at_once: &'static str) -> &'static str {
    match hold {
        Some(hold) if hold.let_in => {
            "Your allowlist lets it in already, but the ban counts again if you take it off that list."
        }
        _ => at_once,
    }
}

/// Lines above the footer that the question takes.
pub(crate) fn question_height(state: &TuiState, width: usize) -> u16 {
    question_text(state).map_or(0, |text| cells(wrap(&text, width.saturating_sub(2)).len() + 1))
}

/// Asks below the view, so that the reason for the ban stays readable. The footer has the answers.
pub(crate) fn render_question(frame: &mut Frame<'_>, area: Rect, footer: Rect, state: &mut TuiState) {
    let Some(text) = question_text(state) else { return };
    let mut lines = vec![Line::from("")];
    let parts = wrap(&text, usize::from(area.width).saturating_sub(2)).into_iter();
    lines.extend(parts.map(|part| Line::from(Span::styled(format!(" {part}"), bold(WARN)))));
    frame.render_widget(Paragraph::new(lines), area);

    let yes = if matches!(state.question, Some(Question::Resend(_))) { YES_SEND } else { YES_LIFT };
    let button = |x: usize, text: &str| {
        let left = footer.x.saturating_add(cells(x)).min(footer.right());
        Rect::new(left, footer.y, cells(width_of(text)).min(footer.right() - left), 1)
    };
    // No comes first, where Enter and a hasty click land.
    let yes_at = 1 + width_of(NO) + 3;
    (state.hitboxes.no_btn, state.hitboxes.yes_btn) = (Some(button(1, NO)), Some(button(yes_at, yes)));
    let buttons = vec![Span::raw(" "), Span::styled(NO, marked()), Span::raw("   "), Span::styled(yes, bold(WARN))];
    frame.render_widget(Paragraph::new(Line::from(buttons)), footer);
}
