//! One attacker: the ban, the reason, how sure it is, and what happened in the order of time.

use haldir_core::ActorClass;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

use super::attackers::{LetGo, Who};
use super::bans::{Banned, Hold};
use super::look::{FG, SUBTLE, WARN, bold, labelled, wrap};
use super::sanitize::clean_text;
use super::state::TuiState;
use super::story::{Step, Story, Subject, Why};
use super::teller::UNEXPLAINED;
use super::timefmt::{format_event_time, format_minute, format_span};
use super::wording::Proof;

/// Addresses listed by name before the rest is only counted.
const MAX_NAMED: usize = 12;
/// Planted keys told one by one.
const MAX_KEYS: usize = 3;

pub(crate) fn story_lines(state: &TuiState, width: usize) -> Vec<Line<'static>> {
    let Some(open) = &state.story else { return Vec::new() };
    let now = state.clock_ms();
    let told = open.told.as_ref();
    let held = state.held(&open.subject);
    let story = told.and_then(|told| told.as_ref().ok());
    let cause = held.as_ref().zip(story).and_then(|((on, hold), story)| story.cause(on, *hold, now));
    let since = held.as_ref().zip(cause).and_then(|((on, _), (_, since))| Some((on, since?)));
    let mut lines = title(state, &open.subject, since, now, width);
    if let Subject::Attacker(_, others) = &open.subject
        && !others.is_empty()
    {
        let named: Vec<String> = others.iter().take(MAX_NAMED).map(|who| state_of(state, who, now)).collect();
        let rest = others.len().saturating_sub(MAX_NAMED);
        let rest = if rest > 0 { format!(", and {rest} more") } else { String::new() };
        let text = format!("{}{rest}. A planted key that only one of them was given links them.", named.join(", "));
        lines.extend(labelled("ALSO", &text, width, Style::default()));
    }
    let passed = story.map(|story| story.passed.as_slice()).unwrap_or_default();
    for one in passed.iter().take(MAX_KEYS) {
        let [taken, used] = [one.taken_ms, one.used_ms].map(|at| format_minute(at, now));
        let text = format!("{} took a fake {} at {taken} UTC, and {} used it at {used} UTC", one.taken_by, one.what, one.used_by);
        lines.extend(labelled("KEY", &text, width, Style::default()));
    }
    if let Some(rest) = passed.len().checked_sub(MAX_KEYS).filter(|rest| *rest > 0) {
        lines.extend(labelled("", &format!("and {rest} more"), width, Style::default()));
    }
    match told {
        None => lines.extend(labelled("WHY", "reading...", width, Style::default().fg(SUBTLE))),
        Some(Err(why)) => lines.extend(labelled("WHY", why, width, Style::default().fg(WARN))),
        Some(Ok(story)) => {
            let why = cause.and_then(|(ban, _)| ban.why.as_ref());
            if held.is_some() && why.is_none() {
                lines.extend(labelled("WHY", UNEXPLAINED, width, Style::default().fg(WARN)));
            }
            lines.extend(told_lines(story, why, now, width));
        }
    }
    lines
}

fn state_of(state: &TuiState, who: &Who, now_ms: u64) -> String {
    match state.ban_index.on(who, now_ms) {
        Some(hold) => format!("{who} ({})", hold.text(now_ms)),
        None => format!("{who} (not banned)"),
    }
}

/// Who it is about and until when they are banned. `since` is the start of the ban of somebody, who
/// may be another one of several addresses.
fn title(
    state: &TuiState,
    subject: &Subject,
    since: Option<(&Banned, u64)>,
    now: u64,
    width: usize,
) -> Vec<Line<'static>> {
    let index = &state.ban_index;
    let since = |on: &Banned| since.filter(|(banned, _)| *banned == on).map(|(_, at)| at);
    let own_since = match subject {
        Subject::Attacker(who, _) => since(&Banned::Who(who.clone())),
        Subject::Network(net) => since(&Banned::Network(*net)),
        Subject::Other(_) => None,
    };
    let allowlisted = state.is_subject_allowlisted(subject);
    let (own, network) = match subject {
        Subject::Attacker(who @ Who::Address(ip), _) => {
            (index.own(who, now), (!allowlisted).then(|| index.around(*ip, now)).flatten())
        }
        Subject::Attacker(who, _) => (index.own(who, now), None),
        Subject::Network(net) => (index.network(*net, now), None),
        Subject::Other(_) => {
            let text = format!(" planted key {} · revoked", clean_text(&subject.name()));
            return wrapped(&text, width);
        }
    };
    let mut parts = vec![format!(" {}", clean_text(&subject.name()))];
    match (own, network) {
        (Some(hold), _) => parts.push(until(hold, own_since, now)),
        (None, None) => parts.push("not banned".to_owned()),
        (None, Some(_)) => {}
    }
    if let Some((net, hold)) = network {
        parts.push(format!("its network {net} is {}", until(hold, since(&Banned::Network(net)), now)));
    }
    wrapped(&parts.join(" · "), width)
}

fn wrapped(text: &str, width: usize) -> Vec<Line<'static>> {
    let parts = wrap(text, width.saturating_sub(2)).into_iter();
    parts.map(|part| Line::from(Span::styled(format!(" {part}"), bold(FG)))).collect()
}

/// `banned from 13:32 to 14:32 UTC (52 min left)`.
fn until(hold: Hold, since_ms: Option<u64>, now_ms: u64) -> String {
    let state = match (hold.let_in, hold.tarpit) {
        (true, false) => "let in by your allowlist; without it banned",
        (true, true) => "let in by your allowlist; without it held in fake pages",
        (false, true) => "held in fake pages",
        (false, false) => "banned",
    };
    let from = since_ms.map(|at| format!(" from {}", format_minute(at, now_ms))).unwrap_or_default();
    match hold.until_ms {
        0 => format!("{state}{from} until somebody lifts the ban"),
        end => {
            let word = if since_ms.is_some() { "to" } else { "until" };
            let left = format_span(end.saturating_sub(now_ms));
            format!("{state}{from} {word} {} UTC ({left} left)", format_minute(end, now_ms))
        }
    }
}

/// `why` is the reason for the ban, if somebody is banned.
fn told_lines(story: &Story, why: Option<&Why>, now_ms: u64, width: usize) -> Vec<Line<'static>> {
    let plain = Style::default();
    let mut lines = Vec::new();
    let label = if why.is_some() { "WHY" } else { "LAST" };
    if let Some(why) = why.or(story.last.as_ref()) {
        lines.extend(labelled(label, &why.sentence, width, bold(FG)));
        match why.let_go {
            Some(LetGo::WatchingOnly) => {
                lines.extend(labelled("", "Not blocked: Haldir only watches (shadow_mode).", width, plain.fg(WARN)));
            }
            Some(LetGo::Allowlisted) => {
                lines.extend(labelled("", "Not blocked: the address is on your allowlist.", width, plain.fg(WARN)));
            }
            None => {}
        }
        if why.proof != Proof::Unknown {
            lines.extend(labelled("PROOF", &why.proof.text(), width, plain));
        }
        let request = why.request.as_deref().unwrap_or("path not recorded");
        lines.extend(labelled("REQUEST", request, width, plain));
        if story.offenses > 1 {
            lines.extend(labelled("OFFENCES", &story.offenses.to_string(), width, plain));
        }
        if let Some(class) = class_name(story.class) {
            lines.extend(labelled("SEEN AS", class, width, plain));
        }
        lines.extend(labelled("RULE", &why.code, width, plain.fg(SUBTLE)));
    }
    lines.push(Line::from(""));
    let count = format!("{} {}", story.contacts, if story.contacts == 1 { "event" } else { "events" });
    let count = if story.more { format!("the last {count}, older ones are not shown") } else { count };
    lines.extend(labelled("STORY", &count, width, bold(SUBTLE)));
    lines.extend(story.steps.iter().flat_map(|step| step_lines(step, now_ms, width)));
    lines
}

fn step_lines(step: &Step, now_ms: u64, width: usize) -> Vec<Line<'static>> {
    let time = format_event_time(step.at_ms, now_ms);
    let indent = time.chars().count() + 5;
    let mut text = clean_text(&step.text).into_owned();
    if step.times > 1 {
        text.push_str(&format!(" ({} times, until {})", step.times, format_event_time(step.until_ms, now_ms)));
    }
    let style = if step.by_haldir { bold(FG) } else { Style::default() };
    let parts = wrap(&text, width.saturating_sub(indent + 1)).into_iter().enumerate();
    parts
        .map(|(n, part)| {
            let head = if n == 0 { format!("   {time}  ") } else { " ".repeat(indent) };
            Line::from(vec![Span::styled(head, Style::default().fg(SUBTLE)), Span::styled(part, style)])
        })
        .collect()
}

fn class_name(class: ActorClass) -> Option<&'static str> {
    match class {
        ActorClass::Unknown => None,
        ActorClass::Benign => Some("harmless"),
        ActorClass::Scanner => Some("a scanner"),
        ActorClass::HumanAttacker => Some("a person who attacks"),
        // Whoever reads what no browser shows. Most of them are programs, few of them think.
        ActorClass::AiAgent => Some("a program that reads the source of a page"),
    }
}
