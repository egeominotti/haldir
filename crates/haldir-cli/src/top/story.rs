//! What one attacker did, why they are banned, and how sure that is.

use std::collections::HashMap;

use haldir_core::{ActorClass, EnforcementAction, canonical_ip};
use haldir_storage::{SavedBan, SavedEvent, SavedEvents};
use ipnet::IpNet;

use super::attackers::{LetGo, Who, is_contact};
use super::bans::{Banned, Hold};
use super::sanitize::clean_text;
use super::timefmt::format_span;
use super::wording::{Proof, describe};
use crate::planted_keys::HandOver;

/// Events read for one story.
pub const MAX_STORY_EVENTS: usize = 500;
/// The daemon lets a ban last from the latest request on, and saves the new end only if it is a minute
/// later or more.
const SAME_END_MS: u64 = 65_000;
/// How much earlier than its ban the clock of another node may date an event.
const SAME_TIME_MS: u64 = 5_000;

/// Whom a story is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// An attacker, with more addresses of theirs.
    Attacker(Who, Vec<Who>),
    Network(IpNet),
    /// A ban that names neither, such as the one of a fake credential.
    Other(String),
}

impl Subject {
    pub fn name(&self) -> String {
        match self {
            Self::Attacker(who, _) => who.to_string(),
            Self::Network(net) => net.to_string(),
            Self::Other(name) => name.clone(),
        }
    }
}

/// Equal steps in a row are one, with how often.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub at_ms: u64,
    pub until_ms: u64,
    pub times: usize,
    pub text: String,
    /// What Haldir did, not the attacker.
    pub by_haldir: bool,
}

/// An event as the reason for something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Why {
    pub sentence: String,
    pub proof: Proof,
    /// Method and path. Versions up to 0.3.17 did not save them.
    pub request: Option<String>,
    pub code: String,
    pub at_ms: u64,
    pub let_go: Option<LetGo>,
}

/// A ban that nobody lifted, over or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ban {
    pub on: Banned,
    pub at_ms: u64,
    /// `u64::MAX` for a ban without an end.
    pub until_ms: u64,
    /// `None` if no saved event led to it.
    pub why: Option<Why>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Story {
    /// The latest event.
    pub last: Option<Why>,
    /// Oldest first.
    pub bans: Vec<Ban>,
    pub class: ActorClass,
    pub offenses: u32,
    pub contacts: usize,
    pub steps: Vec<Step>,
    /// Older events exist, which are not part of `steps`.
    pub more: bool,
    /// The planted keys that link several addresses.
    pub passed: Vec<HandOver>,
}

impl Story {
    /// The ban behind `hold`, and when it started. The start is not known if the ban goes on from an
    /// earlier one, or if a longer one that is not saved holds as well.
    pub fn cause(&self, on: &Banned, hold: Hold, now_ms: u64) -> Option<(&Ban, Option<u64>)> {
        let of_this = || self.bans.iter().filter(|ban| ban.on == *on);
        let off = |ban: &&Ban| ban.until_ms.abs_diff(hold.end_ms());
        if let Some(ban) = of_this().filter(|ban| off(ban) <= SAME_END_MS).min_by_key(off) {
            let known = ban.why.is_some() && is_fresh(on, ban.at_ms, &self.bans);
            return Some((ban, known.then_some(ban.at_ms)));
        }
        // What a pod does while it is isolated makes the isolation longer, and that is not saved.
        let may_run = |ban: &&Ban| match on {
            Banned::Who(Who::Pod(_)) => ban.until_ms.saturating_add(ban.until_ms.saturating_sub(ban.at_ms)) > now_ms,
            _ => ban.until_ms > now_ms,
        };
        of_this().rfind(may_run).map(|ban| (ban, None))
    }
}

/// Whether nothing held the target already when the ban began.
fn is_fresh(on: &Banned, at_ms: u64, all: &[Ban]) -> bool {
    !all.iter().any(|other| other.on == *on && other.at_ms < at_ms && other.until_ms > at_ms)
}

/// Tells the story of `read`, oldest first. `sole` is the only one it is about: everybody else is named.
/// `saved` are the bans of these attackers and of the networks around them.
pub fn tell(read: &SavedEvents, saved: &[SavedBan], sole: Option<&Who>) -> Story {
    let mut story = Story {
        last: None,
        bans: saved.iter().filter_map(|ban| ban_from(ban, read, sole)).collect(),
        class: ActorClass::Unknown,
        offenses: 0,
        contacts: 0,
        steps: Vec::new(),
        more: read.more,
        passed: Vec::new(),
    };
    let mut running: HashMap<Banned, (u64, String)> = HashMap::new();
    for event in &read.events {
        let record = &event.record;
        let at_ms = record.timestamp_ms;
        if record.actor_class != ActorClass::Unknown {
            story.class = record.actor_class;
        }
        story.offenses = story.offenses.max(record.offense_count);
        story.contacts += usize::from(is_contact(record));
        let why = why_of(event, sole);
        push(&mut story.steps, at_ms, why.sentence.clone(), false);
        story.last = Some(why);

        let actor = Who::of(&record.actor);
        let caused: Vec<&SavedBan> =
            saved.iter().filter(|ban| ban.event.as_ref().is_some_and(|cause| cause.id == event.id)).collect();
        // The event names one ban. Haldir may have ordered more, such as one of the whole network.
        let ordered = record.action.iter().chain(caused.iter().map(|ban| &ban.action)).filter_map(ban_of);
        let mut told: Vec<Banned> = Vec::new();
        for (on, text, secs) in ordered {
            if told.contains(&on) {
                continue;
            }
            let saved = caused.iter().find(|ban| banned_by(&ban.action).as_ref() == Some(&on));
            // What the kernel reports of an isolated pod says "isolate" again, and orders nothing.
            let until_ms = saved.map(|ban| ban.until_ms).or_else(|| Some(end_of(at_ms, secs?)));
            let goes_on = running.get(&on).is_some_and(|(until, was)| {
                *was == text && until_ms.is_none_or(|_| *until > at_ms)
            });
            // Repeating the attack renews the ban; only what changes for the attacker is a step.
            if !goes_on || saved.is_some_and(|ban| is_fresh(&on, ban.at_ms, &story.bans)) {
                let name = match &on {
                    Banned::Who(who) if *who != actor => format!("{who} "),
                    _ => prefix(&actor, sole),
                };
                push(&mut story.steps, at_ms, format!("{name}{text}"), true);
            }
            let before = running.get(&on).map_or(0, |(until, _)| *until);
            running.insert(on.clone(), (before.max(until_ms.unwrap_or(0)), text));
            told.push(on);
        }
    }
    story
}

/// The ban of another node has no event of ours behind it, but one that says where it came from.
fn ban_from(saved: &SavedBan, read: &SavedEvents, sole: Option<&Who>) -> Option<Ban> {
    let (on, ..) = ban_of(&saved.action)?;
    let shared = || {
        read.events.iter().find(|event| {
            let record = &event.record;
            !is_contact(record)
                && record.timestamp_ms.saturating_add(SAME_TIME_MS) >= saved.at_ms
                && record.action.as_ref().and_then(ban_of).is_some_and(|(banned, ..)| banned == on)
        })
    };
    let shared = if saved.event.is_none() { shared() } else { None };
    // The other node may have banned long before this one heard of it.
    let at_ms = shared.map_or(saved.at_ms, |event| event.record.timestamp_ms.max(saved.at_ms));
    let why = saved.event.as_ref().or(shared).map(|event| why_of(event, sole));
    Some(Ban { on, at_ms, until_ms: saved.until_ms, why })
}

fn why_of(event: &SavedEvent, sole: Option<&Who>) -> Why {
    let record = &event.record;
    let said = describe(record, event.request.as_ref().map(|request| request.path.as_str()));
    Why {
        sentence: format!("{}{}", prefix(&Who::of(&record.actor), sole), said.sentence),
        proof: said.proof,
        request: event.request.as_ref().map(request_line),
        code: clean_text(&record.reason).into_owned(),
        at_ms: record.timestamp_ms,
        let_go: LetGo::of(record),
    }
}

fn prefix(who: &Who, sole: Option<&Who>) -> String {
    if sole == Some(who) { String::new() } else { format!("{who} ") }
}

fn end_of(at_ms: u64, secs: u64) -> u64 {
    if secs == 0 { u64::MAX } else { at_ms.saturating_add(secs.saturating_mul(1_000)) }
}

/// Joins the events of several addresses, oldest first.
pub fn merge(reads: Vec<SavedEvents>) -> SavedEvents {
    let mut all = SavedEvents::default();
    for read in reads {
        all.unreadable += read.unreadable;
        all.more |= read.more;
        all.events.extend(read.events);
    }
    all.events.sort_by_key(|event: &SavedEvent| (event.record.timestamp_ms, event.id));
    all.events.dedup_by_key(|event| event.id);
    all
}

fn request_line(request: &haldir_storage::SavedRequest) -> String {
    let path = clean_text(&request.path);
    match &request.method {
        Some(method) => format!("{} {path}", clean_text(method)),
        None => path.into_owned(),
    }
}

fn push(steps: &mut Vec<Step>, at_ms: u64, text: String, by_haldir: bool) {
    match steps.last_mut() {
        Some(last) if last.text == text => {
            last.times += 1;
            last.until_ms = at_ms;
        }
        _ => steps.push(Step { at_ms, until_ms: at_ms, times: 1, text, by_haldir }),
    }
}

pub(crate) fn banned_by(action: &EnforcementAction) -> Option<Banned> {
    ban_of(action).map(|(on, ..)| on)
}

/// Whom an action bans, in which words, and for how many seconds: 0 until an operator lifts it, `None` if
/// the action does not say.
fn ban_of(action: &EnforcementAction) -> Option<(Banned, String, Option<u64>)> {
    let lasts = |secs: u64| {
        if secs == 0 { "until it is lifted".to_owned() } else { format!("for {}", format_span(secs * 1_000)) }
    };
    Some(match action {
        EnforcementAction::DropIp { ip, ttl_secs } => {
            let on = Banned::Who(Who::Address(canonical_ip(*ip)));
            (on, format!("banned {}", lasts(*ttl_secs)), Some(*ttl_secs))
        }
        EnforcementAction::DropCidr { cidr, ttl_secs } => {
            let text = format!("banned {}, with the network {cidr}", lasts(*ttl_secs));
            (Banned::Network(cidr.trunc()), text, Some(*ttl_secs))
        }
        EnforcementAction::TarpitIp { actor, ttl_secs } => {
            (Banned::Who(Who::of(actor)), format!("sent to fake pages {}", lasts(*ttl_secs)), Some(*ttl_secs))
        }
        EnforcementAction::TarpitCidr { cidr, ttl_secs } => {
            let text = format!("sent to fake pages {}, with the network {cidr}", lasts(*ttl_secs));
            (Banned::Network(cidr.trunc()), text, Some(*ttl_secs))
        }
        EnforcementAction::IsolateWorkload { cluster, namespace, pod, .. } => {
            (Banned::Who(Who::pod(cluster, namespace, pod)), "isolated by the network policy".to_owned(), None)
        }
        EnforcementAction::RevokeCredential { .. } | EnforcementAction::AuditOnly { .. } => return None,
    })
}
