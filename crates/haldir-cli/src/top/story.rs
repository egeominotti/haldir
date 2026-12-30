//! What one attacker did, why they are banned, and how sure that is.

use haldir_core::{ActorClass, AuditRecord, EnforcementAction};
use haldir_storage::{SavedEvent, SavedEvents};
use ipnet::IpNet;

use super::attackers::{LetGo, Who, is_contact};
use super::sanitize::clean_text;
use super::timefmt::format_span;
use super::wording::{Proof, describe};

/// Events read for one story.
pub const MAX_STORY_EVENTS: usize = 500;

/// Whom a story is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// An attacker, with more addresses that used the same planted credential.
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

/// The event that explains the ban, or the latest one if there is no ban.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Why {
    pub sentence: String,
    pub proof: Proof,
    /// Method and path. Versions up to 0.3.17 did not save them.
    pub request: Option<String>,
    pub code: String,
    pub at_ms: u64,
    /// It banned somebody, so the ban started then.
    pub banned: bool,
    pub let_go: Option<LetGo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Story {
    pub why: Option<Why>,
    pub class: ActorClass,
    pub offenses: u32,
    pub contacts: usize,
    pub steps: Vec<Step>,
    /// Older events exist, which are not part of `steps`.
    pub more: bool,
}

/// Tells the story of `read`, oldest first. `several` adds the address to each step.
pub fn tell(read: &SavedEvents, several: bool) -> Story {
    let mut story = Story {
        why: None,
        class: ActorClass::Unknown,
        offenses: 0,
        contacts: 0,
        steps: Vec::new(),
        more: read.more,
    };
    let (mut banned_until, mut last_ban) = (0u64, None);
    for event in &read.events {
        let record = &event.record;
        if record.actor_class != ActorClass::Unknown {
            story.class = record.actor_class;
        }
        story.offenses = story.offenses.max(record.offense_count);
        let contact = is_contact(record);
        story.contacts += usize::from(contact);
        let said = describe(record, event.request.as_ref().map(|r| r.path.as_str()));
        let who = if several { format!("{} ", Who::of(&record.actor)) } else { String::new() };
        push(&mut story.steps, record.timestamp_ms, format!("{who}{}", said.sentence), false);

        let ban = ban_of(record);
        if let Some((text, secs)) = &ban {
            let until = if *secs == 0 { u64::MAX } else { record.timestamp_ms.saturating_add(secs.saturating_mul(1_000)) };
            // Repeating the attack renews the ban; only what changes for the attacker is a step.
            if banned_until <= record.timestamp_ms || last_ban.as_ref() != Some(text) {
                push(&mut story.steps, record.timestamp_ms, format!("{who}{text}"), true);
            }
            banned_until = banned_until.max(until);
            last_ban = Some(text.clone());
        }
        let explains = ban.is_some() || !story.why.as_ref().is_some_and(|why| why.banned);
        if explains {
            story.why = Some(Why {
                sentence: format!("{who}{}", said.sentence),
                proof: said.proof,
                request: event.request.as_ref().map(request_line),
                code: clean_text(&record.reason).into_owned(),
                at_ms: record.timestamp_ms,
                banned: ban.is_some(),
                let_go: LetGo::of(record),
            });
        }
    }
    story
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

/// What an event did to the attacker, and for how many seconds (0: until an operator lifts it).
fn ban_of(event: &AuditRecord) -> Option<(String, u64)> {
    let lasts = |secs: u64| {
        if secs == 0 { "until it is lifted".to_owned() } else { format!("for {}", format_span(secs * 1_000)) }
    };
    match event.action.as_ref()? {
        EnforcementAction::DropIp { ttl_secs, .. } => Some((format!("banned {}", lasts(*ttl_secs)), *ttl_secs)),
        EnforcementAction::DropCidr { cidr, ttl_secs } => {
            Some((format!("banned {}, with the network {cidr}", lasts(*ttl_secs)), *ttl_secs))
        }
        EnforcementAction::TarpitIp { ttl_secs, .. } => {
            Some((format!("sent to fake pages {}", lasts(*ttl_secs)), *ttl_secs))
        }
        EnforcementAction::TarpitCidr { cidr, ttl_secs } => {
            Some((format!("sent to fake pages {}, with the network {cidr}", lasts(*ttl_secs)), *ttl_secs))
        }
        EnforcementAction::IsolateWorkload { .. } => Some(("isolated by the network policy".to_owned(), 0)),
        EnforcementAction::RevokeCredential { .. } | EnforcementAction::AuditOnly { .. } => None,
    }
}
