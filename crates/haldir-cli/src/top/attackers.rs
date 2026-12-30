//! Who touched a trap: one row for each attacker instead of one for each event.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;

use haldir_core::{ActorKey, AuditRecord, canonical_ip};
use haldir_storage::SavedEvent;
use serde::Serialize;

use super::sanitize::clean_text;
use super::wording::{bare_code, describe};
use crate::planted_keys::HandOver;

/// Different contacts counted for the summary of one row.
const MAX_KINDS: usize = 64;

/// One address, whatever its sessions, or one pod.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(untagged)]
pub enum Who {
    Address(IpAddr),
    Pod(String),
}

impl Who {
    pub fn of(actor: &ActorKey) -> Self {
        match actor {
            ActorKey::Ip(ip) | ActorKey::Session { ip, .. } => Self::Address(canonical_ip(*ip)),
            ActorKey::Workload { cluster, namespace, pod, .. } => Self::pod(cluster, namespace, pod),
        }
    }

    pub(crate) fn pod(cluster: &str, namespace: &str, pod: &str) -> Self {
        Self::Pod(clean_text(&format!("{cluster}/{namespace}/{pod}")).into_owned())
    }
}

impl fmt::Display for Who {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(ip) => ip.fmt(f),
            Self::Pod(name) => f.write_str(name),
        }
    }
}

/// One row of the first screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Attacker {
    /// The address that touched a trap last.
    pub who: Who,
    /// More addresses of the same attacker: one took a planted key, the others used it.
    pub others: Vec<Who>,
    pub contacts: usize,
    pub first_ms: u64,
    pub last_ms: u64,
    /// What it touched, in the order of time: `hidden link, then /.env`.
    pub what: String,
    /// The last contact had no consequences because of `shadow_mode` or the allowlist.
    pub let_go: Option<LetGo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LetGo {
    WatchingOnly,
    Allowlisted,
}

impl LetGo {
    pub(crate) fn of(event: &AuditRecord) -> Option<Self> {
        if event.reason.starts_with("allowlisted_") {
            Some(Self::Allowlisted)
        } else {
            event.shadow_mode.then_some(Self::WatchingOnly)
        }
    }
}

impl Attacker {
    pub fn is(&self, who: &Who) -> bool {
        self.who == *who || self.others.contains(who)
    }
}

/// Whether an event is something the attacker did. The copy of a ban from another node and the ban
/// that an operator typed are not.
pub(crate) fn is_contact(event: &AuditRecord) -> bool {
    !matches!(event.decision.as_str(), "peer_synced" | "peer_anti_entropy")
        && !bare_code(&event.reason).starts_with("operator_ban_cidr")
}

/// A clean visitor read a decoy at an address that programs ask for on any site, like `/openapi.json`. Only what becomes of the
/// keys in it says something about them.
fn is_mere_reading(event: &AuditRecord) -> bool {
    event.decision == "decoy_served" && bare_code(&event.reason).starts_with("decoy_read:")
}

struct Row {
    contacts: usize,
    /// Whether they did more than read a decoy that is no secret.
    is_attack: bool,
    first_ms: u64,
    last_ms: u64,
    last: usize,
    addresses: Vec<Who>,
    kinds: Vec<String>,
}

/// Groups events, oldest first, into attackers, the latest first. `passed` are the planted keys that went from one address to
/// another one.
pub fn group(events: &[SavedEvent], passed: &[HandOver]) -> Vec<Attacker> {
    let same = same_attacker(passed);
    let mut rows: Vec<Row> = Vec::new();
    let mut of_who: HashMap<Who, usize> = HashMap::new();
    let mut seen: HashSet<Who> = HashSet::new();
    for (index, event) in events.iter().enumerate().filter(|(_, event)| is_contact(&event.record)) {
        let who = Who::of(&event.record.actor);
        let head = same.get(&who).unwrap_or(&who);
        let at = *of_who.entry(head.clone()).or_insert_with(|| {
            rows.push(Row {
                contacts: 0,
                is_attack: false,
                first_ms: u64::MAX,
                last_ms: 0,
                last: index,
                addresses: Vec::new(),
                kinds: Vec::new(),
            });
            rows.len() - 1
        });
        let Some(row) = rows.get_mut(at) else { continue };
        row.contacts += 1;
        row.is_attack |= !is_mere_reading(&event.record);
        row.first_ms = row.first_ms.min(event.record.timestamp_ms);
        if event.record.timestamp_ms >= row.last_ms {
            (row.last_ms, row.last) = (event.record.timestamp_ms, index);
        }
        if row.kinds.len() < MAX_KINDS {
            let kind = describe(&event.record, event.request.as_ref().map(|r| r.path.as_str())).short;
            if !row.kinds.contains(&kind) {
                row.kinds.push(kind);
            }
        }
        if seen.insert(who.clone()) {
            row.addresses.push(who);
        }
    }
    // Somebody may have taken a key long before these events.
    for taker in passed.iter().map(|one| Who::Address(one.taken_by)) {
        let row = of_who.get(same.get(&taker).unwrap_or(&taker)).and_then(|at| rows.get_mut(*at));
        if let Some(row) = row.filter(|_| seen.insert(taker.clone())) {
            row.addresses.insert(0, taker);
        }
    }
    let mut attackers: Vec<Attacker> = rows.into_iter().filter(|row| row.is_attack).filter_map(|row| attacker(row, events)).collect();
    attackers.sort_by(|a, b| b.last_ms.cmp(&a.last_ms).then_with(|| a.who.cmp(&b.who)));
    attackers
}

fn attacker(row: Row, events: &[SavedEvent]) -> Option<Attacker> {
    let last = &events.get(row.last)?.record;
    let who = Who::of(&last.actor);
    Some(Attacker {
        others: row.addresses.into_iter().filter(|other| *other != who).collect(),
        who,
        contacts: row.contacts,
        first_ms: row.first_ms,
        last_ms: row.last_ms,
        what: summary(&row.kinds),
        let_go: LetGo::of(last),
    })
}

fn summary(kinds: &[String]) -> String {
    match kinds {
        [] => String::new(),
        [one] => one.clone(),
        [first, second] => format!("{first}, then {second}"),
        [first, second, rest @ ..] => format!("{first}, then {second} and {} more", rest.len()),
    }
}

/// For each address that is one attacker with another one, the address that stands for all.
fn same_attacker(passed: &[HandOver]) -> HashMap<Who, Who> {
    let mut heads: HashMap<Who, Who> = HashMap::new();
    for one in passed {
        let [taker, user] = [one.taken_by, one.used_by].map(|ip| head_of(&heads, Who::Address(ip)));
        if taker != user {
            heads.insert(user, taker);
        }
    }
    heads.keys().map(|who| (who.clone(), head_of(&heads, who.clone()))).collect()
}

fn head_of(heads: &HashMap<Who, Who>, mut who: Who) -> Who {
    while let Some(head) = heads.get(&who) {
        who = head.clone();
    }
    who
}
