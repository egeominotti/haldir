//! Who touched a trap: one row for each attacker instead of one for each event.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;

use haldir_core::{ActorKey, AuditRecord, CanaryId, CanaryKind, canonical_ip};
use haldir_storage::SavedEvent;
use serde::Serialize;

use super::sanitize::clean_text;
use super::wording::{bare_code, describe};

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
    /// More addresses that used the same planted credential.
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

struct Row {
    contacts: usize,
    first_ms: u64,
    last_ms: u64,
    last: usize,
    addresses: Vec<Who>,
    kinds: Vec<String>,
}

/// Groups events, oldest first, into attackers, the latest first.
pub fn group(events: &[SavedEvent]) -> Vec<Attacker> {
    let same = same_credential(events);
    let mut rows: Vec<Row> = Vec::new();
    let mut of_who: HashMap<Who, usize> = HashMap::new();
    let mut seen: HashSet<Who> = HashSet::new();
    for (index, event) in events.iter().enumerate().filter(|(_, event)| is_contact(&event.record)) {
        let who = Who::of(&event.record.actor);
        let head = same.get(&who).unwrap_or(&who);
        let at = *of_who.entry(head.clone()).or_insert_with(|| {
            rows.push(Row {
                contacts: 0,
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
    let mut attackers: Vec<Attacker> = rows.into_iter().filter_map(|row| attacker(row, events)).collect();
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

/// For each address that used a planted credential after another one did, the one that stands for all.
/// Reading a decoy that holds the credential is not using it: every reader gets the same one.
fn same_credential(events: &[SavedEvent]) -> HashMap<Who, Who> {
    let mut first_user: HashMap<CanaryId, Who> = HashMap::new();
    let mut heads: HashMap<Who, Who> = HashMap::new();
    for event in events.iter().map(|event| &event.record).filter(|event| used_credential(event)) {
        let Some(credential) = event.canary_id else { continue };
        // A pod stands for the system that reported the key, if that did not say who used it.
        let who @ Who::Address(_) = Who::of(&event.actor) else { continue };
        let who = head_of(&heads, who);
        let first = first_user.entry(credential).or_insert_with(|| who.clone()).clone();
        let head = head_of(&heads, first);
        if head != who {
            heads.insert(who, head);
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

fn used_credential(event: &AuditRecord) -> bool {
    use CanaryKind::{ApiKey, AwsAccessKey, BearerToken, SshPubKey};
    let code = bare_code(&event.reason);
    // Many visitors come through a proxy that does not say who they are.
    is_contact(event)
        && !event.reason.starts_with("unnamed_client_of_proxy_")
        && matches!(event.canary_kind, Some(ApiKey | AwsAccessKey | BearerToken | SshPubKey))
        && (matches!(code, "hard_canary_tripped" | "hard_canary") || code.starts_with("external_canary_ingest"))
}
