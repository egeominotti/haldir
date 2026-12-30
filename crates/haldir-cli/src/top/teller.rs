//! Reads the story of an attacker or of a ban from the database.

use std::collections::HashSet;

use haldir_storage::{HistoryOf, SavedBan, SavedEvents, SqliteStore, StorageError};
use ipnet::IpNet;

use super::attackers::Who;
use super::bans::Banned;
use super::story::{MAX_STORY_EVENTS, Story, Subject, banned_by, merge, tell};
use crate::planted_keys::{hand_overs, keys_in, uses};

/// Of more addresses of one attacker, a story tells only what led to their bans.
const MAX_ADDRESSES: usize = 20;

/// Why somebody is banned, if the database does not know it.
pub(crate) const UNEXPLAINED: &str = "No saved event explains this ban. It came from another node, or its events \
                                      were already deleted or are not saved yet";

/// The error is what the operator reads instead of the story.
pub async fn read_story(store: Option<&SqliteStore>, subject: &Subject) -> Result<Story, String> {
    if matches!(subject, Subject::Other(_)) {
        return Err("Somebody used this planted key, so Haldir revoked it. For 24 hours they are in the first \
                    list, if Haldir knows who it was"
            .to_owned());
    }
    let Some(store) = store else {
        return Err("No database is open, so nobody knows what happened".to_owned());
    };
    let story = read(store, subject).await.map_err(|err| format!("The database cannot be read: {err}"))?;
    story.ok_or_else(|| UNEXPLAINED.to_owned())
}

async fn read(store: &SqliteStore, subject: &Subject) -> Result<Option<Story>, StorageError> {
    let all: Vec<&Who> = match subject {
        Subject::Attacker(who, others) => std::iter::once(who).chain(others).collect(),
        Subject::Network(_) | Subject::Other(_) => Vec::new(),
    };
    let targets = match subject {
        Subject::Network(net) => vec![net.to_string()],
        _ => all.iter().flat_map(|who| targets_of(who)).collect::<HashSet<_>>().into_iter().collect(),
    };
    let mut bans = store.load_bans_of_async(targets, MAX_STORY_EVENTS + 1).await?;
    let too_many = bans.len() > MAX_STORY_EVENTS;
    if too_many {
        bans.remove(0);
    }
    let mut reads = Vec::new();
    for whose in all.iter().take(MAX_ADDRESSES).filter_map(|who| history_of(who)) {
        reads.push(store.load_events_of_async(whose, MAX_STORY_EVENTS).await?);
    }
    // What led to a ban of the network belongs to the network, and only explains the ban of the address.
    let own = |ban: &&SavedBan| all.is_empty() || matches!(banned_by(&ban.action), Some(Banned::Who(who)) if all.contains(&&who));
    let events = bans.iter().filter(own).filter_map(|ban| ban.event.clone()).collect();
    let more = if all.is_empty() { too_many } else { all.len() > MAX_ADDRESSES };
    reads.push(SavedEvents { events, more, ..SavedEvents::default() });
    let read = merge(reads);
    if read.events.is_empty() && bans.iter().all(|ban| ban.event.is_none()) {
        return Ok(None);
    }
    let sole = if let [who] = all[..] { Some(who) } else { None };
    let used = uses(read.events.iter().map(|event| &event.record));
    let takers = if used.is_empty() { Vec::new() } else { store.load_takers_async(keys_in(&used)).await? };
    Ok(Some(Story { passed: hand_overs(&used, takers.iter()), ..tell(&read, &bans, sole) }))
}

/// The names under which the database has bans that hold somebody: their own, and every network around.
fn targets_of(who: &Who) -> Vec<String> {
    match who {
        Who::Pod(name) => vec![name.clone()],
        Who::Address(ip) => {
            let widest = IpNet::from(*ip).max_prefix_len();
            let around = (0..=widest).filter_map(|size| IpNet::new(*ip, size).ok());
            std::iter::once(ip.to_string()).chain(around.map(|net| net.trunc().to_string())).collect()
        }
    }
}

fn history_of(who: &Who) -> Option<HistoryOf> {
    match who {
        Who::Address(ip) => Some(HistoryOf::Address(*ip)),
        // Kubernetes allows no slash in the names of a namespace and of a pod.
        Who::Pod(name) => {
            let mut parts = name.rsplitn(3, '/').map(str::to_owned);
            let (pod, namespace, cluster) = (parts.next()?, parts.next()?, parts.next()?);
            Some(HistoryOf::Pod { cluster, namespace, pod })
        }
    }
}
