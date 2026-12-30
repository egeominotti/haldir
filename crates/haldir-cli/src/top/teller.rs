//! Reads the story of an attacker or of a ban from the database.

use haldir_storage::{HistoryOf, SqliteStore, StorageError};

use super::attackers::Who;
use super::story::{MAX_STORY_EVENTS, Story, Subject, merge, tell};

/// Addresses with the same planted credential that one story covers.
const MAX_ADDRESSES: usize = 20;

/// The error is what the operator reads instead of the story.
pub async fn read_story(store: Option<&SqliteStore>, subject: &Subject) -> Result<Story, String> {
    let Some(store) = store else {
        return Err("No database is open, so nobody knows what happened".to_owned());
    };
    read(store, subject).await.map_err(|err| format!("The database cannot be read: {err}"))?.ok_or_else(|| {
        "No saved event explains this ban. It came from another node, or its events were already deleted".to_owned()
    })
}

async fn read(store: &SqliteStore, subject: &Subject) -> Result<Option<Story>, StorageError> {
    let (whose, several): (Vec<HistoryOf>, bool) = match subject {
        Subject::Network(net) => (vec![HistoryOf::Network(*net)], true),
        Subject::Attacker(who, others) => {
            let all = std::iter::once(who).chain(others).filter_map(history_of);
            (all.take(MAX_ADDRESSES).collect(), !others.is_empty())
        }
        Subject::Other(_) => (Vec::new(), false),
    };
    let mut reads = Vec::with_capacity(whose.len());
    for one in whose {
        reads.push(store.load_events_of_async(one, MAX_STORY_EVENTS).await?);
    }
    let all = merge(reads);
    Ok((!all.events.is_empty()).then(|| tell(&all, several)))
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
