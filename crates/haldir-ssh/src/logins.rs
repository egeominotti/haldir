//! The connections of each visitor, so that one finds the others in `who`, `last` and the login log.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use haldir_core::{ActorKey, Login, ShellHost};

use crate::config::now_unix_ms;

/// Visitors that are remembered. One of them takes a few KiB at most.
const MAX_VISITORS: usize = 1_024;
/// Of one visitor. More would not fit into what a line of the shell may print of the login log.
const MAX_LOGINS: usize = 16;

/// A login and the number that finds it again.
type Entry = (u64, Login);

#[derive(Default)]
pub(crate) struct Logins(Mutex<HashMap<ActorKey, VecDeque<Entry>>>);

impl Logins {
    fn all(&self) -> MutexGuard<'_, HashMap<ActorKey, VecDeque<Entry>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Notes down a login on `host`, which lasts until the seat is dropped.
    pub(crate) fn enter(self: &Arc<Self>, visitor: &ActorKey, host: &ShellHost) -> Seat {
        let mut all = self.all();
        if all.len() >= MAX_VISITORS && !all.contains_key(visitor) {
            // Who left first is forgotten first, and who is still there at last.
            let left = |logins: &VecDeque<Entry>| logins.iter().map(|(_, login)| login.until_ms.unwrap_or(u64::MAX)).max();
            if let Some(oldest) = all.iter().min_by_key(|(_, logins)| left(logins)).map(|(visitor, _)| visitor.clone()) {
                all.remove(&oldest);
            }
        }
        let logins = all.entry(visitor.clone()).or_default();
        if logins.len() >= MAX_LOGINS {
            let ended = logins.iter().position(|(_, login)| login.until_ms.is_some());
            logins.remove(ended.unwrap_or(0));
        }
        let id = logins.back().map_or(0, |(id, _)| id.wrapping_add(1));
        logins.push_back((id, host.as_login()));
        drop(all);
        Seat { logins: Arc::clone(self), visitor: visitor.clone(), id }
    }
}

/// A connection that is logged in.
pub(crate) struct Seat {
    logins: Arc<Logins>,
    visitor: ActorKey,
    id: u64,
}

impl Seat {
    fn change(&self, change: impl FnOnce(&mut Login)) {
        let mut all = self.logins.all();
        let own = all.get_mut(&self.visitor).and_then(|logins| logins.iter_mut().find(|(id, _)| *id == self.id));
        if let Some((_, login)) = own {
            change(login);
        }
    }

    pub(crate) fn open_terminal(&self) {
        self.change(|login| login.has_terminal = true);
    }

    /// A line is typed here at `now_ms`. Returns the other connections of the visitor.
    pub(crate) fn others(&self, now_ms: u64) -> Vec<Login> {
        self.change(|login| login.active_ms = now_ms);
        let all = self.logins.all();
        let logins = all.get(&self.visitor).into_iter().flatten();
        logins.filter(|(id, _)| *id != self.id).map(|(_, login)| login.clone()).collect()
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.change(|login| login.until_ms = Some(now_unix_ms()));
    }
}
