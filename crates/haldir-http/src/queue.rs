//! Who comes next when all slots are taken, and who makes way for it. Without an order, the thousands of requests
//! that an attacker still wanted took each slot that came free, and a visitor who wanted one page got none.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::ops::Deref;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::held::Held;
use crate::places::{Idle, Places, Table};
pub(crate) use crate::rules::Rules;
use crate::slots::Slot;

/// So many requests of one client have a turn. The others move up.
pub(crate) const AT_A_TIME: usize = 8;
/// Each place or earlier request of its client counts for a request as if it had come so much later. So whoever has
/// least comes first, and nobody waits for ever behind those who keep coming.
pub(crate) const BEHIND: Duration = Duration::from_millis(100);

/// The waiting requests of one client in the order they came, and the room that they take.
#[derive(Default)]
pub(crate) struct Queue { requests: BTreeMap<u64, Request>, size: usize }

impl Queue {
    pub(crate) fn size(&self) -> usize { self.size }

    fn insert(&mut self, id: u64, request: Request) {
        self.size += request.size;
        self.requests.insert(id, request);
    }

    fn remove(&mut self, id: u64) -> Option<Request> { self.requests.remove(&id).inspect(|request| self.size = self.size.saturating_sub(request.size)) }

    fn asks(&mut self, id: u64) -> bool { self.requests.get_mut(&id).map(|request| request.asks = true).is_some() }
}

impl Deref for Queue {
    type Target = BTreeMap<u64, Request>;

    fn deref(&self) -> &Self::Target { &self.requests }
}

pub(crate) struct Request {
    came: Instant,
    /// Since when it counts as waiting, see [`BEGUN`].
    pub(crate) turn: Instant,
    /// So many slots its client may have.
    pub(crate) share: usize,
    /// The room that it takes: see [`crate::waiting_room`].
    pub(crate) size: usize,
    /// Its client had nothing yet and wanted nothing else, so nobody takes its room.
    pub(crate) is_first: bool,
    /// It has waited in vain for a slot that comes free by itself.
    asks: bool,
    /// Dropped if somebody else needs the room more.
    pub(crate) slot: oneshot::Sender<Slot>,
}

impl Request {
    pub(crate) fn new(turn: Instant, share: usize, size: usize, is_first: bool, slot: oneshot::Sender<Slot>) -> Self {
        Self { came: Instant::now(), turn, share, size, is_first, asks: false, slot }
    }
}

/// So much earlier a request counts whose client has got something since it came: a page, whose parts it asks for now.
/// That is longer than anybody waits. Else, with more visitors than the app can serve, each would get some parts of a page
/// and hardly anybody all. See also `FOR_NEWCOMERS` in `slots.rs`.
pub(crate) const BEGUN: Duration = Duration::from_secs(4);
/// If it has got nothing yet, the time counts that it has been here, at most so much. It may have waited in vain before.
pub(crate) const CAME: Duration = Duration::from_secs(2);
/// Longer than anybody waits: all others come before.
pub(crate) const AFTER_ALL: Duration = Duration::from_secs(60);

pub(crate) fn behind(rank: usize) -> Duration { BEHIND.saturating_mul(u32::try_from(rank).unwrap_or(u32::MAX)) }

/// Whoever comes gets a slot, or waits for one.
pub(crate) enum Come { Slot(Slot), Waits(Waiting) }

/// A request that waits for a slot, until this is dropped.
pub(crate) struct Waiting { pub(crate) places: Places, pub(crate) client: IpAddr, pub(crate) id: u64, pub(crate) slot: oneshot::Receiver<Slot> }

impl Waiting {
    /// The slot, or nothing if somebody else needs the room more.
    pub(crate) async fn slot(&mut self) -> Option<Slot> { (&mut self.slot).await.ok() }

    /// From now on somebody may have to make way for this request. Says how many had to go for all that wait.
    pub(crate) fn make_way(&self, rules: &Rules) -> usize {
        let mut table = self.places.lock();
        if !table.queues.get_mut(&self.client).is_some_and(|queue| queue.asks(self.id)) { return 0; }
        if table.decided.is_some_and(|at| at.elapsed() < rules.every) { return 0; }
        table.decided = Some(Instant::now());
        table.decide(rules)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) { self.places.lock().leave(self.client, self.id); }
}

impl Table {
    pub(crate) fn wait(&mut self, client: IpAddr, id: u64, request: Request) {
        self.waiting += request.size;
        if request.is_first { self.first += request.size; }
        self.visits.begins(client);
        self.queues.entry(client).or_default().insert(id, request);
    }

    pub(crate) fn leave(&mut self, client: IpAddr, id: u64) -> Option<Request> {
        let queue = self.queues.get_mut(&client)?;
        let request = queue.remove(id)?;
        if queue.is_empty() { self.queues.remove(&client); }
        self.waiting = self.waiting.saturating_sub(request.size);
        if request.is_first { self.first = self.first.saturating_sub(request.size); }
        self.visits.ends(client);
        Some(request)
    }

    pub(crate) fn last(&self, client: &IpAddr) -> Duration { if self.crowd.has(Some(*client)) { AFTER_ALL } else { Duration::ZERO } }

    /// The first of these requests, as far as their client may have more slots.
    fn turns<'a>(&self, client: &IpAddr, requests: impl Iterator<Item = (&'a u64, &'a Request)>) -> impl Iterator<Item = (&'a u64, &'a Request)> {
        let has = self.slots.of(client);
        requests.take(AT_A_TIME).enumerate().filter(move |(n, (_, request))| has + n < request.share).map(|(_, one)| one)
    }

    /// When the first request of a client has its turn among those who have got nothing yet, if it is one of them.
    fn as_newcomer(&self, client: &IpAddr, request: &Request) -> Option<Instant> {
        if self.has(Some(*client)) > 0 || self.visits.has_begun(*client) { return None; }
        let several = if self.queues.get(client).is_some_and(|queue| queue.len() > 1) { BEGUN } else { Duration::ZERO };
        Some(request.came + several + self.last(client))
    }

    /// Those whose turn is next, and the first of them is last. Counted are the places of the client, and its requests
    /// that came before. In the line `for_newcomers` is one request of each client that has got nothing yet.
    /// Who comes to a site wants one page, and does not wait there for those who want several things at a time.
    pub(crate) fn line_up(&self, most: usize, for_newcomers: bool) -> Vec<(IpAddr, u64)> {
        let mut turns = Vec::new();
        for (client, queue) in &self.queues {
            let mut all = self.turns(client, queue.iter());
            if for_newcomers {
                turns.extend(all.next().and_then(|(id, request)| Some((self.as_newcomer(client, request)?, *id, *client))));
                continue;
            }
            let last = self.last(client);
            turns.extend(all.zip(self.has(Some(*client))..).map(|((id, request), rank)| (request.turn + behind(rank) + last, *id, *client)));
        }
        if turns.len() > most {
            turns.select_nth_unstable(most);
            turns.truncate(most);
        }
        turns.sort_unstable_by_key(|turn| Reverse(*turn));
        turns.into_iter().map(|(_, id, client)| (client, id)).collect()
    }

    /// Ends a place for each request that asks, as far as somebody has to make way for it. Its slot goes to that
    /// request. Says how many. Where slots come free only this way, one in so many is for newcomers here too: there was
    /// always somebody who had begun, and a visitor got none.
    fn decide(&mut self, rules: &Rules) -> usize {
        let mut held = Held::of_all(self, rules);
        let (mut turns, mut newcomers, mut crowd) = (Vec::new(), Vec::new(), self.look_for_crowd(rules));
        for (client, queue) in &self.queues {
            let (ranks, last) = (held.has(client).., self.last(client));
            let mut asking = self.turns(client, queue.iter().filter(|(_, request)| request.asks)).peekable();
            newcomers.extend(asking.peek().and_then(|(id, request)| Some((self.as_newcomer(client, request)?, *client, 0, **id))));
            turns.extend(asking.zip(ranks).map(|((id, request), rank)| (request.turn + behind(rank) + last, *client, rank, *id)));
        }
        turns.sort_unstable();
        newcomers.sort_unstable();
        let stands = |id: &u64| self.taken.get(id).is_some_and(|place| rules.end(place));
        let mut still = Still::new(self.idle(rules.short).filter(|(idle, _)| stands(&idle.id)).map(|(idle, place)| (idle, place.client())).collect());

        let (promised, mut more) = self.promised();
        let (mut ended, mut none_from, mut none_old_from) = (0, usize::MAX, usize::MAX);
        let (mut turns, mut newcomers, mut seen) = (turns.into_iter(), newcomers.into_iter(), HashSet::new());
        while let Some((_, client, rank, request)) = self.slots.is_for_newcomer().then(|| newcomers.next()).flatten().or_else(|| turns.next()) {
            if !seen.insert(request) { continue; }
            // A slot is on its way for each of these.
            if promised.contains(&request) {
            } else if more > 0 {
                more -= 1;
            } else {
                if rank >= none_from { continue; }
                let found = still.one(rules, &held, rank);
                let found = found.or_else(|| if rank < none_old_from { held.oldest_in_use(rank) } else { None });
                if found.is_none() { none_old_from = rank.min(none_old_from); }
                let found = found.or_else(|| if rank == 0 { crowd.one(self) } else { None });
                let Some((id, owner)) = found else {
                    // Nor for whoever has as much or more.
                    none_from = rank;
                    continue;
                };
                still.ids.remove(&id);
                self.end(id);
                self.slots.is_coming(id, client, request);
                self.slots.one_goes();
                ended += 1;
                if let Some(owner) = owner { held.gives_up(owner, id); }
            }
            held.gets_one(client);
        }
        ended
    }
}

/// Those who stand still, the longest first. In `ids` are those of them that are not gone yet.
struct Still { all: VecDeque<(Idle, Option<IpAddr>)>, ids: HashSet<u64> }

impl Still {
    fn new(mut all: Vec<(Idle, Option<IpAddr>)>) -> Self {
        all.sort_unstable_by_key(|(idle, _)| Reverse(*idle));
        Self { ids: all.iter().map(|(idle, _)| idle.id).collect(), all: all.into() }
    }

    /// The first one that goes for somebody with `rank`.
    fn one(&mut self, rules: &Rules, held: &Held, rank: usize) -> Option<(u64, Option<IpAddr>)> {
        while self.all.front().is_some_and(|(idle, _)| !self.ids.contains(&idle.id)) { self.all.pop_front(); }
        let (most, crowded) = (held.most(), self.ids.len() >= rules.crowd);
        // In a crowd of clients with one place each, a visitor still gets the pictures of a page.
        let has_more = |has: usize| (has == most && most > rank + 1) || (crowded && has > rank / AT_A_TIME);
        let goes = |(idle, owner): &(Idle, Option<IpAddr>)| {
            (idle.waited >= rules.long || owner.is_some_and(|owner| has_more(held.has(&owner)))) && self.ids.contains(&idle.id)
        };
        let (idle, owner) = self.all.iter().position(goes).and_then(|n| self.all.remove(n))?;
        Some((idle.id, owner))
    }
}

#[cfg(test)]
#[path = "queue_tests.rs"]
mod tests;
