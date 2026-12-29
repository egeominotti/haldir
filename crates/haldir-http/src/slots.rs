//! Slots of which there are only so many. One that comes free is handed to whoever is next, see [`crate::queue`]. None
//! is kept back: it does not count against anybody that the app is slow, and a slow site needs all of them. But no
//! client gets more than its share, and with that it waits for one of its own.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::ending::Ending;
use crate::given_up::GivenUp;
use crate::memory_room::Ceiling;
use crate::places::{Places, Table};
use crate::queue::Request;

/// Whoever is cut for somebody who waits gives the slot back within this time.
const COMES_BACK: Duration = Duration::from_secs(1);
/// So many are lined up at once, for as long as this. To look at all who wait for each slot would take too long.
const AHEAD: usize = 64;
const LINED_UP: Duration = Duration::from_millis(20);
/// One in so many goes to whoever has waited longest and has got nothing yet. While more come than the app can serve, all the
/// others are for pages that have begun, and nobody else would get to begin. It is one in more if pages have more parts
/// than that, see [`PerVisit`], but no more than [`AT_LEAST`].
pub(crate) const FOR_NEWCOMERS: usize = 16;
const AT_LEAST: usize = 64;
/// Unless none of them has got one for so long.
const NONE_FOR: Duration = Duration::from_millis(400);

/// How many things those want who have got their first one. If more get to begin than there are slots for all that, no page is
/// ever complete. If fewer do, many get to begin at once whenever nobody else waits, and that is as bad.
#[derive(Default)]
struct PerVisit { visits: usize, more: usize }

impl PerVisit {
    /// What was long ago counts for less and less.
    fn begins(&mut self) {
        self.visits += 1;
        if self.visits > 2 * AT_LEAST { (self.visits, self.more) = (self.visits / 2, self.more / 2); }
    }

    /// An attacker may want any number of things, and that is soon forgotten.
    fn wants_more(&mut self) { self.more = (self.more + 1).min(AT_LEAST * self.visits.max(1)); }

    /// The first one too. A few visits say little.
    fn all(&self) -> usize { 1 + self.more / self.visits.max(AT_LEAST / 2) }
}

/// Given back when this is dropped.
pub(crate) struct Slot {
    places: Places,
    client: IpAddr,
    /// Its answer is meant to stay open, and does not count as being busy.
    open: bool,
    /// See [`crate::given_up`].
    given_up: Option<u64>,
}

impl Slot {
    pub(crate) fn new(places: Places, client: IpAddr) -> Self { Self { places, client, open: false, given_up: None } }

    /// An event stream or a tunnel. Else a visitor with one of these would pass for somebody who never makes a pause.
    pub(crate) fn stays_open(&mut self) {
        if !std::mem::replace(&mut self.open, true) { self.places.lock().visits.ends(self.client); }
    }

    /// Its client has given up, but the app still works on the request. Says when the slot is needed for somebody else.
    pub(crate) fn give_up(&mut self) -> Ending {
        let mut table = self.places.lock();
        let gone = GivenUp::new(table.next_id(), self.client);
        self.given_up = Some(gone.id);
        let needed = gone.needed.clone();
        table.slots.given_up.push(gone);
        needed
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let next = {
            let mut table = self.places.lock();
            // Somebody else has it already.
            if self.given_up.is_some_and(|id| !table.slots.forget(id)) { return; }
            table.slots.give_back(self.client);
            if !self.open { table.visits.has_got(self.client); }
            table.keep_promise()
        };
        if let Some((client, next)) = next { let _ = next.slot.send(Self::new(self.places.clone(), client)); }
        self.places.hand_out();
    }
}

#[derive(Default)]
struct Line {
    /// The next one is last.
    next: Vec<(IpAddr, u64)>,
    since: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Slots {
    in_use: usize,
    ceiling: Ceiling,
    /// How many each client has, with those that it has not taken up yet.
    of: HashMap<IpAddr, usize>,
    /// The places that were ended for somebody who waits. Their slots are not back yet.
    coming: HashMap<u64, Instant>,
    /// For these requests, and since when. They come before the line: some in it have waited longer, but nobody would
    /// go for them.
    promised: VecDeque<(IpAddr, u64, Instant)>,
    /// How many of the ended places are gone, and their slots come back now.
    owed: usize,
    /// Of all who wait, and of those who have nothing yet.
    lines: [Line; 2],
    /// How many went to somebody in one of them since the last one for newcomers, and when a client got one that had got
    /// nothing yet and wanted nothing else.
    handed: usize,
    newcomer: Option<Instant>,
    per_visit: PerVisit,
    /// Whose clients have given up.
    pub(crate) given_up: Vec<GivenUp>,
}

impl Slots {
    /// That of `place` is for `request` of `client`.
    pub(crate) fn is_coming(&mut self, place: u64, client: IpAddr, request: u64) {
        let now = Instant::now();
        self.coming.insert(place, now);
        self.promised.push_back((client, request, now));
    }

    /// The client that had this place is gone, and its slot comes free in a moment.
    pub(crate) fn left(&mut self, place: u64) { self.owed += usize::from(self.coming.remove(&place).is_some()); }

    pub(crate) fn of(&self, client: &IpAddr) -> usize { self.of.get(client).copied().unwrap_or(0) }

    /// Whoever has got something wants more.
    pub(crate) fn wants_more(&mut self) { self.per_visit.wants_more(); }

    /// One in so many is for newcomers.
    fn one_in(&self) -> usize {
        if self.newcomer.is_none_or(|at| at.elapsed() >= NONE_FOR) { return FOR_NEWCOMERS; }
        self.per_visit.all().clamp(FOR_NEWCOMERS, AT_LEAST)
    }

    /// Whether the next one is.
    pub(crate) fn is_for_newcomer(&self) -> bool { self.handed + 1 >= self.one_in() }

    /// One went to whoever was next.
    pub(crate) fn one_goes(&mut self) { self.handed = if self.is_for_newcomer() { 0 } else { self.handed + 1 }; }

    fn take(&mut self, client: IpAddr) {
        self.in_use += 1;
        *self.of.entry(client).or_insert(0) += 1;
    }

    pub(crate) fn none_free(&mut self) -> bool { self.in_use >= self.ceiling.now() }

    pub(crate) fn give_back(&mut self, client: IpAddr) {
        self.in_use = self.in_use.saturating_sub(1);
        let Some(has) = self.of.get_mut(&client) else { return };
        *has = has.saturating_sub(1);
        if *has == 0 { self.of.remove(&client); }
    }
}

impl Places {
    #[cfg(test)]
    pub(crate) fn with_slots(all: usize) -> Self { Self::with_ceiling(Ceiling::fixed(all)) }

    pub(crate) fn with_ceiling(ceiling: Ceiling) -> Self {
        let places = Self::default();
        places.lock().slots.ceiling = ceiling;
        places
    }

    pub(crate) fn slots_in_use(&self) -> usize { self.lock().slots.in_use }

    /// How many there are now.
    pub(crate) fn slots(&self) -> usize { self.lock().slots.ceiling.now() }

    /// Each free slot goes to whoever is next. There can be several at once when there is memory again.
    pub(crate) fn hand_out(&self) {
        loop {
            let Some((client, next)) = self.lock().next_in_line() else { return };
            // If that one is gone, the slot comes back, and this is called again.
            let _ = next.slot.send(Slot::new(self.clone(), client));
        }
    }

    /// A free slot, if `client` has less than `share`. If anybody waits who may have one, there is none.
    pub(crate) fn slot(&self, table: &mut Table, client: IpAddr, share: usize) -> Option<Slot> {
        if table.slots.none_free() || table.slots.of(&client) >= share { return None; }
        table.take_slot(client);
        Some(Slot::new(self.clone(), client))
    }
}

impl Table {
    /// The requests that were promised a slot, and how many more are on their way.
    pub(crate) fn promised(&mut self) -> (HashSet<u64>, usize) {
        let slots = &mut self.slots;
        slots.coming.retain(|_, since| since.elapsed() < COMES_BACK);
        // A place is given back before its slot, so the promise holds longer than that.
        let waits = |client: &IpAddr, id: &u64| self.queues.get(client).is_some_and(|queue| queue.contains_key(id));
        slots.promised.retain(|(client, id, since)| since.elapsed() < COMES_BACK && waits(client, id));
        (slots.promised.iter().map(|(_, id, _)| *id).collect(), slots.coming.len().saturating_sub(slots.promised.len()))
    }

    /// A slot has just come back. If somebody made way for it, it goes to whom it was promised, also when there are fewer slots
    /// now than are in use. Else one after the other had to go for a request that got nothing.
    fn keep_promise(&mut self) -> Option<(IpAddr, Request)> {
        // A promise can have ended before its slot came back.
        self.slots.owed = self.slots.owed.min(self.slots.promised.len());
        if self.slots.owed == 0 || !self.slots.none_free() { return None; }
        let next = self.next_promised()?;
        self.take_slot(next.0);
        Some(next)
    }

    /// Takes whoever is next out of the queues, and a slot for it.
    pub(crate) fn next_in_line(&mut self) -> Option<(IpAddr, Request)> {
        if self.queues.is_empty() || self.slots.none_free() { return None; }
        let next = self.next_promised().or_else(|| self.first_in_line())?;
        self.take_slot(next.0);
        Some(next)
    }

    /// The first request of this client, and a slot for it. If it has none any more, whoever is next.
    pub(crate) fn first_of_client(&mut self, client: IpAddr) -> Option<(IpAddr, Request)> {
        let first = self.queues.get(&client).and_then(|queue| queue.keys().next().copied());
        let Some(next) = first.and_then(|id| self.leave_for_slot(client, id)) else { return self.next_in_line() };
        self.take_slot(client);
        Some(next)
    }

    fn take_slot(&mut self, client: IpAddr) {
        if self.is_new(client) {
            self.slots.newcomer = Some(Instant::now());
            self.slots.per_visit.begins();
        }
        self.slots.take(client);
        self.visits.begins(client);
    }

    /// Unless it is gone, or its client has got its share since.
    fn leave_for_slot(&mut self, client: IpAddr, id: u64) -> Option<(IpAddr, Request)> {
        let request = self.queues.get(&client)?.get(&id)?;
        if self.slots.of(&client) >= request.share { return None; }
        Some((client, self.leave(client, id)?))
    }

    fn next_promised(&mut self) -> Option<(IpAddr, Request)> {
        while let Some((client, id, _)) = self.slots.promised.pop_front() {
            self.slots.owed = self.slots.owed.saturating_sub(1).min(self.slots.promised.len());
            if let Some(next) = self.leave_for_slot(client, id) { return Some(next); }
        }
        None
    }

    fn first_in_line(&mut self) -> Option<(IpAddr, Request)> {
        let for_newcomers = self.slots.is_for_newcomer();
        self.slots.one_goes();
        let next = if for_newcomers { self.first_of(true) } else { None };
        next.or_else(|| self.first_of(false))
    }

    fn first_of(&mut self, for_newcomers: bool) -> Option<(IpAddr, Request)> {
        let which = usize::from(for_newcomers);
        let mut line = std::mem::take(&mut self.slots.lines[which]);
        if line.since.is_none_or(|at| at.elapsed() >= LINED_UP) { line.next.clear(); }
        let next = loop {
            let next = std::iter::from_fn(|| line.next.pop()).find_map(|(client, id)| self.leave_for_slot(client, id));
            if next.is_some() { break next; }
            line = Line { next: self.line_up(AHEAD, for_newcomers), since: Some(Instant::now()) };
            if line.next.is_empty() { break None; }
        };
        self.slots.lines[which] = line;
        next
    }
}

#[cfg(test)]
#[path = "slots_tests.rs"]
mod tests;
