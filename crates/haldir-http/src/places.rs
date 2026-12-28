//! Places of which there are only so many, and who gives one up for the next client.
//!
//! A limit alone protects Haldir, but not its visitors: whoever takes all places and does nothing with
//! them keeps everybody else out. So each place knows since when Haldir has been waiting for its client.

use std::collections::HashMap;
use std::net::IpAddr;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::answers::Answer;
use crate::crowd::Crowd;
pub(crate) use crate::ending::Ending;
use crate::line::{Line, PROGRESS, now_ms};
use crate::queue::Queue;
use crate::requests::Requests;
use crate::same_client::SameClient;
use crate::slots::Slots;
use crate::visits::Visits;
use crate::waiting_room::LastTurn;

/// Of a client that has used its place before, this part of the time counts.
const USED_BEFORE: u32 = 8;

pub(crate) struct Place {
    client: Option<IpAddr>,
    pub(crate) same_client: Arc<SameClient>,
    ending: Ending,
    /// Set instead if the client may still take what it was sent.
    leaving: Ending,
    line: Line,
    came: u64,
    /// Since when Haldir has been waiting for the client, or 0.
    waiting_since: AtomicU64,
    moved: AtomicUsize,
    /// The client did something with its place before.
    was_used: AtomicBool,
    /// So many milliseconds are its own before that.
    own: AtomicU64,
    /// So many are enough if many keep Haldir waiting like that.
    if_many: AtomicU64,
    /// How often it went on.
    step: AtomicU64,
    pub(crate) requests: Requests,
    pub(crate) answer: Answer,
}

#[derive(Clone, Default)]
pub(crate) struct Places(Arc<Mutex<Table>>);

#[derive(Default)]
pub(crate) struct Table {
    next: u64,
    pub(crate) taken: HashMap<u64, Arc<Place>>,
    pub(crate) clients: HashMap<Option<IpAddr>, Arc<SameClient>>,
    /// Who waits for a place, and when it was last decided who gets one.
    pub(crate) queues: HashMap<IpAddr, Queue>,
    /// The room that they take.
    pub(crate) waiting: usize,
    /// The part of it for those who have nothing yet.
    pub(crate) first: usize,
    pub(crate) last_turn: LastTurn,
    pub(crate) decided: Option<Instant>,
    /// Those who come after all others.
    pub(crate) crowd: Crowd,
    /// Of whoever has a slot, or wants one.
    pub(crate) visits: Visits,
    pub(crate) slots: Slots,
}

/// One that keeps Haldir waiting. The largest of several goes first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Idle {
    /// How much of the time counts.
    counts: Duration,
    pub(crate) waited: Duration,
    pub(crate) id: u64,
    /// So much of its own time is left.
    pub(crate) left: Duration,
    pub(crate) was_used: bool,
    /// The step at which it stands, if it has to go should many stand there.
    pub(crate) stands_at: Option<u64>,
}

/// From one time of [`now_ms`] to another.
pub(crate) fn since(then: u64, now: u64) -> Duration { Duration::from_millis(now.saturating_sub(then)) }

impl Places {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Table> { self.0.lock().unwrap_or_else(PoisonError::into_inner) }

    /// Enters a client, for which Haldir is not waiting yet.
    pub(crate) fn take(&self, client: Option<IpAddr>, ending: Ending) -> Taken { self.take_on(Line::default(), client, ending) }

    /// The same for one of the requests on `line`.
    pub(crate) fn take_on(&self, line: Line, client: Option<IpAddr>, ending: Ending) -> Taken {
        let new = |same_client| Place { client, same_client, ending, leaving: Ending::default(), line, came: now_ms(), waiting_since: AtomicU64::new(0), moved: AtomicUsize::new(0), was_used: AtomicBool::new(false), own: AtomicU64::new(0), if_many: AtomicU64::new(0), step: AtomicU64::new(0), requests: Requests::default(), answer: Answer::default() };
        let mut table = self.lock();
        let id = table.next_id();
        let place = table.enter(id, client, new);
        drop(table);
        Taken { places: self.clone(), id, place }
    }

    /// Ends whoever has kept Haldir waiting longest, if that is at least `least`. A visitor who reads the
    /// page stays before somebody who never asked for anything, unless that one has only just come.
    pub(crate) fn reclaim_idle(&self, least: Duration) -> bool {
        let mut table = self.lock();
        let longest = table.idle(least).map(|(idle, _)| idle).max();
        longest.is_some_and(|idle| table.end(idle.id))
    }
}

impl Table {
    pub(crate) fn next_id(&mut self) -> u64 {
        self.next = self.next.wrapping_add(1);
        self.next
    }

    /// Those who have kept Haldir waiting for at least `least`, and whose they are.
    pub(crate) fn idle(&self, least: Duration) -> impl Iterator<Item = (Idle, &Place)> {
        // Once for all: there may be thousands, and this is looked for often.
        let now = now_ms();
        self.taken.iter().filter_map(move |(id, place)| {
            let told = place.told(now)?;
            let waited = told.min(since(place.line.last_moved(), now));
            let was_used = place.was_used.load(Ordering::Relaxed);
            let own = Duration::from_millis(place.own.load(Ordering::Relaxed));
            // What a client sends that never asked for anything gives it no more time to ask.
            let (counts, left) = if was_used { (waited / USED_BEFORE, place.line.time_to_take(now)) } else { (waited, own.saturating_sub(told)) };
            let idle = Idle { counts, waited, id: *id, left, was_used, stands_at: (!was_used && waited >= Duration::from_millis(place.if_many.load(Ordering::Relaxed))).then(|| place.step.load(Ordering::Relaxed)) };
            (idle.waited >= least).then_some((idle, &**place))
        })
    }

    /// Also strikes the place out, so that the next one who needs a place does not pick it again.
    pub(crate) fn end(&mut self, id: u64) -> bool {
        self.strike_out(id).inspect(|place| place.ending.end()).is_some()
    }
}

/// One place, given back when this is dropped.
pub(crate) struct Taken { places: Places, id: u64, place: Arc<Place> }

impl Taken {
    /// For who reports on the client but does not hold the place.
    pub(crate) fn place(&self) -> Arc<Place> { Arc::clone(&self.place) }
}

impl Deref for Taken {
    type Target = Place;

    fn deref(&self) -> &Place { &self.place }
}

impl Place {
    pub(crate) fn client(&self) -> Option<IpAddr> { self.client }

    pub(crate) fn ending(&self) -> &Ending { &self.ending }

    pub(crate) fn leaving(&self) -> &Ending { &self.leaving }

    pub(crate) fn line(&self) -> &Line { &self.line }

    pub(crate) fn age(&self, now: u64) -> Duration { since(self.came, now) }

    /// How long it has been the client's turn, if it is.
    fn told(&self, now: u64) -> Option<Duration> {
        Some(self.waiting_since.load(Ordering::Relaxed)).filter(|began| *began > 0).map(|began| since(began, now))
    }

    fn told_and_nothing_since(&self, moved: u64) -> Option<Duration> {
        let now = now_ms();
        self.told(now).map(|told| told.min(since(moved, now)))
    }

    /// How long the client has kept Haldir waiting, if it does: since its turn began, or since something last moved.
    pub(crate) fn waited(&self) -> Option<Duration> { self.told_and_nothing_since(self.line.last_moved()) }

    /// The same, but less that moves is enough: over a short time a slow line would pass for one that stands.
    pub(crate) fn stood(&self) -> Option<Duration> { self.told_and_nothing_since(self.line.last_crept().max(self.answer.carried.last())) }

    /// It is the client's turn: to ask, to send, or to take.
    pub(crate) fn wait_for_client(&self) {
        let _ = self.waiting_since.compare_exchange(0, now_ms(), Ordering::Relaxed, Ordering::Relaxed);
    }

    /// From now on it is the turn of the client, who has not asked for anything yet. For `own` no newcomer gets its place.
    pub(crate) fn ask_within(&self, own: Duration) {
        self.if_many.store(u64::MAX, Ordering::Relaxed);
        self.own.store(u64::try_from(own.as_millis()).unwrap_or(u64::MAX), Ordering::Relaxed);
        self.waiting_since.store(now_ms(), Ordering::Relaxed);
    }

    /// The same for the next step, and `if_many` is enough if many stand there.
    pub(crate) fn go_on_within(&self, own: Duration, if_many: Duration) {
        self.ask_within(own);
        self.next_step();
        self.if_many.store(u64::try_from(if_many.as_millis()).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    /// The client goes on, but in the same time.
    pub(crate) fn next_step(&self) { self.step.fetch_add(1, Ordering::Relaxed); }

    /// The client did its part, and it is somebody else's turn.
    pub(crate) fn client_is_done(&self) {
        self.was_used.store(true, Ordering::Relaxed);
        self.moved.store(0, Ordering::Relaxed);
        self.waiting_since.store(0, Ordering::Relaxed);
    }

    /// The client sent or took `bytes`, but has more to do.
    pub(crate) fn client_moved(&self, bytes: usize) {
        self.answer.carried.add(bytes);
        let all = self.moved.fetch_add(bytes, Ordering::Relaxed) + bytes;
        if all < PROGRESS { return; }
        self.client_is_done();
        self.moved.store(all % PROGRESS, Ordering::Relaxed);
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        let mut table = self.places.lock();
        table.strike_out(self.id);
        table.slots.left(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(n: u8) -> IpAddr { IpAddr::from([203, 0, 113, n]) }

    #[test]
    fn the_longest_idle_goes_first_and_the_busy_stay() {
        let places = Places::default();
        let taken: Vec<_> = (0..4).map(|_| places.take(None, Ending::default())).collect();
        assert!(!places.reclaim_idle(Duration::ZERO), "nobody is waited for");
        for n in [2, 0, 1] { taken[n].wait_for_client(); std::thread::sleep(Duration::from_millis(5)); }
        taken[2].client_moved(PROGRESS - 1);
        assert!(!places.reclaim_idle(Duration::from_secs(60)), "too early");
        assert!(places.reclaim_idle(Duration::ZERO) && taken[2].ending().is_set(), "a trickle is no progress");
        taken[0].client_moved(PROGRESS);
        assert!(places.reclaim_idle(Duration::ZERO) && taken[1].ending().is_set());
        assert!(!places.reclaim_idle(Duration::ZERO));
        assert!(!taken[0].ending().is_set() && !taken[3].ending().is_set());
    }

    #[test]
    fn what_is_left_of_one_part_of_an_upload_counts_for_the_next() {
        let taken = Places::default().take(None, Ending::default());
        for part in [PROGRESS + 900, PROGRESS - 900] {
            taken.wait_for_client();
            assert!(taken.waited().is_some());
            taken.client_moved(part);
            assert_eq!(taken.waited(), None);
        }
    }

    /// The line of an HTTP/2 connection of a proxy says nothing about one of its clients.
    #[test]
    fn a_slow_upload_behind_a_proxy_does_not_stand_still() {
        let upload = Places::default().take(Some(client(1)), Ending::default());
        upload.wait_for_client();
        std::thread::sleep(Duration::from_millis(30));
        assert!(upload.stood() >= Some(Duration::from_millis(30)));
        upload.client_moved(4_200);
        assert!(upload.stood() < Some(Duration::from_millis(30)) && upload.waited() >= Some(Duration::from_millis(30)));
    }

    #[test]
    fn who_never_asked_goes_before_who_did_unless_it_has_only_just_come() {
        let places = Places::default();
        let new = || places.take(None, Ending::default());
        let (visitor, stranger) = (new(), new());
        visitor.client_is_done();
        visitor.wait_for_client();
        std::thread::sleep(Duration::from_millis(40));
        stranger.wait_for_client();
        std::thread::sleep(Duration::from_millis(40));
        assert!(places.reclaim_idle(Duration::ZERO) && stranger.ending().is_set() && !visitor.ending().is_set());
        let newcomer = new();
        newcomer.wait_for_client();
        assert!(places.reclaim_idle(Duration::ZERO) && visitor.ending().is_set() && !newcomer.ending().is_set());
    }

    #[test]
    fn a_place_is_gone_with_its_owner() {
        let places = Places::default();
        drop(places.take(Some(client(1)), Ending::default()));
        assert!(places.lock().taken.is_empty());
    }
}
