//! Since when clients have been here without a pause, and how much of that they wanted several things at a time. Somebody
//! opens a page, it asks for its parts, and then it is read. Whoever has begun should get the rest too.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::crowd::{SEVERAL, STAYS};

/// After so long with nothing to do a visit is over. A request may wait for almost as long before a page can go on.
const PAUSE: Duration = Duration::from_secs(3);
/// The time with several things is forgotten so many times as slowly as it goes by. Else strangers who take turns, eight
/// addresses for ten seconds and then eight others, are never found, and somebody who reads the pages is.
const FORGETS: u32 = 4;
/// It counts for no more than this, so that everybody is a visitor like others again after a minute.
const MOST: Duration = Duration::from_secs(30);
/// What is over sooner does not count: a page that asked for four things every 1.5 s, for half a second each, was taken
/// for a stranger after a while, and lost some of them on a site that had enough slots.
const LEAST: Duration = Duration::from_secs(3);
/// Unless it goes on after no more than this. Some ask for the next things only when they have all of the last.
const GAP: Duration = Duration::from_millis(500);
/// For so long a client still wants what it was refused.
const STILL_WANTED: Duration = Duration::from_millis(250);

struct Visit {
    since: Instant,
    /// When something last began or ended.
    last: Instant,
    /// So many things it waits for, or they are being done.
    busy: usize,
    /// For how long that was more than one, before `turned`. Of hundreds of strangers each gets no more than two or three
    /// into the queue.
    several: Duration,
    /// Since when it wants more than one, or no longer does.
    turned: Instant,
    /// It wants more than one, or did until just now.
    wants: bool,
    /// Since when it has had less, if that may only be a gap.
    less: Option<Instant>,
    /// It has got something since it came.
    begun: bool,
    /// When it was last refused something.
    refused: VecDeque<Instant>,
}

impl Visit {
    fn is_over(&self, now: Instant) -> bool { self.busy == 0 && now.duration_since(self.last) > PAUSE }

    fn new(now: Instant) -> Self { Self { since: now, last: now, busy: 0, several: Duration::ZERO, turned: now, wants: false, less: None, begun: false, refused: VecDeque::new() } }

    fn several(&self, now: Instant) -> Duration {
        let end = if self.wants { self.less.filter(|less| now.duration_since(*less) > GAP).unwrap_or(now) } else { self.turned };
        let long = end.duration_since(self.turned);
        let (more, no_more) = if long >= LEAST { (long, now.duration_since(end)) } else { (Duration::ZERO, now.duration_since(self.turned)) };
        (self.several + more).min(MOST).saturating_sub(no_more / FORGETS)
    }

    fn changes(&mut self, now: Instant, busy: usize) {
        match (self.busy > 1, busy > 1) {
            (true, false) => self.less = Some(now),
            (false, true) if self.wants && self.less.is_some_and(|less| now.duration_since(less) <= GAP) => self.less = None,
            (false, true) => (self.several, self.turned, self.wants, self.less) = (self.several(now), now, true, None),
            _ => {}
        }
        (self.last, self.busy) = (now, busy);
    }
}

#[derive(Default)]
pub(crate) struct Visits { of: HashMap<IpAddr, Visit>, looked: Option<Instant> }

impl Visits {
    /// The client wants something.
    pub(crate) fn come(&mut self, client: IpAddr) { self.goes_on(client, 0); }

    /// It waits for something until [`Self::ends`], or that is being done.
    pub(crate) fn begins(&mut self, client: IpAddr) { self.goes_on(client, 1); }

    fn goes_on(&mut self, client: IpAddr, more: usize) {
        let now = Instant::now();
        if self.looked.is_none_or(|at| now.duration_since(at) > PAUSE) {
            self.of.retain(|_, visit| !visit.is_over(now) || !visit.several(now).is_zero());
            self.looked = Some(now);
        }
        let visit = self.of.entry(client).or_insert_with(|| Visit::new(now));
        if visit.is_over(now) { (visit.since, visit.begun) = (now, false); }
        visit.changes(now, visit.busy + more);
    }

    pub(crate) fn ends(&mut self, client: IpAddr) {
        if let Some(visit) = self.of.get_mut(&client) { visit.changes(Instant::now(), visit.busy.saturating_sub(1)); }
    }

    /// It has got what it waited for, and that is done.
    pub(crate) fn has_got(&mut self, client: IpAddr) {
        if let Some(visit) = self.of.get_mut(&client) { visit.begun = true; }
        self.ends(client);
    }

    /// There was no room for something that it wants.
    pub(crate) fn refuse(&mut self, client: IpAddr) {
        let Some(visit) = self.of.get_mut(&client) else { return };
        // More are not counted anywhere.
        if visit.refused.len() > SEVERAL { visit.refused.pop_front(); }
        visit.refused.push_back(Instant::now());
    }

    /// So many things it was refused just now, but for no more than one above [`SEVERAL`].
    pub(crate) fn refused(&self, client: IpAddr) -> usize {
        self.of.get(&client).map_or(0, |visit| visit.refused.iter().filter(|at| at.elapsed() < STILL_WANTED).count())
    }

    /// For how long the client has been here.
    pub(crate) fn lasts(&self, client: IpAddr) -> Duration {
        let (Some(visit), now) = (self.of.get(&client), Instant::now()) else { return Duration::ZERO };
        if visit.is_over(now) { return Duration::ZERO; }
        (if visit.busy > 0 { now } else { visit.last }).duration_since(visit.since)
    }

    /// For how long it has wanted several things at a time, not long ago.
    pub(crate) fn wants_several(&self, client: IpAddr) -> Duration { self.of.get(&client).map_or(Duration::ZERO, |visit| visit.several(Instant::now())) }

    /// It has got something since it came.
    pub(crate) fn has_begun(&self, client: IpAddr) -> bool { self.of.get(&client).is_some_and(|visit| visit.begun && !visit.is_over(Instant::now())) }

    /// When somebody of this client who comes now would have come if the visit counted: for `begun` if it has got something,
    /// else for no more than `most`. Not for whoever wants several things for longer than it takes to open a page.
    pub(crate) fn counts_from(&self, client: IpAddr, most: Duration, begun: Duration) -> Instant {
        let now = Instant::now();
        let ahead = if self.has_begun(client) { begun } else { self.lasts(client).min(most) };
        if self.wants_several(client) >= STAYS { now } else { now.checked_sub(ahead).unwrap_or(now) }
    }
}

#[cfg(test)]
impl Visits {
    /// So many things all clients together wait for, or they are being done.
    pub(crate) fn all_busy(&self) -> usize { self.of.values().map(|visit| visit.busy).sum() }

    /// As if so much time had gone by.
    pub(crate) fn later(&mut self, time: Duration) {
        self.looked = self.looked.map(|at| at - time);
        for visit in self.of.values_mut() {
            visit.since -= time;
            visit.last -= time;
            visit.turned -= time;
            visit.less = visit.less.map(|less| less - time);
            for at in &mut visit.refused { *at -= time; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn client(n: u8) -> IpAddr { IpAddr::from([203, 0, 113, n]) }

    #[test]
    fn a_visit_ends_with_a_pause_and_is_forgotten() {
        let mut visits = Visits::default();
        for _ in 0..20 { visits.come(client(1)); visits.later(SECOND); }
        visits.come(client(1));
        assert!(visits.lasts(client(1)) >= 20 * SECOND && visits.lasts(client(2)).is_zero());
        visits.later(4 * SECOND);
        assert!(visits.lasts(client(1)).is_zero(), "it is away");
        visits.come(client(1));
        assert!(visits.lasts(client(1)) < SECOND, "it was away");
        visits.later(4 * SECOND);
        visits.come(client(3));
        assert_eq!(visits.of.len(), 1);
    }

    /// Strangers whose pages took nine seconds were never found, because each page was new.
    #[test]
    fn who_always_has_something_to_do_makes_no_pause() {
        let mut visits = Visits::default();
        for _ in 0..3 {
            for _ in 0..4 { visits.begins(client(1)); }
            visits.later(9 * SECOND);
            for _ in 0..4 { visits.ends(client(1)); }
        }
        assert!(visits.lasts(client(1)) >= 27 * SECOND);
        visits.later(4 * SECOND);
        assert!(visits.lasts(client(1)).is_zero() && visits.of.values().all(|visit| visit.busy == 0));
    }

    #[test]
    fn a_visit_counts_for_no_more_than_the_time_to_open_a_page() {
        let mut visits = Visits::default();
        let ahead = |visits: &Visits, n: u8| visits.counts_from(client(n), 2 * SECOND, 4 * SECOND).elapsed();
        for _ in 0..2 { visits.begins(client(1)); }
        visits.later(SECOND);
        assert!(ahead(&visits, 1) >= SECOND && ahead(&visits, 1) < 2 * SECOND && ahead(&visits, 2) < SECOND);
        visits.later(5 * SECOND);
        assert!(ahead(&visits, 1) >= 2 * SECOND && ahead(&visits, 1) < 3 * SECOND);
        visits.later(5 * SECOND);
        assert!(ahead(&visits, 1) < SECOND);
        for _ in 0..20 { visits.come(client(2)); visits.later(2 * SECOND); }
        visits.come(client(2));
        assert!(ahead(&visits, 2) >= 2 * SECOND, "whoever reads one page after the other goes on with the visit");
    }

    #[test]
    fn whoever_has_got_something_has_begun_until_the_visit_is_over() {
        let mut visits = Visits::default();
        let ahead = |visits: &Visits| visits.counts_from(client(1), 2 * SECOND, 4 * SECOND).elapsed();
        visits.begins(client(1));
        assert!(ahead(&visits) < SECOND);
        visits.has_got(client(1));
        assert!(ahead(&visits) >= 4 * SECOND);
        visits.later(4 * SECOND);
        assert!(ahead(&visits) < SECOND, "it is away");
        visits.come(client(1));
        assert!(ahead(&visits) < SECOND, "and has got nothing since it came back");
    }

    #[test]
    fn what_a_client_was_refused_it_still_wants_for_a_moment() {
        let mut visits = Visits::default();
        visits.come(client(1));
        for _ in 0..100 { visits.refuse(client(1)); }
        assert_eq!((visits.refused(client(1)), visits.refused(client(2))), (SEVERAL + 1, 0));
        visits.later(STILL_WANTED);
        assert_eq!(visits.refused(client(1)), 0);
    }

    /// After `turns` in which it had `things` at a time for `on` milliseconds, and then nothing for `off`.
    fn after(turns: u32, things: usize, on: u64, off: u64) -> Duration {
        let mut visits = Visits::default();
        for _ in 0..turns {
            for _ in 0..things { visits.begins(client(1)); }
            visits.later(Duration::from_millis(on));
            for _ in 0..things { visits.ends(client(1)); }
            visits.later(Duration::from_millis(off));
            visits.come(client(1));
        }
        visits.wants_several(client(1))
    }

    #[test]
    fn whoever_wants_several_things_again_and_again_is_known_for_it_and_whoever_reads_is_not() {
        let known = |time: Duration| time >= 15 * SECOND;
        assert!(known(after(3, 4, 10_000, 10_000)) && known(after(6, 8, 10_000, 20_000)) && known(after(4, 8, 14_000, 28_000)), "strangers in turns");
        assert!(known(after(12, 8, 2_000, 200)), "strangers who come back when they have all of them");
        assert!(!known(after(50, 12, 2_000, 8_000)) && !known(after(1, 12, 14_000, 0)), "somebody who reads, and a page of a slow site");
        assert!(!known(after(200, 4, 500, 1_000)) && !known(after(200, 4, 1_500, 600)), "pages that ask for news");
        assert!(!known(after(50, 1, 10_000, 0)), "one thing after the other");
        assert!(after(50, 4, 10_000, 0) <= MOST && !known(after(1, 4, 100_000, 61_000)), "it is forgotten");
    }
}
