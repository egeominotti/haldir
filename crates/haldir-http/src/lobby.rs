//! New connections wait here for a seat when all are taken. Whoever has least comes next, see
//! `BEHIND` in `queue.rs`: in the order they came, a visitor waited for seconds behind the hundreds of an attacker.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant as StdInstant};

use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, timeout};

use crate::crowd::{InLobby, SEVERAL, STAYS};
use crate::line::TIME_TO_TAKE;
use crate::making_room::BROWSER;
use crate::memory_room::Seats;
use crate::places::Places;
use crate::queue::{AFTER_ALL, behind};
use crate::visits::Visits;

/// So long a client has to ask for something. A phone needs one round trip for TLS before it can. Without this,
/// the strangers that kept coming had each other's connections ended, and those of visitors, within milliseconds.
pub(crate) const TIME_TO_ASK: Duration = Duration::from_millis(500);
/// The same until its first message of TLS is complete, if there are many who do not send it. It comes together with
/// the connection, and strangers often say nothing.
pub(crate) const AT_ONCE: Duration = Duration::from_millis(100);
/// The same for its answer in the handshake, and for its request after that. Most send it together with the end of the
/// handshake, but if it brings a form along, the rest of the first record comes one round trip later.
pub(crate) const ONE_ROUND_TRIP: Duration = Duration::from_millis(250);
/// So many wait in here. The others wait in the system, which has no order.
const ROOM: usize = 256;
/// How long one waits. Longer than somebody may stand still who has a permit that others wait for.
const PATIENCE: Duration = Duration::from_millis(1_500);
/// So much earlier one counts whose client has opened a page and needs more connections for its parts, see `BEGUN` in
/// `queue.rs`.
const BEGUN: Duration = Duration::from_millis(1_200);
/// A connection that was ended gives its seat back within this time.
const HANDOVER: Duration = Duration::from_millis(100);
/// If nobody has to go, somebody may later.
const LOOK_AGAIN: Duration = Duration::from_millis(20);

struct Newcomer<T> {
    client: Option<IpAddr>,
    came: Instant,
    /// Since when it counts as waiting.
    turn: StdInstant,
    connection: T,
}

pub(crate) struct Lobby<T> {
    seats: Seats,
    seated: Places,
    waiting: VecDeque<Newcomer<T>>,
    /// Since when seats have been about to come free.
    ended: VecDeque<Instant>,
    visits: Visits,
    /// Until then nobody can go. To find that out takes a look at every seat, and there may be thousands of newcomers.
    nobody_until: Option<Instant>,
}

impl<T> Lobby<T> {
    pub(crate) fn new(seats: Seats, seated: Places) -> Self { Self { seats, seated, waiting: VecDeque::new(), ended: VecDeque::new(), visits: Visits::default(), nobody_until: None } }

    /// One without a `client` comes first, and the connections of nobody else count for it.
    pub(crate) fn enter(&mut self, client: Option<IpAddr>, connection: T) {
        let turn = client.map_or_else(StdInstant::now, |client| {
            self.visits.come(client);
            // Whoever keeps coming for longer than it takes to open a page has nothing more to hope for.
            if self.visits.lasts(client) >= STAYS { StdInstant::now() } else { self.visits.counts_from(client, BEGUN, BEGUN) }
        });
        self.waiting.push_back(Newcomer { client, came: Instant::now(), turn, connection });
    }

    /// Whether one more may enter. If not, but some client has more connections than a browser, or several if it belongs
    /// to a crowd, the last of those is dropped. Else a visitor waits outside.
    pub(crate) fn has_room(&mut self) -> bool {
        if self.waiting.len() < ROOM { return true; }
        let ranks = self.ranks();
        let last = ranks.iter().enumerate().filter(|(_, (rank, last))| *rank >= if *last { SEVERAL } else { BROWSER });
        let last = last.max_by_key(|(at, rank)| (**rank, *at)).map(|(at, _)| at);
        last.is_some_and(|at| self.drop_one(at))
    }

    /// Somebody waits, and there is no seat.
    pub(crate) fn is_full(&mut self) -> bool { !self.waiting.is_empty() && !self.seats.any_free() }

    fn drop_one(&mut self, at: usize) -> bool {
        metrics::counter!("haldir_http_connections_shed_total").increment(1);
        self.waiting.remove(at).is_some()
    }

    /// How many connections the client of each has before it, seated or waiting, and whether it belongs to a crowd.
    fn ranks(&self) -> Vec<(usize, bool)> {
        let (mut seated, mut lobby) = (self.seated.lock(), HashMap::<IpAddr, InLobby>::new());
        let rank = |newcomer: &Newcomer<T>| newcomer.client.map_or(0, |client| {
            let before = lobby.entry(client).or_insert_with(|| InLobby { connections: 0, keeps_coming: self.visits.lasts(client) });
            before.connections += 1;
            seated.has(Some(client)) + before.connections - 1
        });
        let ranks: Vec<_> = self.waiting.iter().map(rank).collect();
        seated.look_for_crowd_that_stays(STAYS, &lobby);
        ranks.into_iter().zip(&self.waiting).map(|(rank, newcomer)| (rank, seated.crowd.has(newcomer.client))).collect()
    }

    /// Waits until there is a seat for one of those who wait. `None` if some have waited for too long and are gone: ask
    /// [`Self::has_room`] again. Whoever waited on in here never did, and nobody was let in any more. It may be dropped
    /// and called again at any time.
    pub(crate) async fn next(&mut self) -> Option<(OwnedSemaphorePermit, Option<IpAddr>, T)> {
        loop {
            let before = self.waiting.len();
            while self.waiting.front().is_some_and(|first| first.came.elapsed() >= PATIENCE) { self.drop_one(0); }
            if self.waiting.len() < before { return None; }
            let Some(first) = self.waiting.front() else { return std::future::pending().await };
            let patience = PATIENCE.saturating_sub(first.came.elapsed());
            let wait = if self.seats.any_free() { HANDOVER } else { self.make_room() };
            let Ok(seat) = timeout(wait.min(patience), self.seats.one()).await else { continue };
            self.ended.pop_front();
            let Some(seat) = seat else { continue };
            let best = if self.waiting.len() == 1 { 0 } else { self.first() };
            if let Some(newcomer) = self.waiting.remove(best) { return Some((seat, newcomer.client, newcomer.connection)); }
        }
    }

    /// Who is next, see `BEHIND` in `queue.rs`.
    fn first(&self) -> usize {
        let turns = self.waiting.iter().zip(self.ranks()).map(|(newcomer, (rank, last))| newcomer.turn + behind(rank) + if last { AFTER_ALL } else { Duration::ZERO });
        turns.enumerate().min_by_key(|(_, turn)| *turn).map_or(0, |(at, _)| at)
    }

    /// Ends the connections that have been without a request longest, one for each who waits, as far as somebody may
    /// go yet. Says how long to wait for a seat. If somebody has waited here as long as the end of an answer may take,
    /// those who take one after the other have had their time. If nobody may go, somebody is turned away who only waits
    /// for a slot and has far more than the newcomer.
    fn make_room(&mut self) -> Duration {
        while self.ended.front().is_some_and(|since| since.elapsed() >= HANDOVER) { self.ended.pop_front(); }
        let mut ranks = None;
        while self.ended.len() < self.waiting.len() {
            let nobody_for = self.nobody_until.map_or(Duration::ZERO, |until| until.saturating_duration_since(Instant::now()));
            if !nobody_for.is_zero() { return nobody_for; }
            let late = self.waiting.front().is_some_and(|first| first.came.elapsed() >= TIME_TO_TAKE);
            let left = self.seated.make_room(late);
            if left != Some(Duration::ZERO) {
                let ranks = ranks.get_or_insert_with(|| { let mut ranks = self.ranks(); ranks.sort_unstable(); ranks });
                if !ranks.get(self.ended.len()).is_some_and(|(rank, _)| self.seated.turn_away(*rank)) {
                    self.nobody_until = Some(Instant::now() + left.map_or(LOOK_AGAIN, |left| left.min(LOOK_AGAIN)));
                    continue;
                }
            }
            metrics::counter!("haldir_http_connections_reclaimed_total").increment(1);
            self.ended.push_back(Instant::now());
        }
        self.ended.front().map_or(HANDOVER, |since| HANDOVER.saturating_sub(since.elapsed()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::Semaphore;

    use super::*;
    use crate::memory_room::Ceiling;
    use crate::places::Ending;

    fn client(n: u8) -> Option<IpAddr> { Some(IpAddr::from([203, 0, 113, n])) }

    fn full_house() -> (Arc<Semaphore>, Places, Lobby<&'static str>) {
        let (seats, seated) = (Arc::new(Semaphore::new(0)), Places::default());
        let lobby = Lobby::new(Seats::new(Arc::clone(&seats), Ceiling::fixed(0)), seated.clone());
        (seats, seated, lobby)
    }

    #[tokio::test]
    async fn whoever_holds_least_comes_next() {
        let (seats, seated, mut lobby) = full_house();
        let mut at_work: Vec<_> = (0..2).map(|_| seated.take(client(1), Ending::default())).collect();
        for (n, name) in [(1, "third of 1"), (2, "first of 2"), (2, "second of 2"), (3, "first of 3")] { lobby.enter(client(n), name); }
        lobby.enter(None, "front proxy");
        seats.add_permits(5);
        let mut order = Vec::new();
        for _ in 0..5 {
            let (seat, client, name) = lobby.next().await.expect("seat");
            seat.forget();
            at_work.push(seated.take(client, Ending::default()));
            order.push(name);
        }
        assert_eq!(order, ["first of 2", "first of 3", "front proxy", "second of 2", "third of 1"]);
    }

    #[tokio::test]
    async fn a_full_lobby_drops_the_last_of_whoever_has_more_than_a_browser() {
        let (_seats, _seated, mut lobby) = full_house();
        for n in 0..ROOM - 1 { lobby.enter(Some(IpAddr::from([10, 0, 1, n as u8])), "stranger"); }
        assert!(lobby.has_room());
        lobby.enter(client(9), "visitor");
        assert!(!lobby.has_room(), "the next one waits outside");
        lobby.waiting.drain(..BROWSER);
        for _ in 1..BROWSER { lobby.enter(client(9), "visitor"); }
        lobby.enter(Some(IpAddr::from([10, 0, 2, 1])), "stranger");
        assert!(!lobby.has_room(), "a browser opens as many");
        lobby.waiting.pop_front();
        lobby.enter(client(9), "one more");
        assert!(lobby.has_room());
        assert!(lobby.waiting.len() == ROOM - 1 && lobby.waiting.iter().all(|newcomer| newcomer.connection != "one more"));
    }

    /// Addresses with eight connections each filled the lobby. None had more than a browser, so nobody was dropped, Haldir
    /// accepted no more connections, and a visitor waited outside. But of a busy site, the browsers must stay.
    #[tokio::test]
    async fn a_lobby_full_of_a_crowd_drops_the_last_of_whoever_has_most() {
        let (_seats, seated, mut lobby) = full_house();
        let stranger = |n: usize| Some(IpAddr::from([10, 0, 1, n as u8]));
        let _held: Vec<_> = (0..84).flat_map(|n| [n; 4]).map(|n| seated.take(stranger(n), Ending::default())).collect();
        for _ in 0..6 { lobby.enter(client(9), "browser"); }
        for n in (0..84).cycle().take(ROOM - 6) { lobby.enter(stranger(n), "stranger"); }
        assert!(!lobby.has_room(), "they could be browsers too");
        seated.lock().look_for_crowd_that_stays(Duration::ZERO, &HashMap::new());
        assert!(lobby.has_room() && lobby.waiting.len() == ROOM - 1);
        assert_eq!(lobby.waiting.iter().filter(|one| one.connection == "browser").count(), 6);
        lobby.waiting.drain(..5);
        while lobby.waiting.len() < 4 * ROOM { lobby.enter(stranger(lobby.waiting.len() % 84), "stranger"); }
        assert!((lobby.first(), lobby.waiting[lobby.first()].connection) == (0, "browser"));
    }

    #[tokio::test]
    async fn who_is_done_with_the_handshake_and_does_not_ask_goes_first() {
        let (seats, seated, mut lobby) = full_house();
        let new = || seated.take(None, Ending::default());
        let (in_handshake, stranger) = (new(), new());
        in_handshake.ask_within(TIME_TO_ASK);
        stranger.ask_within(TIME_TO_ASK);
        tokio::time::sleep(Duration::from_millis(50)).await;
        stranger.ask_within(ONE_ROUND_TRIP);
        for name in ["one", "two"] { lobby.enter(client(1), name); }
        let ended = async { stranger.ending().wait().await; seats.add_permits(1); };
        let (next, ()) = tokio::join!(lobby.next(), ended);
        next.expect("seat").0.forget();
        assert!(!in_handshake.ending().is_set());
        let come = Instant::now();
        let ended = async { in_handshake.ending().wait().await; seats.add_permits(1); };
        let _ = tokio::join!(lobby.next(), ended);
        assert!(come.elapsed() >= Duration::from_millis(100), "after {:?}", come.elapsed());
    }

    /// One after the other they made way for 900 newcomers per second, and thousands of strangers came faster.
    #[tokio::test]
    async fn for_each_who_waits_one_makes_way_at_the_same_time() {
        let (seats, seated, mut lobby) = full_house();
        let mut strangers = tokio::task::JoinSet::new();
        for _ in 0..12 {
            let (stranger, seats) = (seated.take(None, Ending::default()), Arc::clone(&seats));
            stranger.wait_for_client();
            strangers.spawn(async move { stranger.ending().wait().await; tokio::time::sleep(HANDOVER / 2).await; seats.add_permits(1); });
        }
        for _ in 0..10 { lobby.enter(client(1), "newcomer"); }
        let come = Instant::now();
        for _ in 0..10 { lobby.next().await.expect("seat").0.forget(); }
        assert!(come.elapsed() < HANDOVER * 2, "after {:?}", come.elapsed());
        assert_eq!(seated.lock().taken.len(), 2, "not more than wait");
    }

    #[tokio::test]
    async fn if_nobody_goes_all_wait_at_the_same_time() {
        let (_seats, seated, mut lobby) = full_house();
        let _at_work = seated.take(None, Ending::default());
        for _ in 0..100 { lobby.enter(client(1), "newcomer"); }
        while !lobby.waiting.is_empty() { assert!(timeout(PATIENCE * 2, lobby.next()).await.expect("they do not wait for ever").is_none()); }
    }

    /// Whoever kept coming counted as somebody who opens a page, for as long as it did.
    #[tokio::test]
    async fn whoever_keeps_coming_does_not_stay_in_front() {
        let (seats, _seated, mut lobby) = full_house();
        for _ in 0..22 {
            for n in 1..=5 { lobby.enter(client(n), "stranger"); }
            lobby.waiting.clear();
            lobby.visits.later(Duration::from_millis(500));
        }
        lobby.enter(client(100), "visitor");
        tokio::time::sleep(Duration::from_millis(100)).await;
        for n in 1..=5 { lobby.enter(client(n), "stranger"); }
        seats.add_permits(1);
        assert_eq!(lobby.next().await.expect("seat").2, "visitor");
    }
}
