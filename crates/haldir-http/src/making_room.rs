//! Which connection makes way for a newcomer when all seats are taken.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::time::Duration;

use crate::crowd::SEVERAL;
use crate::places::{Idle, Place, Places};
use crate::same_client::of_these;

/// So many connections a browser may have.
pub(crate) const BROWSER: usize = 8;

/// By how many places a client must be ahead of another to give one up that it uses.
pub(crate) const FAR_AHEAD: usize = 8;

/// More than one among so many places are many.
const MANY: usize = 16;

impl Places {
    /// Ends whoever has kept Haldir waiting longest, but not before the end of the time given with
    /// [`crate::places::Place::ask_within`] or of [`crate::line::Line::time_to_take`]. Says after how long
    /// somebody can go: at once if somebody went, never if nobody keeps Haldir waiting.
    ///
    /// If nobody can go, some have less time than that, see [`has_had_enough`].
    pub(crate) fn make_room(&self, late: bool) -> Option<Duration> {
        let mut table = self.lock();
        let idle: Vec<_> = table.idle(Duration::ZERO).collect();
        let (mut left, Reverse(mut goes)) = idle.iter().map(|(idle, _)| (idle.left, Reverse(*idle))).min()?;
        if !left.is_zero() && let Some(one) = has_had_enough(&idle, table.taken.len(), late) { (left, goes) = (Duration::ZERO, one); }
        drop(idle);
        if left.is_zero() && let Some(place) = table.strike_out(goes.id) {
            if goes.was_used { place.leaving().end(); } else { place.ending().end(); }
        }
        Some(left)
    }

    /// Ends a connection whose requests all wait for a slot, so that the app knows nothing of them: the last one of
    /// the client with most places, if that is far ahead of a newcomer who has `rank`, or some if it belongs to a crowd.
    /// All the others may be at work, and slots can take longer to come free than a visitor waits.
    pub(crate) fn turn_away(&self, rank: usize) -> bool {
        let mut table = self.lock();
        let ahead = |place: &Place| if table.crowd.has(place.client()) { SEVERAL } else { FAR_AHEAD };
        let wait = table.taken.iter().filter(|(_, place)| place.requests.only_wait() && place.client_has() > rank + ahead(place));
        let goes = wait.map(|(id, place)| (place.client_has(), *id)).max();
        goes.is_some_and(|(_, id)| table.end(id))
    }
}

/// Whoever may be asked to go although it has time left. With one large answer after the other, somebody would have
/// time to take them for ever: it does not count for clients with more places than a browser, and for nobody if it
/// is `late`.
fn has_had_enough(idle: &[(Idle, &Place)], places: usize, late: bool) -> Option<Idle> {
    one_of_many(idle, places).or_else(|| who_takes_most(idle, if late { 0 } else { BROWSER }))
}

/// Of those who stand at the same step on the way to their first request, the first of the client with most of
/// them, if they are many. A few do no harm, and one may be a client that loads its certificates between the
/// connection and the handshake.
fn one_of_many(idle: &[(Idle, &Place)], places: usize) -> Option<Idle> {
    let mut at = BTreeMap::new();
    for step in idle.iter().filter_map(|(idle, _)| idle.stands_at) { *at.entry(step).or_insert(0) += 1; }
    at.retain(|_, stand| *stand > places / MANY);
    let many = idle.iter().filter(|(idle, _)| idle.stands_at.is_some_and(|step| at.contains_key(&step)));
    let has = of_these(many.clone().map(|(_, place)| *place));
    many.max_by_key(|(idle, place)| (has(place), *idle)).map(|(idle, _)| *idle)
}

/// The client with most places, if that is more than `few`, gives up the one whose last answer is oldest.
fn who_takes_most(idle: &[(Idle, &Place)], few: usize) -> Option<Idle> {
    let takers = idle.iter().filter(|(idle, place)| idle.was_used && place.client_has() > few);
    takers.max_by_key(|(idle, place)| (place.client_has(), Reverse(idle.left))).map(|(idle, _)| *idle)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::IpAddr;

    use super::*;
    use crate::line::{PROGRESS, TIME_TO_TAKE};
    use crate::places::Ending;
    use crate::requests::Counted;

    const AT_ONCE: Duration = Duration::from_millis(100);

    fn client(n: u8) -> IpAddr { IpAddr::from([203, 0, 113, n]) }

    /// The system has all of it, but on a long line the client does not.
    #[test]
    fn who_was_just_sent_much_has_time_to_take_it() {
        let places = Places::default();
        let new = |bytes: usize| {
            let place = places.take(None, Ending::default());
            place.client_is_done();
            place.line().written(bytes);
            place.wait_for_client();
            place
        };
        let pictures = new(PROGRESS);
        std::thread::sleep(Duration::from_millis(5));
        let scanner = new(PROGRESS - 1);
        assert_eq!(places.make_room(false), Some(Duration::ZERO));
        assert!(scanner.leaving().is_set() && !pictures.leaving().is_set());
        assert!(places.make_room(false).is_some_and(|left| !left.is_zero() && left <= TIME_TO_TAKE));
        std::thread::sleep(TIME_TO_TAKE);
        assert_eq!(places.make_room(false), Some(Duration::ZERO));
        assert!(pictures.leaving().is_set());
    }

    #[test]
    fn time_to_take_is_not_for_many_places_nor_for_ever() {
        let places = Places::default();
        let answered = |n: u8| {
            let place = places.take(Some(client(n)), Ending::default());
            place.client_is_done();
            place.line().written(PROGRESS);
            place.wait_for_client();
            place
        };
        let new = places.take(None, Ending::default());
        new.ask_within(Duration::from_secs(60));
        let visitor = answered(1);
        std::thread::sleep(Duration::from_millis(5));
        let stranger: Vec<_> = (0..=BROWSER).map(|_| { std::thread::sleep(Duration::from_millis(2)); answered(2) }).collect();
        assert_eq!(places.make_room(false), Some(Duration::ZERO));
        assert!(stranger[0].leaving().is_set() && !stranger[1].leaving().is_set());
        assert!(places.make_room(false).is_some_and(|left| !left.is_zero()), "now it has as many as a browser");
        assert_eq!(places.make_room(true), Some(Duration::ZERO));
        assert!(stranger[1].leaving().is_set() && !visitor.leaving().is_set());
        drop(stranger);
        assert_eq!(places.make_room(true), Some(Duration::ZERO));
        assert!(visitor.leaving().is_set());
        assert!(places.make_room(true).is_some_and(|left| !left.is_zero()) && !new.ending().is_set(), "who has not asked yet keeps its time");
    }

    /// `curl` reads its certificates after it has connected, and a small machine takes 0.2 s for that.
    #[test]
    fn who_says_nothing_goes_first_only_if_there_are_many() {
        let places = Places::default();
        let new = || { let place = places.take(None, Ending::default()); place.ask_within(Duration::from_secs(60)); place };
        let _others: Vec<_> = (0..2 * MANY).map(|_| new()).collect();
        let silent = || { let place = new(); place.go_on_within(Duration::from_secs(60), AT_ONCE); place };
        let first = silent();
        std::thread::sleep(Duration::from_millis(5));
        let few = [first, silent()];
        std::thread::sleep(AT_ONCE);
        assert!(places.make_room(true).is_some_and(|left| !left.is_zero()));
        let third = silent();
        assert!(places.make_room(true).is_some_and(|left| !left.is_zero()), "that one has only just come");
        std::thread::sleep(AT_ONCE);
        assert_eq!(places.make_room(false), Some(Duration::ZERO));
        assert_eq!([&few[0], &few[1], &third].map(|place| place.ending().is_set()), [true, false, false]);
        third.ask_within(Duration::from_secs(60));
        assert!(places.make_room(true).is_some_and(|left| !left.is_zero()));
    }

    /// They wait for a slot, for longer than a visitor waits for a seat.
    #[test]
    fn of_those_who_only_wait_the_last_of_whoever_has_most_makes_way() {
        let places = Places::default();
        let take = |n: u8, count: usize| (0..count).map(|_| places.take(Some(client(n)), Ending::default())).collect::<Vec<_>>();
        let (few, many) = (take(1, 3), take(2, 10));
        let mut waiting: Vec<_> = few.iter().chain(&many[..9]).map(|seat| Counted::waiting(seat.place())).collect();
        let _at_work = Counted::at_work(many[8].place());
        assert!(!places.turn_away(2), "10 are not far more than 2");
        assert!(places.turn_away(1) && many[7].ending().is_set(), "the app knows nothing of this one");
        assert!(places.turn_away(0) && many[6].ending().is_set());
        assert!(!places.turn_away(0), "now it has 8");
        waiting.clear();
        assert!(!places.turn_away(0) && few.iter().chain(&many).filter(|seat| seat.ending().is_set()).count() == 2);
    }

    /// 170 addresses had all seats with some connections each, and nobody had far more than a visitor. But of a busy site
    /// without strangers, this rule cut two of three pages at first: browsers have as many.
    #[test]
    fn if_many_who_stay_only_wait_whoever_has_several_makes_way() {
        let places = Places::default();
        let take = |n: u8, count: usize| (0..count).map(|_| places.take(Some(client(n)), Ending::default())).collect::<Vec<_>>();
        let (few, several) = (take(1, 3), (2..=9).flat_map(|n| take(n, 4)).collect::<Vec<_>>());
        let waiting: Vec<_> = few.iter().chain(&several).map(|seat| Counted::waiting(seat.place())).collect();
        assert!(!places.turn_away(0), "they have only just come");
        places.lock().look_for_crowd_that_stays(Duration::ZERO, &HashMap::new());
        let _browser: Vec<_> = take(10, 6).into_iter().map(|seat| (Counted::waiting(seat.place()), seat)).collect();
        assert!(places.turn_away(0) && several[31].ending().is_set(), "the last one of those who stay and have most");
        assert!(!places.turn_away(1), "4 are not several more than 1");
        while places.turn_away(0) {}
        assert_eq!(several.iter().filter(|seat| seat.ending().is_set()).count(), 8, "then nobody has more than 3, but the browser");
        assert!(!few.iter().any(|seat| seat.ending().is_set()));
        drop(waiting);
    }

    /// While strangers said nothing, visitors were cut whose form was still on its way, because they had waited longer.
    #[test]
    fn who_stops_at_another_step_than_the_strangers_is_not_one_of_many() {
        let places = Places::default();
        let silent = || { let place = places.take(None, Ending::default()); place.go_on_within(Duration::from_secs(60), AT_ONCE); place };
        let visitors = [silent(), silent()];
        visitors[0].next_step();
        for _ in 0..2 { visitors[1].go_on_within(Duration::from_secs(60), AT_ONCE); }
        std::thread::sleep(Duration::from_millis(5));
        let strangers: Vec<_> = (0..4).map(|_| silent()).collect();
        let _others: Vec<_> = (0..MANY).map(|_| { let place = places.take(None, Ending::default()); place.ask_within(Duration::from_secs(60)); place }).collect();
        std::thread::sleep(AT_ONCE);
        while places.make_room(false) == Some(Duration::ZERO) {}
        assert!(visitors.iter().all(|place| !place.ending().is_set()));
        assert_eq!(strangers.iter().filter(|place| place.ending().is_set()).count(), 3, "one is not many");
    }

    #[test]
    fn of_many_who_say_nothing_the_client_with_most_goes_first() {
        let places = Places::default();
        let silent = |n: u8| { let place = places.take(Some(client(n)), Ending::default()); place.go_on_within(Duration::from_secs(60), AT_ONCE); place };
        let visitor = silent(1);
        std::thread::sleep(Duration::from_millis(5));
        let strangers: Vec<_> = (0..3).map(|_| silent(2)).collect();
        std::thread::sleep(AT_ONCE);
        for _ in 0..2 { assert_eq!(places.make_room(false), Some(Duration::ZERO)); }
        assert!(!visitor.ending().is_set() && strangers.iter().filter(|place| place.ending().is_set()).count() == 2);
    }

    #[test]
    fn who_never_asked_gets_no_more_time_for_what_it_sends() {
        let places = Places::default();
        let new = places.take(None, Ending::default());
        new.ask_within(Duration::from_millis(20));
        assert!(places.make_room(true).is_some_and(|left| !left.is_zero()));
        std::thread::sleep(Duration::from_millis(25));
        new.line().moved(PROGRESS);
        assert_eq!(places.make_room(false), Some(Duration::ZERO));
        assert!(new.ending().is_set());
    }
}
