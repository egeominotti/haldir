use std::collections::HashSet;

use super::*;
use crate::line::PROGRESS;
use crate::places::{Ending, Taken};

const NOW: Rules = Rules { short: Duration::ZERO, crowd: 1_000, long: Duration::from_secs(60), old: Duration::ZERO, lasts: Duration::from_secs(60), stays: Duration::from_secs(60), every: Duration::ZERO };
const CROWD_OF_4: Rules = Rules { crowd: 4, ..NOW };

fn client(n: u8) -> IpAddr { IpAddr::from([203, 0, 113, n]) }

/// As with a slot, the client has something to do from now on.
fn take(places: &Places, n: u8, count: usize) -> Vec<Taken> {
    let one = |_| {
        places.lock().visits.begins(client(n));
        places.take(Some(client(n)), Ending::default())
    };
    (0..count).map(one).collect()
}

/// There is no slot at all, so everybody waits.
fn wait(places: &Places, n: u8) -> Waiting {
    let Some(Come::Waits(waiting)) = places.queue_up(client(n), usize::MAX, 1_000, 1) else { panic!("room") };
    assert!(places.lock().queues.get_mut(&client(n)).is_some_and(|queue| queue.asks(waiting.id)));
    waiting
}

fn ended(held: &[Taken]) -> Vec<bool> { held.iter().map(|place| place.ending().is_set()).collect() }

/// Who comes next, the first one first.
fn next(places: &Places, most: usize) -> Vec<u64> { places.lock().line_up(most, false).into_iter().rev().map(|(_, id)| id).collect() }

/// 16 KiB within `long` and 4 KiB within `short` are the same speed. Pictures on a line of 30 KB/s were cut.
#[test]
fn a_slow_line_of_who_holds_most_does_not_stand_still() {
    let rules = Rules { short: Duration::from_millis(20), long: Duration::from_millis(80), ..NOW };
    let places = Places::default();
    let slow: Vec<_> = (0..3).map(|_| { let place = places.take(Some(client(1)), Ending::default()); place.wait_for_client(); place }).collect();
    let newcomer = wait(&places, 2);
    let began = Instant::now();
    while began.elapsed() < rules.short * 3 {
        std::thread::sleep(rules.short / 4);
        for place in &slow { place.line().moved(PROGRESS / 16); }
    }
    assert_eq!(newcomer.make_way(&rules), 0, "4 KiB in 20 ms");
    std::thread::sleep(rules.short);
    assert_eq!(newcomer.make_way(&rules), 1, "now it stands");
}

#[test]
fn who_holds_most_gives_way_to_who_holds_least() {
    let places = Places::default();
    let (mut many, mut few) = (take(&places, 1, 14), take(&places, 2, 2));
    let (first, second) = (wait(&places, 1), wait(&places, 2));
    assert_eq!(first.make_way(&NOW), 0, "not from itself, nor from smaller ones, and 14 in use are not far more than 2");
    many[7].wait_for_client();
    assert_eq!(second.make_way(&Rules { short: Duration::from_secs(60), ..NOW }), 0, "one that has only just been waited for is in use");
    assert!(second.make_way(&NOW) == 1 && many[7].ending().is_set(), "one that is not used goes first");
    assert_eq!(next(&places, 1), [second.id]);
    drop((first, second, many.remove(7)));
    let third = wait(&places, 3);
    assert!(third.make_way(&NOW) == 1 && many[0].ending().is_set(), "then the oldest");
    drop((third, many.remove(0)));
    let fourth = wait(&places, 3);
    assert_eq!(fourth.make_way(&NOW), 0, "12 in use are not far more than none");
    drop(many);
    for place in &few { place.wait_for_client(); }
    assert_eq!(fourth.make_way(&NOW), 1);
    few.retain(|place| !place.ending().is_set());
    assert!(few.len() == 1 && fourth.make_way(&NOW) == 0, "never the last one");
}

/// Six slow uploads each from 170 addresses had all slots, and nobody else got one.
#[test]
fn who_has_several_for_long_gives_the_oldest_to_whoever_has_less_but_never_the_last() {
    let places = Places::default();
    let (one, three) = (take(&places, 1, 1), take(&places, 2, 3));
    std::thread::sleep(Duration::from_millis(20));
    let new = take(&places, 3, 4);
    let rules = Rules { lasts: Duration::from_millis(20), ..NOW };
    let visitors = [4, 5, 6].map(|n| wait(&places, n));
    assert_eq!(visitors[0].make_way(&NOW), 0);
    assert_eq!(visitors[0].make_way(&rules), 2, "both have one then, and the others have only just come");
    assert_eq!((ended(&one), ended(&three), ended(&new)), (vec![false], vec![true, true, false], vec![false; 4]));
}

/// 170 addresses that wanted eight slow pages each, or eight slow uploads, had all slots, and each had only one or two.
#[test]
fn if_many_want_several_things_at_once_for_long_one_goes_for_whoever_has_none() {
    let places = Places::default();
    let held: Vec<_> = (1..=4).flat_map(|n| take(&places, n, 1)).collect();
    let _more: Vec<_> = [1, 1, 1, 2, 2, 2, 2, 3].map(|n| places.queue_up(client(n), usize::MAX, 1_000, 1).expect("room")).into_iter().collect();
    std::thread::sleep(Duration::from_millis(20));
    let rules = Rules { stays: Duration::from_millis(20), crowd: 1, ..NOW };
    let visitor = wait(&places, 9);
    assert_eq!(visitor.make_way(&Rules { stays: Duration::from_secs(60), ..rules }), 0, "not yet");
    assert_eq!(visitor.make_way(&Rules { crowd: 2, ..rules }), 0, "two are no crowd");
    drop(visitor);
    assert_eq!(wait(&places, 3).make_way(&rules), 0, "not for one of those who have something: they would take them from each other");
    let visitor = wait(&places, 9);
    assert_eq!(visitor.make_way(&rules), 1);
    assert_eq!(ended(&held), [false, true, false, false], "whoever wants most");
}

/// 16 addresses with four slow pages each had all 64 slots, but only what they had beyond three was counted.
#[test]
fn a_crowd_is_all_that_those_have_who_want_several() {
    let places = Places::default();
    let held: Vec<_> = (1..=4).flat_map(|n| take(&places, n, 4)).collect();
    std::thread::sleep(Duration::from_millis(20));
    let rules = Rules { stays: Duration::from_millis(20), crowd: 13, ..NOW };
    let visitors: Vec<_> = (10..20).map(|n| wait(&places, n)).collect();
    assert_eq!(visitors[0].make_way(&Rules { crowd: 16, ..rules }), 0);
    assert_eq!(visitors[0].make_way(&rules), 3, "then it is no crowd any more");
    drop(visitors);
    assert_eq!(ended(&held).iter().filter(|ended| **ended).count(), 3);
}

/// The slot of each picture that a visitor had got went to strangers, who had waited longer for their next slow page.
#[test]
fn all_others_come_before_a_crowd() {
    let places = Places::default();
    let _held: Vec<_> = (1..=4).flat_map(|n| take(&places, n, 4)).collect();
    let strangers = [1, 2].map(|n| wait(&places, n));
    std::thread::sleep(BEHIND * 5);
    let _busy = take(&places, 5, 2);
    let page = [5, 9].map(|n| wait(&places, n));
    let ids = |all: &[&Waiting]| all.iter().map(|one| one.id).collect::<Vec<_>>();
    assert_eq!(next(&places, 4), ids(&[&strangers[0], &strangers[1], &page[1], &page[0]]));
    let rules = Rules { stays: BEHIND, crowd: 15, ..NOW };
    assert_eq!(page[1].make_way(&rules), 1);
    assert_eq!(next(&places, 4), ids(&[&page[1], &page[0], &strangers[0], &strangers[1]]));
}

/// All their slow pages ended at the same moment, and after that nobody had stayed for long enough.
#[test]
fn a_crowd_is_known_when_its_next_wave_comes() {
    let places = Places::default();
    let wave = || (1..=4).flat_map(|n| take(&places, n, 4)).collect::<Vec<_>>();
    let rules = Rules { stays: Duration::from_millis(20), crowd: 4, ..NOW };
    let (first, visitor) = (wave(), wait(&places, 9));
    assert_eq!(visitor.make_way(&rules), 0, "these could be the visitors of a busy site");
    std::thread::sleep(rules.stays);
    assert_eq!(visitor.make_way(&rules), 1);
    drop((first, visitor));
    let (second, visitor) = (wave(), wait(&places, 9));
    let busy: Vec<_> = (11..=14).flat_map(|n| take(&places, n, 4)).collect();
    assert_eq!(visitor.make_way(&rules), 1);
    assert!(ended(&second).contains(&true) && !ended(&busy).contains(&true));
}

/// A busy site with a slow app: there is a queue, but everybody in it wants one page or a few.
#[test]
fn nobody_makes_way_because_the_app_is_slow() {
    let places = Places::default();
    let held: Vec<_> = (1..=20).flat_map(|n| take(&places, n, 1)).collect();
    let _more: Vec<_> = (1..=20).flat_map(|n| [n, n]).map(|n| places.queue_up(client(n), usize::MAX, 1_000, 1).expect("room")).collect();
    let visitors: Vec<_> = (100..120).map(|n| wait(&places, n)).collect();
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(visitors[0].make_way(&Rules { stays: Duration::from_millis(20), crowd: 1, ..NOW }), 0);
    assert!(!ended(&held).contains(&true));
}

/// 256 addresses with one event stream each had all slots of a small server, and so had 256 open chats.
#[test]
fn a_stream_on_which_nothing_happens_goes_for_whoever_has_none() {
    let places = Places::default();
    let mut held: Vec<_> = (1..=4).flat_map(|n| take(&places, n, 1)).collect();
    for place in &held[1..] { place.answer_begins(false); }
    let rules = Rules { lasts: Duration::from_millis(40), ..NOW };
    std::thread::sleep(Duration::from_millis(25));
    held[1].client_moved(PROGRESS);
    held[1].wait_for_client();
    held[1].client_is_done();
    let visitor = wait(&places, 9);
    assert_eq!(visitor.make_way(&rules), 0, "too early");
    std::thread::sleep(Duration::from_millis(25));
    assert!(visitor.make_way(&rules) == 1 && held[2].ending().is_set(), "the oldest");
    drop((visitor, held.remove(2)));
    let many = take(&places, 5, 8);
    assert_eq!(wait(&places, 5).make_way(&rules), 0, "not for the ninth of somebody else");
    drop(many);
    assert!(wait(&places, 8).make_way(&rules) == 1 && held[2].ending().is_set());
    drop(held.remove(2));
    assert_eq!(wait(&places, 7).make_way(&rules), 0, "one goes on, and the app has not answered the other yet");
}

#[test]
fn of_a_crowd_that_stands_still_one_goes_for_somebody_who_has_none() {
    let places = Places::default();
    let crowd: Vec<_> = (1..=4).flat_map(|n| take(&places, n, 1)).collect();
    let visitor = wait(&places, 9);
    for place in &crowd[..3] { place.wait_for_client(); }
    assert_eq!(visitor.make_way(&CROWD_OF_4), 0, "one of the four is busy");
    crowd[3].wait_for_client();
    let more = wait(&places, 1);
    assert_eq!(more.make_way(&CROWD_OF_4), 1, "then it is no crowd any more");
    assert_eq!(next(&places, 2), [visitor.id, more.id]);
    assert_eq!(ended(&crowd).into_iter().filter(|ended| *ended).count(), 1);
}

/// Six addresses hold two places each and want ten more each. The visitor comes last, and wants one page.
#[test]
fn a_visitor_does_not_queue_behind_all_that_others_still_want() {
    let places = Places::default();
    let held: Vec<_> = (1..=6).flat_map(|n| take(&places, n, 2)).collect();
    let wanted: Vec<_> = (0..60).map(|i| wait(&places, 1 + i % 6)).collect();
    let visitor = wait(&places, 9);
    for place in &held { place.wait_for_client(); }
    assert_eq!(wanted[0].make_way(&CROWD_OF_4), 9, "one for each, and then so few stand still that it is no crowd");
    assert_eq!(ended(&held).into_iter().filter(|ended| *ended).count(), 9);
    assert!(next(&places, 6 + 1).contains(&visitor.id), "at most one of each other client comes first");
}

/// What was ended for somebody takes a moment to come back.
#[test]
fn while_a_slot_is_on_its_way_nobody_else_goes_for_the_same_request() {
    let places = Places::default();
    let mut held = take(&places, 1, 6);
    held[0].wait_for_client();
    let (first, second) = (wait(&places, 2), wait(&places, 3));
    assert_eq!(first.make_way(&NOW), 1);
    held[1].wait_for_client();
    assert_eq!(first.make_way(&NOW), 1, "for the second one");
    held[2].wait_for_client();
    assert_eq!(first.make_way(&NOW), 0, "there is one for each");
    drop((first, held.remove(0)));
    assert_eq!(second.make_way(&NOW), 0);
    std::thread::sleep(Duration::from_millis(1_050));
    assert_eq!(second.make_way(&NOW), 1, "it did not come");
}

#[test]
fn who_goes_on_in_the_last_moment_stays() {
    let places = Places::default();
    let held = take(&places, 1, 3);
    let rules = Rules { short: Duration::from_millis(20), ..NOW };
    held[0].wait_for_client();
    let visitor = wait(&places, 2);
    std::thread::sleep(Duration::from_millis(30));
    held[0].client_moved(PROGRESS);
    assert_eq!(visitor.make_way(&rules), 0);
    held[0].wait_for_client();
    std::thread::sleep(Duration::from_millis(30));
    assert!(visitor.make_way(&rules) == 1 && held[0].ending().is_set());
}

#[test]
fn for_who_still_waits_for_a_free_slot_nobody_goes_yet() {
    let places = Places::default();
    let held = take(&places, 1, 4);
    for place in &held[..2] { place.wait_for_client(); }
    let (_patient, asking) = (places.queue_up(client(2), usize::MAX, 9, 1).expect("room"), wait(&places, 3));
    assert_eq!(asking.make_way(&NOW), 1);
}

/// A page has ten pictures. Those behind the first one wait longer than strangers who just came, but not for ever.
#[test]
fn the_pictures_of_a_page_have_their_turn_although_strangers_keep_coming() {
    let places = Places::default();
    // Five of them can go: then it is no crowd any more.
    let crowd: Vec<_> = (100..108).flat_map(|n| take(&places, n, 1)).collect();
    for place in &crowd { place.wait_for_client(); }
    let pictures = [1; 3].map(|n| wait(&places, n));
    std::thread::sleep(BEHIND * 5 / 2);
    let strangers = [2, 3, 4, 5].map(|n| wait(&places, n));
    assert_eq!(pictures[0].make_way(&CROWD_OF_4), 5);
    let mut next = next(&places, 5);
    next.sort_unstable();
    assert_eq!(next, pictures.iter().chain(&strangers[..2]).map(|waiting| waiting.id).collect::<Vec<_>>());
}

#[test]
fn nothing_is_left_of_who_has_gone() {
    let places = Places::default();
    let mut held = take(&places, 1, 2);
    held[0].wait_for_client();
    let (served, tired) = (wait(&places, 2), wait(&places, 2));
    assert_eq!(served.make_way(&NOW), 1);
    drop((served, tired, held.remove(0)));
    let mut table = places.lock();
    assert!(table.queues.is_empty() && table.waiting == 0 && table.promised() == (HashSet::new(), 0));
}

/// It has begun with its page. Before, whoever came next was before each further part of it.
#[test]
fn who_has_begun_comes_before_who_comes_later() {
    let places = Places::default();
    let _part = take(&places, 1, 1);
    let gone_by = Duration::from_millis(400);
    std::thread::sleep(gone_by);
    let newcomer = wait(&places, 2);
    std::thread::sleep(BEHIND / 2);
    let part = wait(&places, 1);
    assert!(BEHIND < gone_by);
    assert_eq!(next(&places, 2), [part.id, newcomer.id]);
}
