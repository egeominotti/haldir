use super::*;
use crate::places::Ending;
use crate::queue::{Come, Rules, Waiting};

fn client(n: usize) -> IpAddr { IpAddr::from([203, 0, (n / 250) as u8, (n % 250) as u8]) }

fn come(places: &Places, n: usize) -> Come { places.queue_up(client(n), usize::MAX, 1_000, 1).expect("room") }

fn slot(come: Come) -> Slot { if let Come::Slot(slot) = come { slot } else { panic!("no slot") } }

fn waiting(come: Come) -> Waiting { if let Come::Waits(waiting) = come { waiting } else { panic!("a slot is free") } }

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_slot_is_lost_and_none_is_free_while_somebody_waits() {
    const SLOTS: usize = 20;
    let places = Places::with_slots(SLOTS);
    let mut all = tokio::task::JoinSet::new();
    for n in 0..400 {
        let places = places.clone();
        all.spawn(async move {
            for turn in 0..20 {
                let slot = match come(&places, n) {
                    Come::Slot(slot) => Some(slot),
                    // Some lose patience, and some in the moment in which they get one.
                    Come::Waits(mut waiting) if (n + turn) % 3 == 0 => tokio::time::timeout(Duration::from_micros(200), waiting.slot()).await.ok().flatten(),
                    Come::Waits(mut waiting) => Some(waiting.slot().await.expect("slot")),
                };
                assert!(places.slots_in_use() <= SLOTS);
                if slot.is_some() { tokio::time::sleep(Duration::from_micros(50)).await; }
            }
        });
    }
    while let Some(one) = tokio::time::timeout(Duration::from_secs(20), all.join_next()).await.expect("nobody waits for ever") { one.expect("client"); }
    assert_eq!(places.slots_in_use(), 0);
    assert!(places.lock().queues.is_empty() && places.lock().waiting == 0);
}

/// With two clients there are free slots all the time, and with eight never.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_gets_more_than_its_share_or_waits_for_ever_with_it() {
    const SHARE: usize = 5;
    for clients in [2, 8] {
        let places = Places::with_slots(4 * SHARE);
        let has: std::sync::Arc<Vec<_>> = std::sync::Arc::new((0..clients).map(|_| std::sync::atomic::AtomicUsize::new(0)).collect());
        let mut all = tokio::task::JoinSet::new();
        for n in 0..200 {
            let (places, has) = (places.clone(), has.clone());
            all.spawn(async move {
                for turn in 0..20 {
                    let slot = match places.queue_up(client(n % clients), SHARE, 1_000, 1).expect("room") {
                        Come::Slot(slot) => Some(slot),
                        Come::Waits(mut waiting) if (n + turn) % 3 == 0 => tokio::time::timeout(Duration::from_micros(200), waiting.slot()).await.ok().flatten(),
                        Come::Waits(mut waiting) => Some(waiting.slot().await.expect("slot")),
                    };
                    let Some(slot) = slot else { continue };
                    assert!(has[n % clients].fetch_add(1, std::sync::atomic::Ordering::SeqCst) < SHARE);
                    tokio::time::sleep(Duration::from_micros(50)).await;
                    has[n % clients].fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    drop(slot);
                }
            });
        }
        while let Some(one) = tokio::time::timeout(Duration::from_secs(20), all.join_next()).await.expect("nobody waits for ever") { one.expect("client"); }
        assert_eq!(places.slots_in_use(), 0);
        assert!(places.lock().slots.of.is_empty() && places.lock().queues.is_empty());
    }
}

#[tokio::test]
async fn the_next_slot_is_for_whoever_has_least_and_nobody_overtakes() {
    let places = Places::with_slots(4);
    let mut held: Vec<_> = [1, 1, 2, 2].map(|n| (slot(come(&places, n)), places.take(Some(client(n)), Ending::default()))).into_iter().collect();
    let [mut first, mut second, mut visitor] = [1, 2, 3].map(|n| waiting(come(&places, n)));
    held.pop();
    let got = visitor.slot().await.expect("slot");
    let mut late = waiting(come(&places, 4));
    tokio::time::sleep(LINED_UP).await;
    drop(got);
    drop(late.slot().await.expect("has none, and so it is before the others"));
    drop(second.slot().await.expect("has one"));
    drop(first.slot().await.expect("has two"));
    held.clear();
    assert_eq!(places.slots_in_use(), 0);
}

/// Somebody who holds as much as anybody has waited longer, but nobody would make way for that one.
#[tokio::test]
async fn whoever_somebody_made_way_for_gets_that_slot() {
    let places = Places::with_slots(3);
    let mut held: Vec<_> = [1, 1, 2].map(|n| (places.take(Some(client(n)), Ending::default()), slot(come(&places, n)))).into_iter().collect();
    held[0].0.wait_for_client();
    let mut second = waiting(come(&places, 2));
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut visitor = waiting(come(&places, 3));
    let rules = Rules { short: Duration::ZERO, long: Duration::from_secs(60), every: Duration::ZERO, ..Rules::with_crowd(1_000) };
    assert_eq!((second.make_way(&rules), visitor.make_way(&rules)), (0, 1));
    assert!(held[0].0.ending().is_set());
    drop(held.remove(0));
    let _got = visitor.slot.try_recv().expect("slot");
    assert!(second.slot.try_recv().is_err());
}

/// Sixty addresses have got one download each and want more, which they do not read. No slot comes free by itself: some have
/// to go, and there is always somebody who has begun to go for. A visitor heard after 2.5 s that there is no room.
#[tokio::test]
async fn of_the_slots_that_somebody_has_to_give_up_some_are_for_newcomers() {
    const SLOTS: usize = 20;
    let places = Places::with_slots(SLOTS);
    for n in 0..60 { drop(slot(come(&places, n))); }
    let hold = |n: usize, slot: Slot| {
        let place = places.take(Some(client(n)), Ending::default());
        place.wait_for_client();
        (place, slot)
    };
    let mut held: Vec<_> = (0..SLOTS).map(|n| hold(n, slot(come(&places, n)))).collect();
    let mut wanted: Vec<_> = (0..180).map(|n| (n % 60, waiting(come(&places, n % 60)))).collect();
    let mut visitor = waiting(come(&places, 99));
    tokio::time::sleep(NONE_FOR).await;
    let rules = Rules { short: Duration::ZERO, long: Duration::from_secs(60), every: Duration::ZERO, ..Rules::with_crowd(SLOTS - 4) };
    let once = Rules { every: Duration::from_secs(60), ..rules };
    places.lock().decided = Some(Instant::now());
    for (_, one) in &wanted { assert_eq!(one.make_way(&once), 0, "it is decided for all at once"); }
    let mut went = 0;
    while visitor.slot.try_recv().is_err() {
        assert!(went <= FOR_NEWCOMERS, "{went} had to go, and each for somebody else");
        went += visitor.make_way(&rules);
        held.retain(|(place, _)| !place.ending().is_set());
        wanted.retain_mut(|(n, one)| one.slot.try_recv().map(|slot| held.push(hold(*n, slot))).is_err());
    }
}

/// It was lined up when it could have two, and then another request of its client was promised one.
#[tokio::test]
async fn whoever_was_lined_up_has_to_wait_if_its_client_got_its_share_since() {
    let places = Places::with_slots(4);
    let mut others: Vec<_> = (0..4).map(|_| slot(come(&places, 2))).collect();
    let [mut first, mut second, mut third] = [1; 3].map(|n| waiting(places.queue_up(client(n), 2, 1_000, 1).expect("room")));
    others.pop();
    let first = first.slot.try_recv().expect("slot");
    places.lock().slots.is_coming(0, client(1), third.id);
    others.pop();
    let _third = third.slot.try_recv().expect("slot");
    others.pop();
    assert!(second.slot.try_recv().is_err() && places.slots_in_use() == 3);
    drop(first);
    assert!(second.slot.try_recv().is_ok());
}

/// Its place was given back, but not the slot yet. In between it was forgotten for whom that was.
#[tokio::test]
async fn a_promise_holds_between_the_place_and_the_slot() {
    let places = Places::with_slots(3);
    let mut held: Vec<_> = [1, 1, 1].map(|n| (places.take(Some(client(n)), Ending::default()), slot(come(&places, n)))).into_iter().collect();
    for (place, _) in &held { place.wait_for_client(); }
    let mut visitor = waiting(come(&places, 2));
    let rules = Rules { short: Duration::ZERO, long: Duration::from_secs(60), every: Duration::ZERO, ..Rules::with_crowd(1_000) };
    assert_eq!(visitor.make_way(&rules), 1);
    let gone = held.iter().position(|(place, _)| place.ending().is_set()).expect("one makes way");
    let (place, its_slot) = held.remove(gone);
    drop(place);
    assert_eq!(visitor.make_way(&rules), 0, "nobody else goes for the same request");
    drop(its_slot);
    assert!(visitor.slot.try_recv().is_ok());
}

/// Eight requests of a client are lined up at a time. The others waited although slots were free.
#[tokio::test]
async fn no_slot_stays_free_while_more_of_the_same_client_wait() {
    let places = Places::with_slots(12);
    let held: Vec<_> = (0..12).map(|_| slot(come(&places, 1))).collect();
    let mut pictures: Vec<_> = (0..12).map(|_| waiting(come(&places, 2))).collect();
    drop(held);
    let got: Vec<_> = pictures.iter_mut().filter_map(|picture| picture.slot.try_recv().ok()).collect();
    assert_eq!((got.len(), places.slots_in_use()), (12, 12));
}

/// Whoever has begun with a page comes first, and there was always somebody who had. A newcomer waited until it gave up.
#[tokio::test]
async fn a_newcomer_gets_a_slot_while_others_go_on_with_their_pages() {
    let places = Places::with_slots(12);
    let mut held: VecDeque<_> = [1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4].map(|n| (places.take(Some(client(n)), Ending::default()), slot(come(&places, n)))).into();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let mut parts: Vec<_> = [1, 2, 3, 4].into_iter().cycle().take(40).map(|n| (n, waiting(come(&places, n)))).collect();
    let mut newcomer = waiting(come(&places, 5));
    for turn in 1..=FOR_NEWCOMERS {
        drop(held.pop_front());
        if newcomer.slot.try_recv().is_ok() { return assert!(turn > 1, "before those who have begun"); }
        let (at, slot) = parts.iter_mut().enumerate().find_map(|(at, (_, part))| Some((at, part.slot.try_recv().ok()?))).expect("somebody got it");
        held.push_back((places.take(Some(client(parts.remove(at).0)), Ending::default()), slot));
    }
    panic!("no slot of {FOR_NEWCOMERS}");
}

/// Whoever had been served and had nothing at the moment passed for a newcomer too. On a busy site there were so many of
/// them that a visitor still waited in vain.
#[tokio::test]
async fn the_slot_for_newcomers_is_not_for_those_who_have_begun() {
    let places = Places::with_slots(FOR_NEWCOMERS);
    let held: Vec<_> = (0..FOR_NEWCOMERS).map(|_| slot(come(&places, 1))).collect();
    let _others: Vec<_> = (100..150).map(|n| {
        places.lock().visits.begins(client(n));
        places.lock().visits.has_got(client(n));
        waiting(come(&places, n))
    }).collect();
    let mut newcomer = waiting(come(&places, 5));
    for (turn, slot) in held.into_iter().enumerate() {
        assert!(newcomer.slot.try_recv().is_err(), "before those who have begun, with slot {turn}");
        drop(slot);
    }
    assert!(newcomer.slot.try_recv().is_ok());
}

/// Clients that wanted four things each, again and again, had asked a moment before. A visitor who wanted one page waited
/// behind them until it gave up.
#[tokio::test]
async fn the_slot_for_newcomers_goes_first_to_who_wants_one_thing() {
    let places = Places::with_slots(FOR_NEWCOMERS);
    let held: Vec<_> = (0..FOR_NEWCOMERS).map(|_| slot(come(&places, 1))).collect();
    let _others: Vec<_> = (0..200).map(|n| waiting(come(&places, 100 + n / 4))).collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut visitor = waiting(come(&places, 5));
    drop(held);
    assert!(visitor.slot.try_recv().is_ok());
}

/// So many of 640 slots go to newcomers while pages with so many `parts` wait for the rest of them.
async fn served_of_640(parts: usize) -> usize {
    let places = Places::with_slots(64);
    for n in 300..340 {
        drop(slot(come(&places, n)));
        let mut left = parts;
        while left > 0 {
            // As many as fit at a time.
            let part: Vec<_> = (0..left.min(64)).map(|_| slot(come(&places, n))).collect();
            left -= part.len();
        }
    }
    let counted = std::mem::take(&mut places.lock().slots.per_visit);
    assert_eq!(counted.all(), 1 + parts.min(AT_LEAST), "{} visits", counted.visits);
    let mut held: VecDeque<_> = (0..64).map(|_| slot(come(&places, 1))).collect();
    let mut waiting_parts: Vec<_> = (100..150).flat_map(|n| [n; 16]).map(|n| {
        places.lock().visits.begins(client(n));
        places.lock().visits.has_got(client(n));
        waiting(come(&places, n))
    }).collect();
    let mut newcomers: Vec<_> = (200..260).map(|n| waiting(come(&places, n))).collect();
    places.lock().slots.per_visit = counted;
    let probe = places.clone();
    let mut served_of = |many: usize| {
        let mut served = 0;
        for _ in 0..many {
            drop(held.pop_front());
            let new = newcomers.iter_mut().find_map(|one| one.slot.try_recv().ok());
            if new.is_some() {
                served += 1;
                for _ in 0..parts { probe.lock().slots.wants_more(); }
            }
            held.push_back(new.or_else(|| waiting_parts.iter_mut().find_map(|one| one.slot.try_recv().ok())).expect("somebody got it"));
        }
        served
    };
    let served = served_of(640);
    tokio::time::sleep(NONE_FOR).await;
    assert!(served_of(17) > 0, "with an app that is slow, that would take too long");
    served
}

/// Each newcomer begins a page. If fewer get to begin than the app can serve, the slots that are left go to many at once
/// later, and all of them want their parts at the same time: of 3,840 pages with twelve, 631 were complete instead of
/// 2,595. If more do, twice as many pages are begun as can be complete: of 1,631 pages with thirty parts, 22 were.
#[tokio::test]
async fn as_many_newcomers_begin_as_pages_can_be_complete() {
    for (parts, expected) in [(0, 38..=42), (12, 38..=42), (30, 18..=23), (200, 9..=12)] {
        let served = served_of_640(parts).await;
        assert!(expected.contains(&served), "{served} of 640 slots with {parts} parts");
    }
}
