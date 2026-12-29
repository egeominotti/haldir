use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

const MB: u64 = 1024 * 1024;

/// Of a limit of so many MiB, so many are in use.
fn memory_of(limit: u64, in_use: u64) -> (Arc<AtomicU64>, Option<Memory>) {
    let used = Arc::new(AtomicU64::new(in_use));
    let look = Arc::clone(&used);
    (used, Memory::new(Some(limit * MB), Some(MemoryInUse::new(move || Some(look.load(Ordering::SeqCst) * MB)))))
}

fn memory(in_use: u64) -> (Arc<AtomicU64>, Option<Memory>) { memory_of(100, in_use) }

fn later() { std::thread::sleep(EVERY + Duration::from_millis(2)); }

#[test]
fn there_is_room_for_twice_as_many_until_the_memory_runs_short() {
    let (used, memory) = memory_of(512, 0);
    let numbers = [(128, 320, 1024), (341, 640, 1024), (512, 832, 1024), (1024, 3904, 1024), (128, 100, 1024), (100, 832, 100)].map(|(fit, at_worst, wanted)| few_and_many(memory.as_ref(), [fit, 341, at_worst], wanted));
    assert_eq!(numbers, [[128, 256], [341, 640], [341, 832], [341, 1024], [128, 128], [100, 100]]);
    let mut ceiling = Ceiling::new(341, 682, memory);
    let room = [0, 300, 380, 412, 480, 900, 30].map(|in_use| { used.store(in_use, Ordering::SeqCst); later(); ceiling.now() });
    assert_eq!(room, [682, 682, 341 + 32 * 1024 / 320, 341, 341, 341, 682]);
}

/// The machine had 350 MB left, more than Haldir had in use, but that was less than a fifth of the limit. With as few places as
/// if there were none left, visitors under attack got 82 % of their pages instead of 92 %.
#[test]
fn with_a_large_limit_the_same_number_of_bytes_is_enough() {
    let (used, memory) = memory_of(2048, 2048 - 350);
    let mut ceiling = Ceiling::new(341, 1024, memory);
    assert!(ceiling.now() >= 1024 - 1024 / 4 && ceiling.now() <= 1024);
    let room = [2048 - 100, 2048 - 200, 600].map(|in_use| { used.store(in_use, Ordering::SeqCst); later(); ceiling.now() });
    assert_eq!(room, [341, 341 + 320, 1024]);
}

#[test]
fn only_those_who_always_fit_get_in_if_nobody_can_say_how_much_is_in_use() {
    assert_eq!(few_and_many(None, [682, 341, 3904], 1024), [682, 682]);
    let silent = Memory::new(Some(100), Some(MemoryInUse::new(|| None)));
    assert_eq!([None, silent].map(|memory| Ceiling::new(300, 600, memory).now()), [300, 300]);
    assert!(Memory::new(None, Some(MemoryInUse::new(|| Some(1)))).is_none());
}

/// With a waiter for each seat, one that came free went to the next at once, and there never were fewer.
#[tokio::test]
async fn seats_are_kept_back_also_while_somebody_waits_for_them() {
    let (used, memory) = memory(0);
    let all = Arc::new(Semaphore::new(8));
    let mut seats = Seats::new(Arc::clone(&all), Ceiling::new(4, 8, memory));
    let mut taken = Vec::new();
    for _ in 0..8 { taken.push(seats.one().await.expect("seat")); }
    assert!(!seats.any_free());
    used.store(90, Ordering::SeqCst);
    later();
    for _ in 0..4 {
        assert!(!seats.any_free());
        taken.pop();
        assert!(seats.one().await.is_none(), "there is no memory for this one");
    }
    taken.pop();
    taken.push(seats.one().await.expect("only four are taken"));
    assert!(!seats.any_free());
    used.store(10, Ordering::SeqCst);
    later();
    assert!(seats.any_free() && all.available_permits() == 4, "all are back");
}

/// Each slot that comes free is handed on once. Those that are there again when the memory is came to nobody.
#[tokio::test]
async fn slots_come_back_with_the_memory_for_all_who_wait() {
    use crate::places::Places;
    use crate::queue::{Come, Waiting};
    let (used, memory) = memory(0);
    let places = Places::with_ceiling(Ceiling::new(3, 6, memory));
    let come = |n: u8| places.queue_up([203, 0, 113, n].into(), usize::MAX, 1_000, 1).expect("room");
    let mut at_work: Vec<_> = (0..6).map(|n| if let Come::Slot(slot) = come(n) { slot } else { panic!("there is memory") }).collect();
    used.store(95, Ordering::SeqCst);
    later();
    let mut waiting: Vec<Waiting> = (10..14).map(|n| if let Come::Waits(waiting) = come(n) { waiting } else { panic!("all are taken") }).collect();
    at_work.truncate(3);
    let mut got = |at_work: &mut Vec<_>| waiting.iter_mut().filter_map(|one| one.slot.try_recv().ok()).map(|slot| at_work.push(slot)).count();
    assert_eq!((got(&mut at_work), places.slots_in_use(), places.slots()), (0, 3, 3), "the three that came free are kept back");
    at_work.pop();
    assert_eq!((got(&mut at_work), places.slots_in_use()), (1, 3), "and one more is handed on");
    used.store(0, Ordering::SeqCst);
    later();
    places.hand_out();
    assert_eq!((got(&mut at_work), places.slots_in_use(), places.slots()), (3, 6, 6));
}

/// Memory ran short while more were at work than there are slots for now. One place after the other was ended for the same
/// request, each slot that came back was kept back, and the request got nothing.
#[tokio::test]
async fn whoever_others_made_way_for_gets_the_slot_also_when_there_are_fewer() {
    use crate::places::{Ending, Places};
    use crate::queue::{Come, Rules};
    let (used, memory) = memory(0);
    let places = Places::with_ceiling(Ceiling::new(2, 6, memory));
    let come = |n: u8| places.queue_up([203, 0, 113, n].into(), usize::MAX, 1_000, 1).expect("room");
    let mut at_work: Vec<_> = (0..6).map(|n| {
        let Come::Slot(slot) = come(n) else { panic!("there is memory") };
        let place = places.take(Some([203, 0, 113, n].into()), Ending::default());
        place.wait_for_client();
        (place, slot)
    }).collect();
    used.store(95, Ordering::SeqCst);
    later();
    let Come::Waits(mut waiting) = come(10) else { panic!("all are taken") };
    let rules = Rules { short: Duration::ZERO, long: Duration::ZERO, old: Duration::ZERO, ..Rules::with_crowd(1) };
    assert_eq!(waiting.make_way(&rules), 1);
    let goes = at_work.iter().position(|(place, _)| place.ending().is_set()).expect("one makes way");
    drop(at_work.remove(goes));
    assert!(waiting.slot.try_recv().is_ok(), "the slot that came back was promised");
    assert_eq!(places.slots_in_use(), 5, "not one more than before");
    at_work.pop();
    let Come::Waits(mut next) = come(11) else { panic!("there still are too many") };
    assert!(next.slot.try_recv().is_err() && places.slots_in_use() <= 5, "whoever goes by itself makes room for nobody");
}
