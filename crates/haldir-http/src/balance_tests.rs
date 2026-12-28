//! Nothing is left and nothing is counted twice, whatever becomes of a request.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::places::{Ending, Places};
use crate::queue::{Come, Rules};

fn client(n: u8) -> IpAddr { IpAddr::from([10, 0, 0, n]) }

/// Clients come and go, wait in vain, are refused because the room is full, have streams, and are cut for others.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_books_balance_whatever_becomes_of_a_request() {
    const SLOTS: usize = 24;
    const CLIENTS: u8 = 40;
    let places = Places::with_slots(SLOTS);
    let rules = Rules {
        short: Duration::ZERO, long: Duration::from_micros(300), old: Duration::ZERO, lasts: Duration::from_micros(500),
        stays: Duration::from_micros(200), every: Duration::ZERO, ..Rules::with_crowd(6)
    };
    let mut all = tokio::task::JoinSet::new();
    let count = Arc::new([const { AtomicUsize::new(0) }; 5]);
    for n in 0..600_usize {
        let (places, count) = (places.clone(), count.clone());
        all.spawn(async move {
            let mut seed = n as u64 + 1;
            let mut any = move |below: u64| {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                (seed >> 33) % below
            };
            let add = |what: usize| { count[what].fetch_add(1, Ordering::Relaxed); };
            let client = client((n % usize::from(CLIENTS)) as u8);
            for _ in 0..150 {
                let slot = match places.queue_up(client, 6, 64, 1 + any(3) as usize) {
                    None => { add(0); tokio::time::sleep(Duration::from_micros(any(400))).await; continue }
                    Some(Come::Slot(slot)) => slot,
                    Some(Come::Waits(mut waiting)) => {
                        let patience = Duration::from_micros(any(3_000));
                        let got = tokio::time::timeout(patience, async {
                            loop { tokio::select! { slot = waiting.slot() => return slot, () = tokio::time::sleep(Duration::from_micros(200)) => { waiting.make_way(&rules); } } }
                        }).await;
                        match got { Ok(Some(slot)) => slot, Ok(None) => { add(1); continue } Err(_) => { add(2); continue } }
                    }
                };
                let (mut slot, place) = (slot, places.take(Some(client), Ending::default()));
                assert!(places.slots_in_use() <= SLOTS);
                if any(5) == 0 { slot.stays_open(); slot.stays_open(); add(3); }
                if any(2) == 0 { place.wait_for_client(); }
                tokio::select! { () = place.ending().wait() => add(4), () = tokio::time::sleep(Duration::from_micros(any(900))) => {} }
                if any(2) == 0 { drop(place); drop(slot); } else { drop(slot); drop(place); }
            }
        });
    }
    while let Some(one) = tokio::time::timeout(Duration::from_secs(60), all.join_next()).await.expect("nobody waits for ever") { one.expect("client"); }
    let table = places.lock();
    assert!(count.iter().all(|times| times.load(Ordering::Relaxed) > 50), "no room, refused later, lost patience, streams, cut: {count:?}");
    assert_eq!((table.waiting + table.first, table.queues.len(), table.taken.len(), table.clients.len()), (0, 0, 0, 0));
    assert_eq!(table.visits.all_busy(), 0);
    drop(table);
    assert_eq!(places.slots_in_use(), 0);
    assert!((0..CLIENTS).all(|n| places.lock().slots.of(&client(n)) == 0));
}
