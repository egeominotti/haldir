//! What the places of one client have in common. With thousands of newcomers a second there is no time to go through
//! all places and count whose they are.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::line::now_ms;
use crate::places::{Place, Table, since};

pub(crate) struct SameClient {
    /// Since then it has had one place or more all the time.
    since: u64,
    places: AtomicUsize,
    /// For who counts only some of them, while the table is locked.
    some: AtomicUsize,
}

impl SameClient {
    fn new() -> Self { Self { since: now_ms(), places: AtomicUsize::new(0), some: AtomicUsize::new(0) } }

    pub(crate) fn places(&self) -> usize { self.places.load(Ordering::Relaxed) }

    /// For how long the client has had one or more.
    pub(crate) fn stays(&self, now: u64) -> Duration { since(self.since, now) }
}

impl Place {
    /// How many places its client has.
    pub(crate) fn client_has(&self) -> usize { self.same_client.places() }
}

/// For each of `places`, how many of them its client has.
pub(crate) fn of_these<'a>(places: impl Iterator<Item = &'a Place> + Clone) -> impl Fn(&Place) -> usize {
    for place in places.clone() { place.same_client.some.store(0, Ordering::Relaxed); }
    for place in places { place.same_client.some.fetch_add(1, Ordering::Relaxed); }
    |place| place.same_client.some.load(Ordering::Relaxed)
}

impl Table {
    /// How many places `client` has.
    pub(crate) fn has(&self, client: Option<IpAddr>) -> usize {
        self.clients.get(&client).map_or(0, |same| same.places())
    }

    pub(crate) fn enter(&mut self, id: u64, client: Option<IpAddr>, place: impl FnOnce(Arc<SameClient>) -> Place) -> Arc<Place> {
        let same = Arc::clone(self.clients.entry(client).or_insert_with(|| Arc::new(SameClient::new())));
        same.places.fetch_add(1, Ordering::Relaxed);
        let place = Arc::new(place(same));
        self.taken.insert(id, Arc::clone(&place));
        place
    }

    pub(crate) fn strike_out(&mut self, id: u64) -> Option<Arc<Place>> {
        let place = self.taken.remove(&id)?;
        if place.same_client.places.fetch_sub(1, Ordering::Relaxed) == 1 { self.clients.remove(&place.client()); }
        Some(place)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::places::{Ending, Places};

    #[test]
    fn the_numbers_follow_the_places_and_nothing_is_left() {
        let places = Places::default();
        let client = |n: u8| Some(IpAddr::from([203, 0, 113, n]));
        let taken: Vec<_> = [1, 2, 2, 2].map(|n| places.take(client(n), Ending::default())).into_iter().collect();
        assert_eq!(taken.iter().map(|place| place.client_has()).collect::<Vec<_>>(), [1, 3, 3, 3]);
        let some = [&*taken[0], &*taken[1], &*taken[3]];
        assert_eq!(some.map(of_these(some.into_iter())), [1, 2, 2]);
        assert!(places.lock().strike_out(1).is_some() && places.lock().strike_out(1).is_none());
        assert_eq!([client(1), client(2), None].map(|client| places.lock().has(client)), [0, 3, 0]);
        drop(taken);
        assert!(places.lock().clients.is_empty());
    }
}
