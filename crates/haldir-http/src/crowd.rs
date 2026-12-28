//! Strangers who come from many addresses, each with no more than a browser. What tells them from the visitors of a busy
//! site is that they go on: these read the page when it is there. Once found, they come after all others, and what they
//! have goes first.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::line::now_ms;
use crate::places::Table;
use crate::rules::Rules;

/// Whoever wants more than so many things at a time wants several.
pub(crate) const SEVERAL: usize = 3;
/// So long somebody has had one of several things before it can belong to a crowd. An order may take some seconds, and so
/// may each of the calls with which a page fills in its parts. After 3 s, this cut up to nine of ten such pages of a
/// busy site without any strangers.
pub(crate) const STAYS: Duration = Duration::from_secs(10);
/// So long one is remembered. Strangers who began together got their slow pages together, and after each wave there was
/// nobody who had stayed: visitors were kept out for half of the time.
const REMEMBERED: Duration = Duration::from_secs(10);

/// Who belongs to it, and when that was last so.
#[derive(Default)]
pub(crate) struct Crowd(HashMap<IpAddr, Instant>);

impl Crowd {
    pub(crate) fn has(&self, client: Option<IpAddr>) -> bool { client.and_then(|client| self.0.get(&client)).is_some_and(|seen| seen.elapsed() < REMEMBERED) }

    fn remember(&mut self, clients: impl IntoIterator<Item = IpAddr>) {
        self.0.retain(|_, seen| seen.elapsed() < REMEMBERED);
        self.0.extend(clients.into_iter().map(|client| (client, Instant::now())));
    }
}

/// What a crowd gives up for those who have nothing.
#[derive(Default)]
pub(crate) struct GivesUp {
    too_many: usize,
    /// The next one is last: the oldest of whoever wants most. Nobody loses the last [`SEVERAL`].
    places: Vec<(usize, Reverse<u64>, IpAddr)>,
}

impl GivesUp {
    /// One that is still taken, unless they are no crowd any more.
    pub(crate) fn one(&mut self, table: &Table) -> Option<(u64, Option<IpAddr>)> {
        while self.too_many > 0 {
            let (_, Reverse(id), owner) = self.places.pop()?;
            self.too_many -= 1;
            if table.taken.contains_key(&id) { return Some((id, Some(owner))); }
        }
        None
    }
}

impl Table {
    /// Clients who want several things at a time, and have had one or done so for long, are a crowd if they hold more than
    /// `rules.crowd` slots. These go only for those who have none: strangers who have some must not take them from each
    /// other. Beyond this, nothing tells strangers with slow pages from the visitors of a slow site.
    pub(crate) fn look_for_crowd(&mut self, rules: &Rules) -> GivesUp {
        let now = now_ms();
        let mut held = HashMap::<IpAddr, (bool, Vec<u64>)>::new();
        for (id, place) in &self.taken {
            // An open stream is nothing that somebody wants now.
            let Some(owner) = place.client().filter(|_| !place.stays_open()) else { continue };
            // Somebody who tries again on a slow site, for a page that takes six seconds, does so for up to 14 s.
            let (stays, ids) = held.entry(owner).or_insert_with(|| (self.visits.wants_several(owner) >= rules.stays * 3 / 2, Vec::new()));
            *stays |= place.age(now) >= rules.stays;
            ids.push(*id);
        }
        // Also what there was no room for. Of 200 strangers with eight things each, everybody had three at last, and passed
        // for a visitor.
        let wants = |owner: &IpAddr, ids: &Vec<u64>| ids.len() + self.queues.get(owner).map_or(0, |queue| queue.len()) + self.visits.refused(*owner);
        held.retain(|owner, (stays, ids)| (*stays || self.crowd.has(Some(*owner))) && wants(owner, ids) > SEVERAL);
        let all = held.values().map(|(_, ids)| ids.len()).sum::<usize>();
        let mut gives_up = GivesUp { too_many: all.saturating_sub(rules.crowd), places: Vec::new() };
        if gives_up.too_many == 0 { held.clear(); }
        for (owner, (_, ids)) in &mut held {
            ids.sort_unstable();
            // With each one that goes it wants one less.
            gives_up.places.extend((SEVERAL + 1..=wants(owner, ids)).rev().zip(ids).map(|(wants, id)| (wants, Reverse(*id), *owner)));
        }
        gives_up.places.sort_unstable();
        self.crowd.remember(held.into_keys());
        gives_up
    }

    /// The same for connections, together with `lobby`: those who wait for a seat. Clients who have had a seat all the
    /// time or have kept coming, and want several, are a crowd if they want more than a quarter of all.
    pub(crate) fn look_for_crowd_that_stays(&mut self, stays: Duration, lobby: &HashMap<IpAddr, InLobby>) {
        let (now, mut crowd, mut want) = (now_ms(), Vec::new(), 0);
        let mut look = |client: IpAddr, wants: usize, since: Duration| {
            if wants <= SEVERAL || (since < stays && !self.crowd.has(Some(client))) { return; }
            want += wants;
            crowd.push(client);
        };
        for (client, same) in &self.clients {
            let Some(client) = *client else { continue };
            let waits = lobby.get(&client).copied().unwrap_or_default();
            look(client, same.places() + waits.connections, waits.keeps_coming.max(same.stays(now)));
        }
        for (client, waits) in lobby.iter().filter(|(client, _)| !self.clients.contains_key(&Some(**client))) {
            look(*client, waits.connections, waits.keeps_coming);
        }
        if want <= (self.taken.len() + lobby.values().map(|waits| waits.connections).sum::<usize>()) / 4 { crowd.clear(); }
        self.crowd.remember(crowd);
    }
}

/// What waits for a seat of one client, and for how long that has kept coming.
#[derive(Clone, Copy, Default)]
pub(crate) struct InLobby { pub(crate) connections: usize, pub(crate) keeps_coming: Duration }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::places::{Ending, Places};
    use crate::queue::Come;

    /// Whoever had been in one was in one again an hour later, as soon as the site was full.
    #[test]
    fn a_crowd_is_forgotten_after_a_while() {
        let (places, client) = (Places::default(), IpAddr::from([203, 0, 113, 1]));
        let _browser: Vec<_> = (0..4).map(|_| places.take(Some(client), Ending::default())).collect();
        for (ago, is_crowd) in [(REMEMBERED / 2, true), (REMEMBERED * 2, false)] {
            let mut table = places.lock();
            table.crowd.0.insert(client, Instant::now() - ago);
            table.look_for_crowd_that_stays(STAYS, &HashMap::new());
            assert_eq!(table.crowd.has(Some(client)), is_crowd);
            assert_eq!(table.look_for_crowd(&Rules::with_crowd(1)).too_many, if is_crowd { 3 } else { 0 });
            table.crowd.0.clear();
        }
    }

    /// So many that the room, in which all have equally much, had no more than two requests of each.
    #[tokio::test]
    async fn strangers_are_found_although_there_is_no_room_for_all_that_they_want() {
        const SLOTS: usize = 16;
        let places = Places::with_slots(SLOTS);
        let clients: Vec<_> = (0..50).map(|n| IpAddr::from([203, 0, 113, n])).collect();
        let (mut taken, mut waiting) = (Vec::new(), Vec::new());
        for _ in 0..8 {
            for client in &clients {
                match places.queue_up(*client, SLOTS / 4, 8 * SLOTS, 1) {
                    Some(Come::Slot(slot)) => taken.push((slot, places.take(Some(*client), Ending::default()))),
                    Some(Come::Waits(waits)) => waiting.push(waits),
                    None => {}
                }
            }
        }
        let mut table = places.lock();
        assert!(clients.iter().all(|client| table.slots.of(client) + table.queues.get(client).map_or(0, |queue| queue.len()) <= SEVERAL));
        table.visits.later(STAYS * 2);
        let crowd = Rules::with_crowd(SLOTS / 4);
        assert_eq!(table.look_for_crowd(&crowd).too_many, 0, "if they no longer want more");
        for client in &clients { for _ in 0..3 { table.visits.refuse(*client); } }
        assert_eq!(table.look_for_crowd(&crowd).too_many, SLOTS - SLOTS / 4);
    }

    /// Their pages took nine seconds each, so nobody was found who had stayed for ten.
    #[test]
    fn strangers_make_no_pause_although_each_page_is_new() {
        let (places, clients) = (Places::default(), [1, 2, 3, 4].map(|n| IpAddr::from([203, 0, 113, n])));
        let page = || clients.map(|client| [(); 4].map(|()| {
            places.lock().visits.begins(client);
            places.take(Some(client), Ending::default())
        }));
        let mut held = page();
        // For so long it could be somebody who tries again because the site is slow.
        for too_many in [0, 12] {
            places.lock().visits.later(STAYS * 9 / 10);
            let next = page();
            for client in clients.iter().flat_map(|client| [client; 4]) { places.lock().visits.ends(*client); }
            held = next;
            assert_eq!(places.lock().look_for_crowd(&Rules::with_crowd(4)).too_many, too_many);
        }
        assert!(held.iter().flatten().all(|place| !place.ending().is_set()));
    }
}
