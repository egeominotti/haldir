//! What each client holds while it is decided who makes way for whom, see [`crate::queue`]. Going through all places for
//! each request that waits took 15 ms with 1,024 of them and 290 ms with 4,096, and nobody else could come or go.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;

use crate::line::now_ms;
use crate::places::Table;
use crate::queue::AT_A_TIME;
use crate::rules::Rules;

/// By how many slots a client must be ahead of another to give one up that is in use. Some pages make ten slow calls at a
/// time: when it was 8, of 101 such pages only 23 were complete as soon as the site was full.
const FAR_AHEAD: usize = 12;

struct InUse { id: u64, old: bool, lasts: bool, quiet: bool }

#[derive(Default)]
struct Holder {
    /// With those that are promised to it.
    has: usize,
    /// The oldest one first.
    places: VecDeque<InUse>,
}

impl Holder {
    /// The largest one is the one with most, and of several the one with the oldest place.
    fn order(&self, client: IpAddr) -> (usize, Reverse<u64>, IpAddr) {
        (self.has, Reverse(self.places.front().map_or(u64::MAX, |place| place.id)), client)
    }
}

pub(crate) struct Held { of: HashMap<IpAddr, Holder>, order: BTreeSet<(usize, Reverse<u64>, IpAddr)> }

impl Held {
    pub(crate) fn of_all(table: &Table, rules: &Rules) -> Self {
        let now = now_ms();
        Self::new(table.taken.iter().filter_map(|(id, place)| {
            Some((place.client()?, InUse { id: *id, old: place.age(now) >= rules.old, lasts: place.age(now) >= rules.lasts, quiet: place.quiet(now) >= Some(rules.lasts) }))
        }))
    }

    fn new(places: impl Iterator<Item = (IpAddr, InUse)>) -> Self {
        let mut of = HashMap::<IpAddr, Holder>::new();
        for (client, place) in places { of.entry(client).or_default().places.push_back(place); }
        for holder in of.values_mut() {
            holder.has = holder.places.len();
            holder.places.make_contiguous().sort_unstable_by_key(|place| place.id);
        }
        let order = of.iter().map(|(client, holder)| holder.order(*client)).collect();
        Self { of, order }
    }

    pub(crate) fn has(&self, client: &IpAddr) -> usize { self.of.get(client).map_or(0, |holder| holder.has) }

    /// How many the client with most has.
    pub(crate) fn most(&self) -> usize { self.order.last().map_or(0, |(has, ..)| *has) }

    pub(crate) fn gets_one(&mut self, client: IpAddr) { self.change(client, |holder| holder.has += 1); }

    pub(crate) fn gives_up(&mut self, client: IpAddr, id: u64) {
        self.change(client, |holder| {
            holder.has = holder.has.saturating_sub(1);
            if let Some(n) = holder.places.iter().position(|place| place.id == id) { holder.places.remove(n); }
        });
    }

    fn change(&mut self, client: IpAddr, change: impl FnOnce(&mut Holder)) {
        let holder = self.of.entry(client).or_default();
        self.order.remove(&holder.order(client));
        change(holder);
        self.order.insert(holder.order(client));
    }

    /// The oldest place of the client that holds most, if that is far more than `rank` and the place is not new, or more
    /// and the place lasts long. Everybody keeps one, unless it is quiet: else a busy site would cut each long download for the next
    /// visitor.
    pub(crate) fn oldest_in_use(&self, rank: usize) -> Option<(u64, Option<IpAddr>)> {
        self.order.iter().rev().take_while(|(has, ..)| *has > rank / AT_A_TIME).find_map(|(has, _, client)| {
            let goes = |place: &&InUse| (*has > rank + FAR_AHEAD && place.old) || (*has > rank + 1 && place.lasts) || place.quiet;
            self.of.get(client)?.places.iter().find(goes).map(|place| (place.id, Some(*client)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rule itself, for each of all places.
    fn all_that_go(places: &[(IpAddr, u64, bool, bool, bool)], has: &HashMap<IpAddr, usize>, rank: usize) -> Vec<(usize, u64)> {
        let goes = places.iter().filter_map(|(client, id, old, lasts, quiet)| {
            let has = has[client];
            ((has > rank + FAR_AHEAD && *old) || (has > rank + 1 && *lasts) || (has > rank / AT_A_TIME && *quiet)).then_some((has, *id))
        });
        goes.collect()
    }

    #[test]
    fn it_finds_whom_the_rule_names_whatever_happened_before() {
        let mut seed = 1_u64;
        let mut any = |below: u64| { seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407); (seed >> 33) % below };
        let (mut found, mut none) = (0, 0);
        for _ in 0..2_000 {
            let clients = 1 + any(9);
            let (last, old, quiet) = (any(60), any(60), 1 + any(12));
            let mut places: Vec<_> = (0..any(60)).map(|id| (IpAddr::from([10, 0, 0, any(clients) as u8]), id, id < old, id < last, any(quiet) == 0)).collect();
            let mut has = HashMap::new();
            for (client, ..) in &places { *has.entry(*client).or_insert(0) += 1; }
            let mut held = Held::new(places.iter().rev().map(|(client, id, old, lasts, quiet)| (*client, InUse { id: *id, old: *old, lasts: *lasts, quiet: *quiet })));
            for _ in 0..80 {
                assert_eq!(held.most(), has.values().copied().max().unwrap_or(0));
                let rank = any(12) as usize;
                let going = all_that_go(&places, &has, rank);
                let one = held.oldest_in_use(rank);
                assert_eq!(one.is_some(), !going.is_empty());
                if let Some((id, Some(owner))) = one {
                    assert!(has[&owner] == going.iter().map(|(has, _)| *has).max().expect("one") && going.contains(&(has[&owner], id)));
                    let of_owner = |other: &&(usize, u64)| places.iter().any(|(client, id, ..)| *id == other.1 && *client == owner);
                    assert_eq!(going.iter().filter(of_owner).map(|(_, id)| *id).min(), Some(id), "its oldest one");
                    places.retain(|(_, other, ..)| *other != id);
                    held.gives_up(owner, id);
                    *has.get_mut(&owner).expect("owner") -= 1;
                    found += 1;
                } else { none += 1; }
                let next = IpAddr::from([10, 0, 0, any(clients + 3) as u8]);
                held.gets_one(next);
                *has.entry(next).or_insert(0) += 1;
                assert_eq!(held.has(&next), has[&next]);
            }
        }
        assert!(found > 10_000 && none > 10_000, "{found} and {none}");
    }
}
