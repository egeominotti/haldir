//! A part of the memory that all clients share, and that a few of them cannot have for themselves.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use haldir_core::{canonical_ip, ipv6_prefix_cidr_for_ip};

use crate::buffers::for_requests;

/// If the memory of the service has no limit, and if that is very low.
const WITHOUT_LIMIT: u64 = 64 * 1024 * 1024;
const AT_LEAST: u64 = 8 * 1024 * 1024;
/// One client may have this part of the room, and once half of it is taken, only that one.
const AT_MOST: usize = 4;
const IF_FULL: usize = 64;

#[derive(Clone)]
pub(crate) struct Room(Arc<Inner>);

struct Inner { most: usize, used: Mutex<Used> }

#[derive(Default)]
struct Used { all: usize, by_client: HashMap<IpAddr, usize> }

/// A part of the room, until this is dropped.
pub(crate) struct Share { room: Room, client: IpAddr, size: usize }

impl Drop for Share {
    fn drop(&mut self) {
        let mut used = self.room.lock();
        used.all -= self.size;
        let left = used.by_client.get(&self.client).map_or(0, |mine| mine - self.size);
        if left == 0 { used.by_client.remove(&self.client); } else { used.by_client.insert(self.client, left); }
    }
}

impl Room {
    /// An eighth of what the requests may use.
    pub(crate) fn within(memory_limit: Option<u64>) -> Self {
        let most = memory_limit.map_or(WITHOUT_LIMIT, |limit| (for_requests(limit) / 8).clamp(AT_LEAST, WITHOUT_LIMIT));
        Self::of(usize::try_from(most).unwrap_or(usize::MAX))
    }

    /// Twice as much, for receive windows.
    pub(crate) fn for_windows(memory_limit: Option<u64>) -> Self {
        let most = memory_limit.map_or(WITHOUT_LIMIT, |limit| (for_requests(limit) / 4).clamp(AT_LEAST, WITHOUT_LIMIT));
        Self::of(usize::try_from(most).unwrap_or(usize::MAX))
    }

    pub(crate) fn of(most: usize) -> Self { Self(Arc::new(Inner { most, used: Mutex::default() })) }

    fn lock(&self) -> MutexGuard<'_, Used> { self.0.used.lock().unwrap_or_else(PoisonError::into_inner) }

    pub(crate) fn share(&self, client: IpAddr, size: usize) -> Option<Share> {
        let (mut used, most) = (self.lock(), self.0.most);
        let mine = used.by_client.get(&client).copied().unwrap_or(0);
        let all = used.all.saturating_add(size);
        let share = if all > most / 2 { most / IF_FULL } else { most / AT_MOST };
        // Whoever has nothing gets one if there is room at all, and if nobody has anything, also one that is too large.
        if used.all > 0 && (all > most || mine > 0 && mine.saturating_add(size) > share) { return None; }
        used.all = all;
        used.by_client.insert(client, mine + size);
        Some(Share { room: self.clone(), client, size })
    }

    /// How much is taken, and by how many clients.
    #[cfg(test)]
    pub(crate) fn used(&self) -> (usize, usize) {
        let used = self.lock();
        (used.all, used.by_client.len())
    }
}

/// An address of IPv4, or the /64 of one of IPv6: anybody has all of those.
pub(crate) fn network(ip: IpAddr) -> IpAddr {
    let ip = canonical_ip(ip);
    ipv6_prefix_cidr_for_ip(ip, Some(64)).map_or(ip, |net| net.network())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: usize = 100;

    #[test]
    fn nobody_has_all_of_the_room() {
        let room = Room::of(64 * SIZE);
        let share = |n: u8| room.share(IpAddr::from([192, 0, 2, n]), SIZE);
        let greedy: Vec<_> = (0..20).filter_map(|_| share(1)).collect();
        let more: Vec<_> = (0..20).filter_map(|_| share(2)).collect();
        assert_eq!((greedy.len(), more.len()), (64 / AT_MOST, 64 / AT_MOST));
        let others: Vec<_> = (3..80).flat_map(|n| [share(n), share(n)]).collect();
        assert_eq!(others.iter().map(|share| u8::from(share.is_some())).collect::<Vec<_>>()[..64], [1, 0].repeat(32), "one for each");
        assert_eq!((others.iter().flatten().count(), room.used()), (32, (64 * SIZE, 34)));
        drop((greedy, more, others));
        assert_eq!(room.used(), (0, 0));
        assert!(share(1).is_some() && Room::of(1).share(IpAddr::from([192, 0, 2, 1]), SIZE).is_some(), "nobody else has anything");
    }

    #[test]
    fn a_network_of_ipv6_is_one_client() {
        let of = |ip: &str| network(ip.parse().expect("address"));
        assert_eq!(of("2001:db8:1:2::3"), of("2001:db8:1:2:4:5:6:7"));
        assert_ne!(of("2001:db8:1:2::3"), of("2001:db8:1:3::3"));
        assert_eq!(of("::ffff:192.0.2.1"), of("192.0.2.1"));
    }
}
