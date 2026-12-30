//! How many of the events of one client that change nothing go to the database. In shadow mode, and at a decoy
//! without a packet filter, an attacker is not stopped: thousands of rows per second from a single address filled
//! the disk. The log still gets every event.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use haldir_core::{ActorKey, CanaryId, EnforcementAction, canonical_ip};
use haldir_storage::TripToSave;
use ipnet::{IpNet, Ipv6Net};

use crate::BanTable;

const MAX_CLIENTS: usize = 4096;
/// A client may do this much at once, and all of it is saved.
const AT_ONCE: u64 = 256;
/// Afterwards one event in this time, about 7 MB a day.
const EVERY_MS: u64 = 10_000;

/// A reader has three keys, and the copy of the database that a node plants holds three more.
const MAX_GIVEN: usize = 6;

#[derive(Debug, Default)]
struct Share {
    /// When all that was saved so far would have been saved at the slow pace.
    until_ms: u64,
    /// Keys that this client was given in events that were saved.
    given: Vec<CanaryId>,
}

#[derive(Debug, Default)]
pub(crate) struct EventShares(Mutex<HashMap<IpAddr, Share>>);

impl EventShares {
    /// Takes one event out of the share of this client. False if there is none left, unless the event gives out a
    /// key for the first time: who has a key has to be known when somebody uses it. There are few of them.
    pub(crate) fn take(&self, ip: IpAddr, now_ms: u64, given_keys: &[CanaryId]) -> bool {
        let client = network(ip);
        let mut shares = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if shares.len() >= MAX_CLIENTS && !shares.contains_key(&client) {
            shares.retain(|_, share| share.until_ms > now_ms);
            if shares.len() >= MAX_CLIENTS && let Some(&other) = shares.keys().next() {
                shares.remove(&other);
            }
        }
        let share = shares.entry(client).or_default();
        // A date beyond the whole share comes from a clock that was ahead.
        let from = if share.until_ms > now_ms.saturating_add(AT_ONCE * EVERY_MS) { now_ms } else { now_ms.max(share.until_ms) };
        let next = from.saturating_add(EVERY_MS);
        let fits = next.saturating_sub(now_ms) <= AT_ONCE * EVERY_MS;
        if fits { share.until_ms = next; }
        let mut is_new = false;
        for id in given_keys {
            if share.given.len() < MAX_GIVEN && !share.given.contains(id) {
                share.given.push(*id);
                is_new = true;
            }
        }
        fits || is_new
    }
}

/// One network of IPv6 has more addresses than fit into any memory.
fn network(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V6(v6) => Ipv6Net::new(v6, 64).map_or(IpAddr::V6(v6), |net| IpNet::V6(net).network()),
        v4 => v4,
    }
}

/// The client whose event `trip` is, if it only adds rows: no offence, no revoked credential, and no ban but
/// those that a later unban keeps out.
pub(crate) fn mere_event_of(bans: &BanTable, trip: &TripToSave) -> Option<IpAddr> {
    let mut acts = trip.cmds.iter().filter(|cmd| !matches!(cmd.action, EnforcementAction::AuditOnly { .. })).peekable();
    let changes = if acts.peek().is_some() { !acts.all(|cmd| bans.is_lifted(cmd)) } else { trip.offense.is_some() };
    if changes { return None; }
    match &trip.trip.actor {
        ActorKey::Workload { .. } => None,
        actor => actor.ip(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000_000;

    fn ip(text: &str) -> IpAddr { text.parse().expect("address") }

    #[test]
    fn a_client_that_goes_on_is_saved_now_and_then_and_takes_nothing_from_others() {
        let shares = EventShares::default();
        let a = ip("198.51.100.1");
        assert_eq!((0..1_000).filter(|_| shares.take(a, NOW, &[])).count(), 256);
        assert!(shares.take(ip("198.51.100.2"), NOW, &[]), "another address has its own share");
        assert_eq!((1..=36_000).filter(|i| shares.take(a, NOW + i * 100, &[])).count(), 360, "an hour of ten per second");
        let later = NOW + 3_600_000 + AT_ONCE * EVERY_MS;
        assert_eq!((0..1_000).filter(|_| shares.take(a, later, &[])).count(), 256, "a full share after a long silence");
    }

    #[test]
    fn a_network_of_ipv6_is_one_client_and_a_clock_set_back_silences_nobody() {
        let shares = EventShares::default();
        assert_eq!((0..1_000u32).filter(|i| shares.take(ip(&format!("2001:db8:1:1::{i:x}")), NOW, &[])).count(), 256);
        assert!(shares.take(ip("2001:db8:1:2::1"), NOW, &[]));
        assert_eq!((0..1_000).filter(|_| shares.take(ip("::ffff:198.51.100.1"), NOW, &[])).count(), 256);
        assert!(!shares.take(ip("198.51.100.1"), NOW, &[]));
        assert!(shares.take(ip("198.51.100.1"), NOW - 86_400_000, &[]));
    }

    #[test]
    fn a_key_that_a_client_is_given_for_the_first_time_is_always_saved() {
        let shares = EventShares::default();
        let (a, key) = (ip("198.51.100.1"), |n: u8| CanaryId([n; 8]));
        assert!(shares.take(a, NOW, &[key(1)]));
        while shares.take(a, NOW, &[]) {}
        assert!(!shares.take(a, NOW, &[key(1)]), "this one is saved already");
        assert!(shares.take(a, NOW, &[key(1), key(2)]));
        assert!(!shares.take(a, NOW, &[key(2), key(1)]));
        // Nobody fills the database with keys.
        assert_eq!((3..=255).filter(|n| shares.take(a, NOW, &[key(*n)])).count(), MAX_GIVEN - 2);
        assert!(!shares.take(a, NOW, &[]), "it does not buy other events");
    }

    #[test]
    fn the_memory_is_bounded() {
        let shares = EventShares::default();
        for n in 0..10_000u32 { shares.take(IpAddr::V4(n.into()), NOW, &[]); }
        assert_eq!(shares.0.lock().expect("lock").len(), MAX_CLIENTS);
    }
}
