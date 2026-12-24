//! Offence history and NAT escalation window of the shared `BanTable`.

use std::net::IpAddr;

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, HaldirConfig, OffenseRecord};
use haldir_enforce::BanTable;

const NOW: u64 = 1_800_000_000_000;
const WINDOW_MS: u64 = 1_800_000;

fn ip(raw: &str) -> IpAddr {
    raw.parse().expect("test ip")
}

fn ban_session(table: &BanTable, addr: IpAddr, n: u8, age_ms: u64) {
    let actor = ActorKey::Session { ip: addr, fingerprint: [n; 16] };
    let action = EnforcementAction::TarpitIp { actor, ttl_secs: 86_400 };
    table.apply(&EnforcementCommand::new(action, None, 1, NOW - age_ms, 86_400), NOW);
}

fn with_history(networks: &[&str]) -> BanTable {
    let table = BanTable::new(Vec::new());
    table.restore_offenses(networks.iter().map(|net| OffenseRecord {
        network: net.parse().expect("test network"),
        offense_count: 3,
        epoch_until_ms: NOW,
        last_ban_until_ms: NOW,
    }));
    table
}

#[test]
fn only_recently_issued_session_bans_count_towards_an_address_ban() {
    let (old, fresh) = (ip("198.51.100.1"), ip("198.51.100.2"));
    for (addr, age_ms) in [(old, WINDOW_MS), (fresh, WINDOW_MS - 1)] {
        let table = BanTable::new(Vec::new());
        for n in 1..=3 {
            ban_session(&table, addr, n, age_ms);
        }
        let expected = if addr == fresh { 3 } else { 0 };
        assert_eq!(table.active_session_count_for_ip(addr, NOW), 3);
        assert_eq!(table.recent_session_count_for_ip(addr, WINDOW_MS, NOW), expected);
        let net = "198.51.100.0/24".parse().expect("net");
        assert_eq!(table.recent_session_count_for_cidr(net, WINDOW_MS, NOW), expected);
        table.escalate_rehydrated_recent_sessions(3, None, WINDOW_MS, NOW);
        assert_eq!(table.has_active_ip_rule(addr, NOW), addr == fresh, "after a restart");
    }
}

#[test]
fn every_kind_of_unban_clears_the_history_it_covers() {
    let cfg = HaldirConfig::default();
    let mut v6 = HaldirConfig::default();
    v6.enforce.ipv6_prefix_ban_len = Some(64);
    let table = with_history(&["198.51.100.1/32", "198.51.100.2/32", "203.0.113.1/32", "2001:db8:0:1::/64"]);

    table.unban_ip_at(ip("::ffff:198.51.100.1"), NOW);
    assert_eq!(table.offense_count(ip("198.51.100.1"), NOW, &cfg), 0);
    assert_eq!(table.offense_count(ip("198.51.100.2"), NOW, &cfg), 3);

    table.unban_cidr_at("198.51.100.0/24".parse().expect("net"), NOW);
    assert_eq!(table.offense_count(ip("198.51.100.2"), NOW, &cfg), 0);
    assert_eq!(table.offense_count(ip("203.0.113.1"), NOW, &cfg), 3);

    assert_eq!(table.offense_count(ip("2001:db8:0:1::5"), NOW, &v6), 3);
    table.unban_ip_at(ip("2001:db8:0:1::9"), NOW);
    assert_eq!(table.offense_count(ip("2001:db8:0:1::5"), NOW, &v6), 0);
}
