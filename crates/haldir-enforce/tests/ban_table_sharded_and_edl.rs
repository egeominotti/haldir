use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::thread;

use haldir_core::{
    ActorKey, EdlQuery, EdlVerdictFilter, EnforcementAction, EnforcementCommand, render_edl_feed,
};
use haldir_enforce::{BanTable, BanVerdict};
use ipnet::IpNet;

#[test]
fn ban_table_exposes_16_shards_by_default_and_1_for_tiny_caps() {
    let default_table = BanTable::new(Vec::new());
    assert_eq!(default_table.shard_count(), 16);

    let tiny_table = BanTable::with_max_entries(Vec::new(), 3);
    assert_eq!(tiny_table.shard_count(), 1);
}

#[test]
fn list_edl_entries_exports_active_ip_and_cidr_rules_only_and_is_nat_safe() {
    let allow: IpNet = "198.51.100.5/32".parse().expect("allow");
    let table = BanTable::new(vec![allow]);
    let now_ms = 10_000;

    let drop_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let tarpit_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11));
    let expired_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12));
    let nat_session_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 13));
    let drop_cidr: IpNet = "192.0.2.0/24".parse().expect("cidr");
    let tarpit_cidr: IpNet = "2001:db8:cafe::/64".parse().expect("cidr");

    table.apply_batch(
        &[
            EnforcementCommand::new(EnforcementAction::DropIp { ip: drop_ip, ttl_secs: 60 }, None, 1, now_ms, 60),
            EnforcementCommand::new(
                EnforcementAction::TarpitIp { actor: ActorKey::Ip(tarpit_ip), ttl_secs: 60 },
                None, 1, now_ms, 60,
            ),
            EnforcementCommand::new(EnforcementAction::DropIp { ip: expired_ip, ttl_secs: 5 }, None, 1, 1_000, 5),
            EnforcementCommand::new(
                EnforcementAction::TarpitIp {
                    actor: ActorKey::Session { ip: nat_session_ip, fingerprint: [0x55; 16] },
                    ttl_secs: 60,
                },
                None, 1, now_ms, 60,
            ),
            EnforcementCommand::new(EnforcementAction::DropCidr { cidr: drop_cidr, ttl_secs: 60 }, None, 1, now_ms, 60),
            EnforcementCommand::new(EnforcementAction::TarpitCidr { cidr: tarpit_cidr, ttl_secs: 60 }, None, 1, now_ms, 60),
        ],
        now_ms,
    );

    let (allowlist, entries) = table.list_edl_entries(now_ms);
    let (drop_only_body, _, drop_count) = render_edl_feed(&entries, &allowlist, EdlQuery::default());
    assert_eq!(drop_count, 2);
    assert_eq!(drop_only_body, "192.0.2.0/24\n203.0.113.10\n");

    let (all_body, _, all_count) = render_edl_feed(
        &entries,
        &allowlist,
        EdlQuery { verdict: EdlVerdictFilter::All, ..EdlQuery::default() },
    );
    assert_eq!(all_count, 4);
    assert!(all_body.contains("203.0.113.11\n"));
    assert!(all_body.contains("2001:db8:cafe::/64\n"));
    // NAT-isolated session ban and expired ban must NEVER leak into L3/L4 EDL feed!
    assert!(!all_body.contains("203.0.113.12"));
    assert!(!all_body.contains("203.0.113.13"));
}

#[test]
fn sharded_ban_table_handles_16_thread_concurrent_ban_storm_and_unban() {
    let allow_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let table = Arc::new(BanTable::new(vec![IpNet::from(allow_ip)]));
    let now_ms = 50_000;

    let mut writers = Vec::new();
    for t in 0u8..16 {
        let tbl = Arc::clone(&table);
        writers.push(thread::spawn(move || {
            for host in 1u8..=200 {
                let ip = IpAddr::V4(Ipv4Addr::new(100, 64, t, host));
                let cmd = EnforcementCommand::new(
                    EnforcementAction::DropIp { ip, ttl_secs: 300 },
                    None,
                    1,
                    now_ms,
                    300,
                );
                tbl.apply(&cmd, now_ms);
            }
            // Attempt to ban allowlisted IP concurrently (must never take effect)
            let allow_cmd = EnforcementCommand::new(
                EnforcementAction::DropIp { ip: allow_ip, ttl_secs: 300 },
                None,
                1,
                now_ms,
                300,
            );
            tbl.apply(&allow_cmd, now_ms);
        }));
    }

    let mut readers = Vec::new();
    for _ in 0..4 {
        let tbl = Arc::clone(&table);
        readers.push(thread::spawn(move || {
            for _ in 0..2_000 {
                assert_eq!(tbl.check(&ActorKey::Ip(allow_ip), None, now_ms), BanVerdict::Allow);
            }
        }));
    }

    for h in writers { h.join().expect("writer"); }
    for h in readers { h.join().expect("reader"); }

    assert_eq!(table.check(&ActorKey::Ip(allow_ip), None, now_ms), BanVerdict::Allow);
    for t in 0u8..16 {
        for host in [1u8, 100, 200] {
            let ip = IpAddr::V4(Ipv4Addr::new(100, 64, t, host));
            assert_eq!(table.check(&ActorKey::Ip(ip), None, now_ms), BanVerdict::Drop);
        }
    }

    // Unban via IPv4-mapped IPv6 removes the exact same sharded IPv4 entry
    let victim = IpAddr::V4(Ipv4Addr::new(100, 64, 7, 42));
    let mapped = IpAddr::V6(Ipv4Addr::new(100, 64, 7, 42).to_ipv6_mapped());
    assert_eq!(table.unban_ip_at(mapped, now_ms + 1_000), 1);
    assert_eq!(table.check(&ActorKey::Ip(victim), None, now_ms + 1_000), BanVerdict::Allow);
    assert_eq!(table.list_active(now_ms + 1_000).len(), 16 * 200 - 1);
}
