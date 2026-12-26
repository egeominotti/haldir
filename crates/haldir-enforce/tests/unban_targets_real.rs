//! An address and its /32 or /128 are one unban target, in the shared `BanTable` and on disk.

use std::net::IpAddr;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_storage::SqliteStore;
use ipnet::IpNet;

const NOW: u64 = 1_800_000_000_000;

fn ip(raw: &str) -> IpAddr {
    raw.parse().expect("test ip")
}

fn net(raw: &str) -> IpNet {
    raw.parse().expect("test network")
}

fn cmd(action: EnforcementAction, created_at_ms: u64) -> EnforcementCommand {
    EnforcementCommand::new(action, None, created_at_ms, created_at_ms, 3_600)
}

/// The same address banned in each way a host can be named.
fn host_bans(addr: IpAddr, created_at_ms: u64) -> Vec<EnforcementCommand> {
    let actor = ActorKey::Session { ip: addr, fingerprint: [1; 16] };
    vec![
        cmd(EnforcementAction::DropIp { ip: addr, ttl_secs: 3_600 }, created_at_ms),
        cmd(EnforcementAction::TarpitIp { actor, ttl_secs: 3_600 }, created_at_ms),
        cmd(EnforcementAction::DropCidr { cidr: IpNet::from(addr), ttl_secs: 3_600 }, created_at_ms),
    ]
}

#[test]
fn a_host_is_lifted_whichever_way_it_is_named_and_stays_lifted() {
    for (addr, by_prefix) in [
        ("198.51.100.7", None),
        ("::ffff:198.51.100.7", None),
        ("198.51.100.7", Some("198.51.100.7/32")),
        ("198.51.100.7", Some("::ffff:198.51.100.7/128")),
        ("2001:db8::5", None),
        ("2001:db8::5", Some("2001:db8::5/128")),
    ] {
        let table = BanTable::new(Vec::new());
        table.apply_batch(&host_bans(ip(addr), NOW), NOW);
        let removed = match by_prefix {
            Some(prefix) => table.unban_cidr_at(net(prefix), NOW + 10),
            None => table.unban_ip_at(ip(addr), NOW + 10),
        };
        assert_eq!(removed, 3, "{addr} by {by_prefix:?}");
        // The outbox may still deliver what it had claimed before the unban.
        table.apply_batch(&host_bans(ip(addr), NOW + 10), NOW + 20);
        assert_eq!(table.list_active(NOW + 20), Vec::new(), "{addr} by {by_prefix:?} came back");
        table.apply_batch(&host_bans(ip(addr), NOW + 11), NOW + 20);
        assert_eq!(table.list_active(NOW + 20).len(), 3, "a later ban must apply");
    }
}

#[test]
fn a_wider_network_ban_is_reported_and_not_lifted() {
    let table = BanTable::new(vec![net("198.51.100.200/32")]);
    for cidr in ["198.51.100.0/24", "198.51.0.0/16", "198.51.100.8/31", "203.0.113.0/24"] {
        table.apply(&cmd(EnforcementAction::DropCidr { cidr: net(cidr), ttl_secs: 3_600 }, NOW), NOW);
    }
    table.apply_batch(&host_bans(ip("198.51.100.9"), NOW)[..2], NOW);
    assert_eq!(table.unban_ip_at(ip("198.51.100.7"), NOW), 0);

    let host = table.remaining_bans(net("198.51.100.7/32"), NOW);
    assert_eq!(host.covering, [net("198.51.100.0/24"), net("198.51.0.0/16")]);
    assert_eq!(host.inside, 0);
    let mapped = table.remaining_bans(net("::ffff:198.51.100.7/128"), NOW);
    assert_eq!(mapped, host);
    let network = table.remaining_bans(net("198.51.100.0/25"), NOW);
    assert_eq!(network.covering, host.covering);
    assert_eq!(network.inside, 3, "one address, one session and one smaller network");

    assert!(table.remaining_bans(net("198.51.100.200/32"), NOW).covering.is_empty(), "allowlisted: never blocked");
    assert!(table.remaining_bans(net("198.51.100.7/32"), NOW + 3_600_000).covering.is_empty(), "expired");
    assert_eq!(table.check(&ActorKey::Ip(ip("198.51.100.7")), None, NOW), BanVerdict::Drop);
}

#[test]
fn saved_bans_of_a_host_go_whichever_way_it_is_named() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    let addr = ip("198.51.100.7");
    let action = EnforcementAction::DropIp { ip: addr, ttl_secs: 3_600 };
    for (round, prefix) in [None, Some("198.51.100.7/32"), Some("::ffff:198.51.100.7/128")].into_iter().enumerate() {
        let at = NOW + u64::try_from(round).expect("round");
        let trip = CanaryTripRecord {
            timestamp_ms: at,
            actor: ActorKey::Ip(addr),
            canary_id: CanaryId([1; 8]),
            kind: CanaryKind::Route,
            token_hash: [1; 32],
            source: "path".to_owned(),
            action: action.clone(),
            shadow_mode: false,
        };
        let audit = AuditRecord {
            timestamp_ms: at,
            actor: ActorKey::Ip(addr),
            actor_class: ActorClass::Scanner,
            containment: ContainmentState::Blocked,
            offense_count: 1,
            canary_id: None,
            canary_kind: None,
            action: Some(action.clone()),
            decision: "deny_blocked".to_owned(),
            shadow_mode: false,
            reason: "route_canary".to_owned(),
        };
        let mut cmds = host_bans(addr, at);
        cmds.push(cmd(EnforcementAction::DropCidr { cidr: net("198.51.100.0/24"), ttl_secs: 3_600 }, at));
        store.record_trip_and_enqueue_atomic(&trip, &cmds, &audit).expect("save");
        let removed = match prefix {
            Some(prefix) => store.unban_cidr(net(prefix)),
            None => store.unban_ip(addr),
        };
        assert_eq!(removed.expect("unban"), 3, "{prefix:?}");
        let left = store.list_active_enforcements(at, 10).expect("list");
        assert_eq!(left.len(), round + 1, "only the network bans stay: {left:?}");
    }
    store.close().expect("close");
}
