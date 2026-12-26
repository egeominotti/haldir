//! What [`BanTable::apply`] reports decides whether a ban that came from a peer is also saved.

use std::net::IpAddr;

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand};
use haldir_enforce::ApplyOutcome::{Applied, LiftedByUnban, Unchanged};
use haldir_enforce::BanTable;

const T0: u64 = 1_800_000_000_000;

fn ip(raw: &str) -> IpAddr {
    raw.parse().expect("ip")
}

fn cmd(action: EnforcementAction, created_at_ms: u64) -> EnforcementCommand {
    EnforcementCommand::new(action, None, 1, created_at_ms, 600)
}

fn drop_ip(raw: &str) -> EnforcementAction {
    EnforcementAction::DropIp { ip: ip(raw), ttl_secs: 600 }
}

fn tarpit(actor: ActorKey) -> EnforcementAction {
    EnforcementAction::TarpitIp { actor, ttl_secs: 600 }
}

#[test]
fn only_a_ban_that_changed_the_table_counts_as_applied() {
    let table = BanTable::new(vec!["10.0.0.0/8".parse().expect("cidr")]);
    let apply = |action, created| table.apply(&cmd(action, created), T0 + 10);
    assert_eq!(apply(drop_ip("198.51.100.1"), T0), Applied);
    assert_eq!(apply(drop_ip("198.51.100.1"), T0), Unchanged, "the same ban again");
    assert_eq!(apply(tarpit(ActorKey::Ip(ip("198.51.100.1"))), T0 - 5), Unchanged, "older than the rule held");
    assert_eq!(apply(tarpit(ActorKey::Ip(ip("198.51.100.1"))), T0 + 5), Applied, "a newer verdict");
    assert_eq!(apply(drop_ip("198.51.100.2"), T0 - 600_000), Unchanged, "expired");
    assert_eq!(apply(drop_ip("10.1.2.3"), T0), Unchanged, "allowlisted");
    assert_eq!(apply(EnforcementAction::AuditOnly { reason: "x".to_owned() }, T0), Unchanged);
}

#[test]
fn a_ban_created_before_the_unban_is_reported_as_lifted_however_it_is_written() {
    let table = BanTable::new(Vec::new());
    table.unban_ip_at(ip("198.51.100.1"), T0);
    table.unban_cidr_at("203.0.113.0/24".parse().expect("cidr"), T0);
    let session = ActorKey::Session { ip: ip("198.51.100.1"), fingerprint: [7; 16] };
    let net = |raw: &str| raw.parse().expect("cidr");
    let actions = [
        drop_ip("198.51.100.1"),
        drop_ip("::ffff:198.51.100.1"),
        tarpit(ActorKey::Ip(ip("198.51.100.1"))),
        tarpit(session),
        EnforcementAction::DropCidr { cidr: net("203.0.113.0/24"), ttl_secs: 600 },
        EnforcementAction::TarpitCidr { cidr: net("203.0.113.9/24"), ttl_secs: 600 },
        EnforcementAction::DropCidr { cidr: net("::ffff:203.0.113.0/120"), ttl_secs: 600 },
    ];
    for action in actions {
        assert_eq!(table.apply(&cmd(action.clone(), T0), T0 + 10), LiftedByUnban, "{action:?}");
        assert_eq!(table.apply(&cmd(action.clone(), T0 + 1), T0 + 10), Applied, "{action:?}");
        table.unban_ip_at(ip("198.51.100.1"), T0);
        table.unban_cidr_at(net("203.0.113.0/24"), T0);
    }
    assert!(table.list_active(T0 + 10).is_empty());
}

/// Every few hundred commands the table also drops expired rules, which changes it. That says
/// nothing about the command that happened to trigger it.
#[test]
fn clearing_expired_rules_is_not_mistaken_for_applying_the_ban() {
    let table = BanTable::new(Vec::new());
    table.apply(&cmd(drop_ip("198.51.100.2"), T0), T0);
    table.unban_ip_at(ip("198.51.100.1"), T0 + 700_000);
    for n in 0..600 {
        let outcome = table.apply(&cmd(drop_ip("198.51.100.1"), T0 + 650_000), T0 + 700_001);
        assert_eq!(outcome, LiftedByUnban, "command {n}");
    }
}
