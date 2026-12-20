use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use haldir_core::{ActorKey, CanaryId, EnforcementAction, EnforcementCommand};
use ipnet::IpNet;

use super::{BanTable, prune_expired};

#[test]
fn test_cow_clones_only_mutated_map_and_skips_noop_prune() {
    let table = BanTable::new(Vec::new());
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let sess = ActorKey::Session {
        ip,
        fingerprint: [1u8; 16],
    };
    let cred = EnforcementCommand::new(
        EnforcementAction::RevokeCredential {
            canary_id: CanaryId([2u8; 8]),
            token_hash: [3u8; 32],
        },
        None,
        1,
        1_000,
        60,
    );
    table.apply(&cred, 1_000);
    let sess_cmd = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: sess,
            ttl_secs: 60,
        },
        None,
        1,
        1_000,
        60,
    );
    table.apply(&sess_cmd, 1_000);
    let before = table.state.load_full();
    let drop_ip = EnforcementCommand::new(
        EnforcementAction::DropIp { ip, ttl_secs: 10 },
        None,
        1,
        1_000,
        10,
    );
    table.apply(&drop_ip, 1_000);
    let after = table.state.load_full();
    assert!(!Arc::ptr_eq(&before.ip_rules, &after.ip_rules));
    assert!(Arc::ptr_eq(&before.session_rules, &after.session_rules));
    assert!(Arc::ptr_eq(&before.workload_rules, &after.workload_rules));
    assert!(Arc::ptr_eq(
        &before.revoked_credentials,
        &after.revoked_credentials
    ));
    assert!(Arc::ptr_eq(&before.allowlist, &after.allowlist));

    let mut no_exp = (*after).clone();
    assert!(!prune_expired(&mut no_exp, 5_000));
    assert!(Arc::ptr_eq(&after.ip_rules, &no_exp.ip_rules));
    let mut with_exp = (*after).clone();
    assert!(prune_expired(&mut with_exp, 11_000));
    assert!(!Arc::ptr_eq(&after.ip_rules, &with_exp.ip_rules));
    assert!(Arc::ptr_eq(&after.session_rules, &with_exp.session_rules));
    assert!(Arc::ptr_eq(
        &after.revoked_credentials,
        &with_exp.revoked_credentials
    ));

    // Hot-reloading allowlist replaces only `allowlist` and keeps all rule maps O(1) shared.
    let cidr: IpNet = "198.51.100.10/32".parse().expect("valid cidr");
    table.replace_allowlist(vec![cidr]);
    let reloaded = table.state.load_full();
    assert!(!Arc::ptr_eq(&after.allowlist, &reloaded.allowlist));
    assert!(Arc::ptr_eq(&after.ip_rules, &reloaded.ip_rules));
    assert!(Arc::ptr_eq(&after.session_rules, &reloaded.session_rules));
    assert!(Arc::ptr_eq(&after.workload_rules, &reloaded.workload_rules));
    assert!(Arc::ptr_eq(
        &after.revoked_credentials,
        &reloaded.revoked_credentials
    ));

    // Empty apply_batch is a zero-publish no-op; multi-IP batch clones only `ip_rules` once.
    table.apply_batch(&[], 1_000);
    assert!(Arc::ptr_eq(&reloaded, &table.state.load_full()));
    let batch: Vec<EnforcementCommand> = (20u8..50)
        .map(|octet| {
            EnforcementCommand::new(
                EnforcementAction::DropIp {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)),
                    ttl_secs: 60,
                },
                None,
                1,
                1_000,
                60,
            )
        })
        .collect();
    table.apply_batch(&batch, 1_000);
    let batched = table.state.load_full();
    assert!(!Arc::ptr_eq(&reloaded.ip_rules, &batched.ip_rules));
    assert!(Arc::ptr_eq(&reloaded.session_rules, &batched.session_rules));
    assert!(Arc::ptr_eq(&reloaded.workload_rules, &batched.workload_rules));
    assert!(Arc::ptr_eq(
        &reloaded.revoked_credentials,
        &batched.revoked_credentials
    ));
    assert!(Arc::ptr_eq(&reloaded.allowlist, &batched.allowlist));
}
