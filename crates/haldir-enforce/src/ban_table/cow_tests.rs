use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use haldir_core::{ActorKey, CanaryId, EnforcementAction, EnforcementCommand};
use ipnet::IpNet;

use super::{BanTable, BanVerdict, prune_expired_shard};

#[test]
fn test_cow_clones_only_mutated_shard_map_and_skips_noop_prune() {
    let table = BanTable::new(Vec::new());
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let other_shard_ip = (11u8..=254)
        .map(|o| IpAddr::V4(Ipv4Addr::new(198, 51, 100, o)))
        .find(|cand| table.shard_idx(*cand) != table.shard_idx(ip))
        .expect("distinct shard ip");
    let sess = ActorKey::Session { ip, fingerprint: [1u8; 16] };
    let cred = EnforcementCommand::new(
        EnforcementAction::RevokeCredential {
            canary_id: CanaryId([2u8; 8]),
            token_hash: [3u8; 32],
        },
        None, 1, 1_000, 60,
    );
    table.apply(&cred, 1_000);
    let sess_cmd = EnforcementCommand::new(
        EnforcementAction::TarpitIp { actor: sess, ttl_secs: 60 },
        None, 1, 1_000, 60,
    );
    table.apply(&sess_cmd, 1_000);

    let before_global = table.global.load_full();
    let before_shard = table.shard_for(ip).state.load_full();
    let before_other = table.shard_for(other_shard_ip).state.load_full();

    let drop_ip = EnforcementCommand::new(
        EnforcementAction::DropIp { ip, ttl_secs: 10 },
        None, 1, 1_000, 10,
    );
    table.apply(&drop_ip, 1_000);

    let after_global = table.global.load_full();
    let after_shard = table.shard_for(ip).state.load_full();
    let after_other = table.shard_for(other_shard_ip).state.load_full();

    // Mutating `ip` clones ONLY `ip_rules` in its own shard; global and sibling shards stay untouched.
    assert!(Arc::ptr_eq(&before_global, &after_global));
    assert!(Arc::ptr_eq(&before_other, &after_other));
    assert!(!Arc::ptr_eq(&before_shard.ip_rules, &after_shard.ip_rules));
    assert!(Arc::ptr_eq(&before_shard.session_rules, &after_shard.session_rules));

    let mut no_exp = (*after_shard).clone();
    assert!(!prune_expired_shard(&mut no_exp, 5_000));
    assert!(Arc::ptr_eq(&after_shard.ip_rules, &no_exp.ip_rules));
    let mut with_exp = (*after_shard).clone();
    assert!(prune_expired_shard(&mut with_exp, 11_000));
    assert!(!Arc::ptr_eq(&after_shard.ip_rules, &with_exp.ip_rules));
    assert!(Arc::ptr_eq(&after_shard.session_rules, &with_exp.session_rules));

    // Hot-reloading allowlist replaces only `allowlist` and keeps all shards & global rule maps O(1) shared.
    let cidr: IpNet = "198.51.100.10/32".parse().expect("valid cidr");
    table.replace_allowlist(vec![cidr]);
    let reloaded_global = table.global.load_full();
    assert!(!Arc::ptr_eq(&after_global.allowlist, &reloaded_global.allowlist));
    assert!(Arc::ptr_eq(&after_global.workload_rules, &reloaded_global.workload_rules));
    assert!(Arc::ptr_eq(&after_global.revoked_credentials, &reloaded_global.revoked_credentials));
    assert!(Arc::ptr_eq(&after_shard, &table.shard_for(ip).state.load_full()));

    // Empty apply_batch is a zero-publish no-op; multi-IP batch leaves global snapshot untouched.
    table.apply_batch(&[], 1_000);
    assert!(Arc::ptr_eq(&reloaded_global, &table.global.load_full()));
    let batch: Vec<EnforcementCommand> = (20u8..50)
        .map(|octet| {
            EnforcementCommand::new(
                EnforcementAction::DropIp {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)),
                    ttl_secs: 60,
                },
                None, 1, 1_000, 60,
            )
        })
        .collect();
    table.apply_batch(&batch, 1_000);
    assert!(Arc::ptr_eq(&reloaded_global, &table.global.load_full()));
}

fn revoke_cmd(hash: [u8; 32], ts: u64, ttl: u64) -> EnforcementCommand {
    EnforcementCommand::new(
        EnforcementAction::RevokeCredential {
            canary_id: CanaryId([hash[0]; 8]),
            token_hash: hash,
        },
        None, 1, ts, ttl,
    )
}

#[test]
fn test_unban_tombstone_blocks_stale_resurrection_and_allows_newer_ban() {
    let table = BanTable::with_max_entries(Vec::new(), 2);
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 70));
    let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 70).to_ipv6_mapped());
    let sess = ActorKey::Session { ip, fingerprint: [0xAB; 16] };

    let initial = [
        EnforcementCommand::new(EnforcementAction::DropIp { ip, ttl_secs: 60 }, None, 1, 1_000, 60),
        EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: sess.clone(), ttl_secs: 60 },
            None, 1, 1_000, 60,
        ),
    ];
    table.apply_batch(&initial, 1_000);
    assert_eq!(table.unban_ip_at(ip, 2_000), 2);
    assert_eq!(table.check(&ActorKey::Ip(ip), None, 2_000), BanVerdict::Allow);
    assert_eq!(table.check(&sess, None, 2_000), BanVerdict::Allow);

    for (ts, action) in [
        (1_500, EnforcementAction::DropIp { ip, ttl_secs: 60 }),
        (2_000, EnforcementAction::DropIp { ip: mapped, ttl_secs: 60 }),
        (2_000, EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip), ttl_secs: 60 }),
        (1_999, EnforcementAction::TarpitIp { actor: sess.clone(), ttl_secs: 60 }),
    ] {
        table.apply(&EnforcementCommand::new(action, None, 2, ts, 60), 2_500);
        assert_eq!(table.check(&ActorKey::Ip(ip), None, 2_500), BanVerdict::Allow);
        assert_eq!(table.check(&sess, None, 2_500), BanVerdict::Allow);
    }

    let fresh_drop = EnforcementCommand::new(
        EnforcementAction::DropIp { ip, ttl_secs: 60 }, None, 3, 2_001, 60,
    );
    table.apply(&fresh_drop, 2_500);
    assert_eq!(table.check(&ActorKey::Ip(ip), None, 2_500), BanVerdict::Drop);

    let fresh_sess = EnforcementCommand::new(
        EnforcementAction::TarpitIp { actor: sess.clone(), ttl_secs: 60 }, None, 4, 2_002, 60,
    );
    table.apply(&fresh_sess, 2_500);
    assert_eq!(table.check(&sess, None, 2_500), BanVerdict::Tarpit);

    let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 71));
    let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 72));
    table.unban_ip_at(ip2, 3_000);
    table.unban_ip_at(ip3, 4_000);
    let snap = table.shard_for(ip2).state.load();
    assert_eq!(snap.unbanned_ips.len(), 2);
    assert!(!snap.unbanned_ips.contains_key(&ip));
    assert_eq!(snap.unbanned_ips.get(&ip2), Some(&3_000));
    assert_eq!(snap.unbanned_ips.get(&ip3), Some(&4_000));
}

#[test]
fn test_revoked_credentials_dedicated_cap_isolated_from_ip_flood_and_lazy_prunes() {
    let table = BanTable::with_max_entries(Vec::new(), 3);
    let probe = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
    let [c1, c2, c3, c4, c5] = [[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32], [5u8; 32]];

    for (hash, ttl) in [(c1, 10), (c2, 100), (c3, 200)] {
        table.apply(&revoke_cmd(hash, 1_000, ttl), 1_000);
    }

    for octet in 1u8..=20 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet));
        let cmd = EnforcementCommand::new(EnforcementAction::DropIp { ip, ttl_secs: 600 }, None, 1, 1_000, 600);
        table.apply(&cmd, 1_000);
    }
    for hash in [c1, c2, c3] {
        assert_eq!(table.check(&probe, Some(hash), 5_000), BanVerdict::Drop);
    }

    table.apply(&revoke_cmd(c4, 15_000, 300), 15_000);
    assert_eq!(table.global.load().revoked_credentials.len(), 3);
    assert_eq!(table.check(&probe, Some(c1), 15_000), BanVerdict::Allow);
    for hash in [c2, c3, c4] {
        assert_eq!(table.check(&probe, Some(hash), 15_000), BanVerdict::Drop);
    }

    table.apply(&revoke_cmd(c5, 15_000, 400), 15_000);
    assert_eq!(table.global.load().revoked_credentials.len(), 3);
    assert_eq!(table.check(&probe, Some(c2), 15_000), BanVerdict::Allow);
    for hash in [c3, c4, c5] {
        assert_eq!(table.check(&probe, Some(hash), 15_000), BanVerdict::Drop);
    }

    let large = BanTable::new(Vec::new());
    for idx in 0u8..64 {
        let mut h = [0u8; 32];
        h[0] = idx;
        large.apply(&revoke_cmd(h, 1_000, 5), 1_000);
    }
    assert_eq!(large.global.load().revoked_credentials.len(), 64);
    large.apply(&revoke_cmd([0xFF; 32], 10_000, 60), 10_000);
    assert_eq!(large.global.load().revoked_credentials.len(), 1);
}
