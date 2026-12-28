use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use haldir_core::{
    ActorKey, CanaryId, ConfigError, EnforcementAction, HaldirConfig, PEER_SYNC_VERSION,
    PeerSyncEnvelope, PeerUnbanTarget, bound_peer_ban_lifetime, canonicalize_cidr, canonicalize_peer_action,
    canonicalize_peer_unban_target,
    derive_peer_node_id, filter_snapshot_envelope, is_peer_cert_serial_revoked,
    is_peer_node_revoked, is_peer_sync_action_permitted, is_private_or_mesh_peer_ip,
    normalize_cert_serial_hex,
};
use ipnet::IpNet;

#[test]
fn peer_federation_config_defaults_and_validation() {
    let default_cfg = HaldirConfig::default();
    assert!(default_cfg.enforce.peer_urls.is_empty());
    assert!(default_cfg.enforce.peer_secret_env.is_none());
    assert_eq!(default_cfg.enforce.peer_timeout_ms, 3000);
    assert!(default_cfg.http.peer_listen_addr.is_none());

    // Valid full peer federation config.
    let valid = HaldirConfig::from_toml(
        r#"
mode = "forward_auth"

[http]
listen_addr = "127.0.0.1:8080"
admin_listen_addr = "127.0.0.1:9090"
check_listen_addr = "127.0.0.1:9091"
peer_listen_addr = "100.71.239.89:9092"

[enforce]
peer_urls = ["http://100.90.9.94:9092"]
peer_secret_env = "HALDIR_PEER_SECRET"
peer_timeout_ms = 2500
"#,
    )
    .expect("valid peer config");
    assert_eq!(valid.http.peer_listen_addr.as_deref(), Some("100.71.239.89:9092"));
    assert_eq!(valid.enforce.peer_urls, vec!["http://100.90.9.94:9092"]);
    assert_eq!(valid.enforce.peer_secret_env.as_deref(), Some("HALDIR_PEER_SECRET"));
    assert_eq!(valid.enforce.peer_timeout_ms, 2500);

    // Rejects peer_urls without peer_secret_env.
    assert_eq!(
        HaldirConfig::from_toml("[enforce]\npeer_urls = [\"http://100.90.9.94:9092\"]\n"),
        Err(ConfigError::InvalidValue {
            field: "enforce.peer_secret_env",
            reason: "must be set and non-empty when connector is configured",
        })
    );

    // Rejects peer_listen_addr without peer_secret_env (fail-closed startup).
    assert_eq!(
        HaldirConfig::from_toml("[http]\npeer_listen_addr = \"100.71.239.89:9092\"\n"),
        Err(ConfigError::InvalidValue {
            field: "enforce.peer_secret_env",
            reason: "must be set when http.peer_listen_addr is configured",
        })
    );

    // Rejects blank peer_urls entry, zero timeout, >32 peers, and port collision with admin_listen_addr.
    assert!(
        HaldirConfig::from_toml(
            "[enforce]\npeer_urls = [\"   \"]\npeer_secret_env = \"S\"\n"
        )
        .is_err()
    );
    assert!(
        HaldirConfig::from_toml("[enforce]\npeer_timeout_ms = 0\n").is_err()
    );
    assert!(
        HaldirConfig::from_toml(
            "[http]\nadmin_listen_addr = \"127.0.0.1:9090\"\npeer_listen_addr = \"127.0.0.1:9090\"\n[enforce]\npeer_secret_env = \"S\"\n"
        )
        .is_err()
    );
}

#[test]
fn peer_node_id_is_deterministic_16_hex_and_never_exposes_secret() {
    let secret_a = [0xAA; 32];
    let secret_b = [0xBB; 32];
    let id_a = derive_peer_node_id(&secret_a);
    let id_b = derive_peer_node_id(&secret_b);
    assert_eq!(id_a.len(), 16);
    assert!(id_a.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(id_a, derive_peer_node_id(&secret_a));
    assert_ne!(id_a, id_b);
    assert_ne!(id_a, "aaaaaaaaaaaaaaaa");
}

#[test]
fn peer_action_filter_enforces_allowlist_precedence_and_blocks_disallowed_actions() {
    let allowlist: Vec<IpNet> = vec![
        "10.0.0.0/8".parse().expect("v4"),
        "2001:db8:aaaa::/48".parse().expect("v6"),
    ];
    let attacker_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let allow_v4 = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1));
    let allow_v4_mapped = IpAddr::V6(Ipv4Addr::new(10, 42, 0, 1).to_ipv6_mapped());

    // Permitted non-allowlisted actions (DropIp, DropCidr, TarpitIp Ip/Session, TarpitCidr).
    assert!(is_peer_sync_action_permitted(
        &EnforcementAction::DropIp { ip: attacker_v4, ttl_secs: 600 },
        &allowlist
    ));
    assert!(is_peer_sync_action_permitted(
        &EnforcementAction::TarpitIp {
            actor: ActorKey::Session { ip: attacker_v4, fingerprint: [0x12; 16] },
            ttl_secs: 600,
        },
        &allowlist
    ));
    assert!(is_peer_sync_action_permitted(
        &EnforcementAction::TarpitCidr {
            cidr: "2409:40d6:10ee:1f4e::/64".parse().expect("cidr"),
            ttl_secs: 3600,
        },
        &allowlist
    ));

    // Allowlisted IPv4, IPv4-mapped IPv6, and overlapping/covered IPv6 CIDRs are ALWAYS rejected.
    assert!(!is_peer_sync_action_permitted(
        &EnforcementAction::DropIp { ip: allow_v4, ttl_secs: 600 },
        &allowlist
    ));
    assert!(!is_peer_sync_action_permitted(
        &EnforcementAction::DropIp { ip: allow_v4_mapped, ttl_secs: 600 },
        &allowlist
    ));
    assert!(!is_peer_sync_action_permitted(
        &EnforcementAction::TarpitIp {
            actor: ActorKey::Session { ip: allow_v4_mapped, fingerprint: [0x12; 16] },
            ttl_secs: 600,
        },
        &allowlist
    ));
    assert!(!is_peer_sync_action_permitted(
        &EnforcementAction::TarpitCidr {
            cidr: "2001:db8:aaaa:1234::/64".parse().expect("sub"),
            ttl_secs: 600,
        },
        &allowlist
    ));
    assert!(!is_peer_sync_action_permitted(
        &EnforcementAction::DropCidr {
            cidr: "2001:db8::/32".parse().expect("super"),
            ttl_secs: 600,
        },
        &allowlist
    ));

    // Disallowed local-only actions are ALWAYS rejected.
    for disallowed in [
        EnforcementAction::RevokeCredential { canary_id: CanaryId([1; 8]), token_hash: [2; 32] },
        EnforcementAction::IsolateWorkload {
            cluster: "c".into(),
            namespace: "n".into(),
            pod: "p".into(),
            pod_ip: Some(attacker_v4),
        },
        EnforcementAction::TarpitIp {
            actor: ActorKey::Workload {
                cluster: "c".into(),
                namespace: "n".into(),
                pod: "p".into(),
                pod_ip: Some(attacker_v4),
            },
            ttl_secs: 600,
        },
        EnforcementAction::AuditOnly { reason: "test".into() },
    ] {
        assert!(!is_peer_sync_action_permitted(&disallowed, &[]));
        assert!(canonicalize_peer_action(&disallowed, 3600).is_none());
    }

    // Canonicalization unwraps mapped IPv6, truncates CIDRs, and clamps TTL cleanly.
    let mapped_attacker = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x644d));
    assert_eq!(
        canonicalize_peer_action(&EnforcementAction::DropIp { ip: mapped_attacker, ttl_secs: 99_999 }, 3600),
        Some(EnforcementAction::DropIp { ip: attacker_v4, ttl_secs: 3600 })
    );
    let untrunced: IpNet = "2409:40d6:10ee:1f4e::99/64".parse().expect("untrunced");
    assert_eq!(
        canonicalize_peer_action(&EnforcementAction::TarpitCidr { cidr: untrunced, ttl_secs: 0 }, 3600),
        Some(EnforcementAction::TarpitCidr {
            cidr: "2409:40d6:10ee:1f4e::/64".parse().expect("trunced"),
            ttl_secs: 1,
        })
    );
}

#[test]
fn peer_tls_config_validation_and_private_mesh_ip_classification() {
    // Valid PQ-mTLS config parses cleanly.
    let valid = HaldirConfig::from_toml(
        r#"
mode = "forward_auth"

[http]
listen_addr = "127.0.0.1:8080"
admin_listen_addr = "127.0.0.1:9090"
check_listen_addr = "127.0.0.1:9091"
peer_listen_addr = "0.0.0.0:9092"
peer_tls_cert_path = "/var/lib/haldir/peer-node.crt"
peer_tls_key_path = "/var/lib/haldir/peer-node.key"
peer_tls_client_ca_path = "/var/lib/haldir/peer-ca.crt"

[enforce]
peer_urls = ["https://203.0.113.20:9092"]
peer_secret_env = "HALDIR_PEER_SECRET"
peer_ca_cert_path = "/var/lib/haldir/peer-ca.crt"
peer_client_cert_path = "/var/lib/haldir/peer-node.crt"
peer_client_key_path = "/var/lib/haldir/peer-node.key"
"#,
    )
    .expect("valid pq-mtls peer config");
    assert_eq!(valid.http.peer_tls_client_ca_path.as_deref(), Some("/var/lib/haldir/peer-ca.crt"));
    assert_eq!(valid.enforce.peer_ca_cert_path.as_deref(), Some("/var/lib/haldir/peer-ca.crt"));

    // Rejects mismatched server TLS pair, client CA without server TLS, TLS without peer_listen_addr,
    // and mismatched outbound mTLS client cert/key pair.
    assert!(HaldirConfig::from_toml(
        "[http]\npeer_listen_addr = \"0.0.0.0:9092\"\npeer_tls_cert_path = \"/a.crt\"\n[enforce]\npeer_secret_env = \"S\"\n"
    ).is_err());
    assert!(HaldirConfig::from_toml(
        "[http]\npeer_listen_addr = \"0.0.0.0:9092\"\npeer_tls_client_ca_path = \"/ca.crt\"\n[enforce]\npeer_secret_env = \"S\"\n"
    ).is_err());
    assert!(HaldirConfig::from_toml(
        "[http]\npeer_tls_cert_path = \"/a.crt\"\npeer_tls_key_path = \"/a.key\"\n"
    ).is_err());
    assert!(HaldirConfig::from_toml(
        "[enforce]\npeer_client_cert_path = \"/c.crt\"\n"
    ).is_err());

    // Private/mesh IPs allow plain http://; public IPs (incl. mapped IPv6) MUST return false.
    for priv_ip in [
        "127.0.0.1", "10.0.0.5", "172.16.4.2", "192.168.1.9", "100.64.0.1", "100.90.9.94",
        "169.254.1.2", "::1", "fd7a:115c:a1e0::1", "fe80::1", "::ffff:100.71.239.89",
    ] {
        let ip: IpAddr = priv_ip.parse().expect("ip");
        assert!(is_private_or_mesh_peer_ip(ip), "expected private/mesh for {priv_ip}");
    }
    for pub_ip in ["203.0.113.10", "203.0.113.20", "8.8.8.8", "1.1.1.1", "2001:db8::1", "::ffff:203.0.113.10"] {
        let ip: IpAddr = pub_ip.parse().expect("ip");
        assert!(!is_private_or_mesh_peer_ip(ip), "expected public (forbidden plain http) for {pub_ip}");
    }
}

#[test]
fn peer_revocation_normalization_and_anti_entropy_snapshot_filter() {
    assert_eq!(normalize_cert_serial_hex("00:ab:cd:0f"), Some("ABCD0F".to_owned()));
    assert_eq!(normalize_cert_serial_hex("0x0000"), Some("0".to_owned()));
    assert_eq!(normalize_cert_serial_hex("xyz"), None);
    assert!(is_peer_cert_serial_revoked("abcd0f", &["00:AB:CD:0F".to_owned()]));
    assert!(is_peer_node_revoked("deadBEEF01234567", &["deadbeef01234567".to_owned()]));

    assert!(HaldirConfig::from_toml(
        "[http]\npeer_tls_revoked_serials = [\"not-hex!\"]\n"
    ).is_err());
    let valid_rev = HaldirConfig::from_toml(
        "[http]\npeer_revoked_node_ids = [\"deadbeef01234567\"]\npeer_tls_revoked_serials = [\"00:ab:cd\"]\n[enforce]\npeer_anti_entropy_secs = 120\npeer_self_heal_dead_letters = true\n"
    ).expect("valid revocation & anti-entropy config");
    assert_eq!(valid_rev.enforce.peer_anti_entropy_secs, 120);
    assert!(valid_rev.enforce.peer_self_heal_dead_letters);

    let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 9).to_ipv6_mapped());
    assert_eq!(
        canonicalize_peer_unban_target(&PeerUnbanTarget::Ip(mapped)),
        PeerUnbanTarget::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))
    );

    let allowlist: Vec<IpNet> = vec!["10.0.0.0/8".parse().expect("cidr")];
    let idem = "ab".repeat(32);
    let good = PeerSyncEnvelope {
        version: PEER_SYNC_VERSION,
        origin_node_id: "peer000000000002".to_owned(),
        idempotency_key_hex: idem.clone(),
        action: EnforcementAction::DropIp { ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)), ttl_secs: 600 },
        created_at_ms: 10_000,
        ttl_secs: 600,
    };
    assert!(filter_snapshot_envelope(&good, "peer000000000001", &[], &allowlist, 3600, 20_000).is_some());
    for (hex, key) in [
        ("0123456789abcdef".repeat(4), Some([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef].repeat(4))),
        ("FEDCBA9876543210".repeat(4), Some([0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10].repeat(4))),
        ("0g".repeat(32), None),
        ("ab".repeat(31), None),
        ("ab".repeat(33), None),
    ] {
        let env = PeerSyncEnvelope { idempotency_key_hex: hex, ..good.clone() };
        let admitted = filter_snapshot_envelope(&env, "peer000000000001", &[], &allowlist, 3600, 20_000);
        assert_eq!(admitted.map(|cmd| cmd.idempotency_key.to_vec()), key, "{}", env.idempotency_key_hex);
    }
    assert!(filter_snapshot_envelope(&good, "peer000000000002", &[], &allowlist, 3600, 20_000).is_none());
    assert!(filter_snapshot_envelope(&good, "peer000000000001", &["PEER000000000002".to_owned()], &allowlist, 3600, 20_000).is_none());
    assert!(filter_snapshot_envelope(&good, "peer000000000001", &[], &allowlist, 3600, 700_000).is_none());
}

/// The sender picks `created_at`. Dated ahead, a ban would last past the receiver's maximum.
#[test]
fn a_snapshot_ban_dated_in_the_future_cannot_outlive_the_local_maximum() {
    let now = 1_800_000_000_000;
    let ban = |created_at_ms| PeerSyncEnvelope {
        version: PEER_SYNC_VERSION,
        origin_node_id: "peer000000000002".to_owned(),
        idempotency_key_hex: "ab".repeat(32),
        action: EnforcementAction::DropIp { ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)), ttl_secs: 600 },
        created_at_ms,
        ttl_secs: 600,
    };
    let admit = |created_at_ms| {
        filter_snapshot_envelope(&ban(created_at_ms), "peer000000000001", &[], &[], 3600, now)
    };
    assert_eq!(admit(now + 86_400_000), None);
    assert_eq!(admit(u64::MAX), None);
    // Clocks differ a little between hosts: accepted, but counted from now.
    assert_eq!(admit(now + 60_000).expect("small skew").created_at_ms, now);
    assert_eq!(admit(now - 60_000).expect("past").created_at_ms, now - 60_000);
}

#[test]
fn plain_http_is_for_private_networks_to_their_last_address() {
    for (ip, private) in [
        ("100.63.255.255", false), ("100.64.0.0", true), ("100.127.255.255", true), ("100.128.0.0", false),
        ("99.64.0.1", false), ("101.100.0.1", false), ("10.0.0.1", true), ("172.32.0.1", false), ("169.254.1.1", true),
        ("fbff::1", false), ("fc00::1", true), ("fdff::1", true), ("fe00::1", false), ("fe80::1", true),
        ("febf::1", true), ("fec0::1", false), ("::1", true), ("::ffff:8.8.8.8", false), ("::ffff:10.0.0.1", true),
    ] {
        assert_eq!(is_private_or_mesh_peer_ip(ip.parse().expect("ip")), private, "{ip}");
    }
}

#[test]
fn only_networks_of_mapped_addresses_become_ipv4_and_host_bits_are_cleared() {
    for (written, read) in [
        ("::ffff:10.1.2.3/104", "10.0.0.0/8"), ("::ffff:0:0/96", "0.0.0.0/0"), ("::ffff:10.1.2.3/128", "10.1.2.3/32"),
        ("::ffff:0:0/95", "::fffe:0:0/95"), ("2001:db8::7/120", "2001:db8::/120"), ("2001:db8::7/64", "2001:db8::/64"),
        ("10.1.2.3/8", "10.0.0.0/8"),
    ] {
        let read: IpNet = read.parse().expect("net");
        assert_eq!(canonicalize_cidr(written.parse().expect("net")), read, "{written}");
    }
}

/// The clocks of two nodes differ by up to five minutes; more is a mistake or an attempt to ban longer.
#[test]
fn a_peer_ban_from_the_future_is_taken_up_to_five_minutes_ahead() {
    let now = 1_800_000_000_000;
    assert_eq!(bound_peer_ban_lifetime(now + 300_000, 60, 3_600, now), Some((now, 60)));
    assert_eq!(bound_peer_ban_lifetime(now + 300_001, 60, 3_600, now), None);
    assert_eq!(bound_peer_ban_lifetime(now - 1_000, 7_200, 3_600, now), Some((now - 1_000, 3_600)));
    assert_eq!(bound_peer_ban_lifetime(now, 0, 0, now), Some((now, 1)));
}

#[test]
fn only_the_certificates_and_nodes_on_the_list_are_revoked() {
    let revoked = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let serials = revoked(&["0x00:AB:12", "not hex"]);
    for (serial, is_revoked) in [("ab12", true), ("0A:B1:2", true), ("ab13", false), ("ab", false), ("not hex", false), ("", false)] {
        assert_eq!(is_peer_cert_serial_revoked(serial, &serials), is_revoked, "{serial}");
    }
    let nodes = revoked(&["", "  ", " Node-A "]);
    for (node, is_revoked) in [("node-a", true), (" NODE-A", true), ("node-b", false), ("", false), (" ", false)] {
        assert_eq!(is_peer_node_revoked(node, &nodes), is_revoked, "{node}");
    }
}
