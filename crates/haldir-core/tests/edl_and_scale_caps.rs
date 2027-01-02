use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use haldir_core::{
    AdaptiveRateGuard, EdlEntry, EdlFamily, EdlFormat, EdlQuery, EdlVerdictFilter, HaldirConfig,
    LoginAttemptGuard, LoginPathClass, ScriptProbeGuard, render_edl_feed,
};
use ipnet::IpNet;
use proptest::prelude::*;

#[test]
fn edl_feed_enforces_allowlist_supernet_exclusion_tarpit_default_and_formats() {
    let allowlist: Vec<IpNet> = vec![
        "198.51.100.5/32".parse().expect("cidr"),
        "2001:db8:cafe::1/128".parse().expect("cidr"),
    ];
    let entries = vec![
        // Exact drop IPv4 (permitted)
        EdlEntry { net: "203.0.113.10/32".parse().expect("cidr"), is_drop: true },
        // Duplicate of above (must deduplicate)
        EdlEntry { net: "203.0.113.10/32".parse().expect("cidr"), is_drop: true },
        // Tarpit IPv4 (must be omitted under default DropOnly, included under All)
        EdlEntry { net: "203.0.113.20/32".parse().expect("cidr"), is_drop: false },
        // Allowlisted IPv4 (must NEVER appear)
        EdlEntry { net: "198.51.100.5/32".parse().expect("cidr"), is_drop: true },
        // Supernet containing allowlisted IPv4 (must NEVER appear!)
        EdlEntry { net: "198.51.100.0/24".parse().expect("cidr"), is_drop: true },
        // Clean CIDR drop IPv4 (permitted)
        EdlEntry { net: "192.0.2.0/24".parse().expect("cidr"), is_drop: true },
        // Clean drop IPv6 host & /64 (permitted)
        EdlEntry { net: "2001:db8:dead::9/128".parse().expect("cidr"), is_drop: true },
        EdlEntry { net: "2001:db8:beef::/64".parse().expect("cidr"), is_drop: true },
        // Supernet containing allowlisted IPv6 (must NEVER appear!)
        EdlEntry { net: "2001:db8:cafe::/64".parse().expect("cidr"), is_drop: true },
    ];

    let default_q = EdlQuery::default();
    let (body, etag1, count) = render_edl_feed(&entries, &allowlist, default_q);
    assert_eq!(count, 4);
    assert_eq!(
        body,
        "192.0.2.0/24\n203.0.113.10\n2001:db8:beef::/64\n2001:db8:dead::9\n"
    );

    // Deterministic ETag
    let (_, etag_same, _) = render_edl_feed(&entries, &allowlist, default_q);
    assert_eq!(etag1, etag_same);

    // Verdict::All includes the tarpit entry and changes ETag
    let all_q = EdlQuery { verdict: EdlVerdictFilter::All, ..default_q };
    let (all_body, etag_all, all_count) = render_edl_feed(&entries, &allowlist, all_q);
    assert_eq!(all_count, 5);
    assert!(all_body.contains("203.0.113.20\n"));
    assert!(!all_body.contains("198.51.100"));
    assert!(!all_body.contains("2001:db8:cafe"));
    assert_ne!(etag1, etag_all);

    // Family V4 + CIDR format
    let v4_cidr = EdlQuery {
        family: EdlFamily::V4,
        format: EdlFormat::Cidr,
        ..default_q
    };
    let (v4_body, _, v4_count) = render_edl_feed(&entries, &allowlist, v4_cidr);
    assert_eq!(v4_count, 2);
    assert_eq!(v4_body, "192.0.2.0/24\n203.0.113.10/32\n");

    // Family V6 + Nginx format
    let v6_nginx = EdlQuery {
        family: EdlFamily::V6,
        format: EdlFormat::Nginx,
        ..default_q
    };
    let (v6_body, _, v6_count) = render_edl_feed(&entries, &allowlist, v6_nginx);
    assert_eq!(v6_count, 2);
    assert_eq!(
        v6_body,
        "deny 2001:db8:beef::/64;\ndeny 2001:db8:dead::9;\n"
    );

    // HAProxy format with header comments
    let haproxy_q = EdlQuery {
        family: EdlFamily::V4,
        format: EdlFormat::Haproxy,
        include_comments: true,
        ..default_q
    };
    let (ha_body, _, ha_count) = render_edl_feed(&entries, &allowlist, haproxy_q);
    assert_eq!(ha_count, 2);
    assert!(ha_body.starts_with("# haldir blocklist feed"));
    assert!(ha_body.ends_with("192.0.2.0/24\n203.0.113.10/32\n"));
}

#[test]
fn waf_rate_guard_cap_config_validation_and_live_resize() {
    let default_cfg = HaldirConfig::default();
    assert_eq!(default_cfg.waf.rate_guard_max_tracked_ips, 8_192);

    let high = HaldirConfig::from_toml("[waf]\nrate_guard_max_tracked_ips = 131072\n")
        .expect("131072 valid");
    assert_eq!(high.waf.rate_guard_max_tracked_ips, 131_072);

    let min_ok = HaldirConfig::from_toml("[waf]\nrate_guard_max_tracked_ips = 1024\n")
        .expect("1024 valid");
    assert_eq!(min_ok.waf.rate_guard_max_tracked_ips, 1_024);

    assert!(HaldirConfig::from_toml("[waf]\nrate_guard_max_tracked_ips = 512\n").is_err());
    assert!(HaldirConfig::from_toml("[waf]\nrate_guard_max_tracked_ips = 131073\n").is_err());

    // Tracks > 8192 distinct IPs when raised above legacy default, and trims cleanly on shrink
    let mut guard = AdaptiveRateGuard::with_max_tracked_ips(10_000);
    for i in 0u32..9_000 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
        assert!(!guard.check_and_record(ip, 1_000 + u64::from(i), 100));
    }
    assert_eq!(guard.tracked_ips(), 9_000);
    guard.set_max_tracked_ips(64, 20_000);
    assert_eq!(guard.tracked_ips(), 64);
}

#[test]
fn script_probe_and_login_guards_enforce_explicit_per_shard_caps() {
    let mut probe = ScriptProbeGuard::with_max_tracked_ips(4);
    for octet in 1u8..=10 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet));
        assert!(!probe.check_and_record(ip, 1, 1_000 + u64::from(octet), 6));
    }
    assert_eq!(probe.tracked_ips(), 4);

    let mut login = LoginAttemptGuard::with_max_tracked_ips(4);
    for octet in 1u8..=10 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet));
        assert_eq!(login.record(LoginPathClass::Enforced, ip, 3_600_000), 1);
    }
    assert_eq!(login.tracked_ips(LoginPathClass::Enforced), 4);
}

#[test]
fn http_blocklist_feed_config_validation_and_canonicalization() {
    let cfg = HaldirConfig::from_toml(
        r#"
[http]
blocklist_feed_token_env = "HALDIR_FEED_TOKEN"
blocklist_feed_allowed_cidrs = ["::ffff:10.0.0.5/128", "192.168.1.0/24"]
"#,
    )
    .expect("valid blocklist feed config");
    assert_eq!(cfg.http.blocklist_feed_token_env.as_deref(), Some("HALDIR_FEED_TOKEN"));
    assert_eq!(cfg.http.blocklist_feed_allowed_cidrs.len(), 2);
    assert_eq!(
        cfg.http.blocklist_feed_allowed_cidrs[0],
        "10.0.0.5/32".parse::<IpNet>().expect("v4")
    );

    // Reject empty or malformed env var names
    assert!(HaldirConfig::from_toml("[http]\nblocklist_feed_token_env = \"\"\n").is_err());
    assert!(HaldirConfig::from_toml("[http]\nblocklist_feed_token_env = \"BAD NAME\"\n").is_err());
    assert!(HaldirConfig::from_toml("[http]\nblocklist_feed_token_env = \"BAD=VAL\"\n").is_err());
}

proptest! {
    #[test]
    fn edl_never_emits_allowlisted_ipv4_or_mapped_ipv6(a in 1u8..=223, b in 0u8..=255, c in 0u8..=255, d in 1u8..=254) {
        let v4 = Ipv4Addr::new(a, b, c, d);
        let mapped = IpNet::from(IpAddr::V6(v4.to_ipv6_mapped()));
        let allowlist = vec![IpNet::from(IpAddr::V4(v4))];
        let entries = vec![
            EdlEntry { net: IpNet::from(IpAddr::V4(v4)), is_drop: true },
            EdlEntry { net: mapped, is_drop: true },
            EdlEntry { net: IpNet::V4(ipnet::Ipv4Net::new(Ipv4Addr::new(a, b, c, 0), 24).expect("net")), is_drop: true },
        ];
        let (body, _, count) = render_edl_feed(&entries, &allowlist, EdlQuery { verdict: EdlVerdictFilter::All, ..EdlQuery::default() });
        prop_assert_eq!(count, 0);
        prop_assert!(body.is_empty());
    }

    #[test]
    fn edl_drop_only_never_emits_tarpit_entries(octets in prop::collection::vec(1u8..=254, 1..20)) {
        let entries: Vec<EdlEntry> = octets
            .into_iter()
            .map(|o| EdlEntry {
                net: IpNet::from(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(o)))),
                is_drop: false,
            })
            .collect();
        let (body, _, count) = render_edl_feed(&entries, &[], EdlQuery::default());
        prop_assert_eq!(count, 0);
        prop_assert!(body.is_empty());
    }
}
