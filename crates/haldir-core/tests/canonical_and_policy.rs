use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use proptest::prelude::*;

use haldir_core::actor::{
    ActorKey, canonical_ip, compute_http_fingerprint, parse_forwarded_ip, resolve_client_ip, resolve_ja4,
    validate_ja4_trusted,
};
use haldir_core::canonical::{CanonicalError, CanonicalPath, MAX_PATH_BYTES, normalize_path, normalize_path_cow};
use haldir_core::policy::{BlockedAiSink, DeploymentMode, HaldirConfig};
use haldir_core::proxy_v2::{ProxyV2Error, ProxyV2Parse, parse_proxy_v2_header};

const PROXY_V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

fn build_proxy_v2_ipv4(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(28);
    frame.extend_from_slice(&PROXY_V2_SIG);
    frame.push(0x21); // version 2, command PROXY
    frame.push(0x11); // AF_INET, STREAM
    frame.extend_from_slice(&12u16.to_be_bytes());
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame
}

fn build_proxy_v2_ipv6(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(52);
    frame.extend_from_slice(&PROXY_V2_SIG);
    frame.push(0x21); // version 2, command PROXY
    frame.push(0x21); // AF_INET6, STREAM
    frame.extend_from_slice(&36u16.to_be_bytes());
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame
}

#[test]
fn test_normalize_path_double_encoded_traversal() {
    assert_eq!(
        normalize_path("/%252e%252e/_internal/canary")
            .unwrap()
            .as_str(),
        "/_internal/canary"
    );
    assert_eq!(
        normalize_path("/a/b/../c//d/./e").unwrap().as_str(),
        "/a/c/d/e"
    );
    assert_eq!(
        normalize_path("/files/hello%20world.txt").unwrap().as_str(),
        "/files/hello world.txt"
    );
    assert_eq!(normalize_path("/").unwrap().as_str(), "/");
    assert_eq!(normalize_path("/../..").unwrap().as_str(), "/");
    assert_eq!(
        normalize_path("/%252e%252e/%252f/etc/passwd")
            .unwrap()
            .as_str(),
        "/etc/passwd"
    );
    assert_eq!(
        normalize_path("/%2525252e%2525252e/.env")
            .unwrap()
            .as_str(),
        "/.env"
    );
    assert_eq!(
        normalize_path("/%2525252e%2525252e/%2525252f/etc/passwd")
            .unwrap()
            .as_str(),
        "/etc/passwd"
    );
}

#[test]
fn test_normalize_path_rejects_null_byte_and_overlong() {
    assert_eq!(
        normalize_path("/api/users%00/admin"),
        Err(CanonicalError::NullByte)
    );
    assert_eq!(
        normalize_path("/api/users%2500/admin"),
        Err(CanonicalError::NullByte)
    );
    assert_eq!(
        normalize_path("/api/users\0/admin"),
        Err(CanonicalError::NullByte)
    );
    let overlong = format!("/{}", "a".repeat(5000));
    assert_eq!(
        normalize_path(&overlong),
        Err(CanonicalError::TooLong {
            len: 5001,
            max: 4096,
        })
    );
    assert_eq!(
        normalize_path("/bad%ZZpath"),
        Err(CanonicalError::InvalidPercentEncoding)
    );
    assert_eq!(
        normalize_path("/%ff%fe"),
        Err(CanonicalError::InvalidUtf8)
    );
    // Clean fast-path edge cases match full normalization semantics bit-for-bit.
    for (raw, expected) in [
        ("", "/"),
        ("/", "/"),
        ("/.", "/"),
        ("/..", "/"),
        ("/...", "/..."),
        ("/a/.", "/a"),
        ("/a/..", "/"),
        ("/a/./b", "/a/b"),
        ("/a/../b", "/b"),
        ("/a/", "/a"),
        ("/a//b", "/a/b"),
        ("relative", "/relative"),
        ("/api/v1/users?foo=bar", "/api/v1/users?foo=bar"),
        (r"/a\b", r"/a\b"),
    ] {
        assert_eq!(
            normalize_path(raw).unwrap().as_str(),
            expected,
            "mismatch for {raw:?}"
        );
    }
    assert_eq!(normalize_path("/a/../b\0"), Err(CanonicalError::NullByte));

    // Zero-alloc Cow borrowing for canonical paths and single trailing slashes.
    assert!(matches!(
        normalize_path_cow("/shop/bags"),
        Ok(Cow::Borrowed("/shop/bags"))
    ));
    assert!(matches!(normalize_path_cow("/"), Ok(Cow::Borrowed("/"))));
    assert!(matches!(
        normalize_path_cow("/shop/"),
        Ok(Cow::Borrowed("/shop"))
    ));
    assert!(matches!(
        normalize_path_cow("/wp-admin/"),
        Ok(Cow::Borrowed("/wp-admin"))
    ));
    assert!(matches!(normalize_path_cow("//"), Ok(Cow::Borrowed("/"))));
    assert!(matches!(
        normalize_path_cow("/a/b/../c"),
        Ok(Cow::Owned(s)) if s == "/a/c"
    ));
    assert!(matches!(
        normalize_path_cow("/%252e%252e/x"),
        Ok(Cow::Owned(s)) if s == "/x"
    ));
    assert_eq!(normalize_path_cow("/a\0/"), Err(CanonicalError::NullByte));
    assert_eq!(normalize_path_cow("/a/%00"), Err(CanonicalError::NullByte));
}

/// One wrong digit, in either case, would hide a path from the rules.
#[test]
fn every_percent_escape_stands_for_its_own_byte() {
    for ch in (1..=0x7ff).chain(0xffe0..0x1_0010).filter_map(char::from_u32) {
        let plain = normalize_path(&format!("/a{ch}b"));
        let mut utf8 = [0u8; 4];
        let bytes = ch.encode_utf8(&mut utf8).bytes();
        let lower: String = bytes.clone().map(|b| format!("%{b:02x}")).collect();
        let upper: String = bytes.map(|b| format!("%{b:02X}")).collect();
        assert_eq!(normalize_path(&format!("/a{lower}b")), plain, "{lower}");
        assert_eq!(normalize_path(&format!("/a{upper}b")), plain, "{upper}");
    }
}

#[test]
fn a_canonical_path_reads_as_written_up_to_the_longest_one() {
    let longest = format!("/{}", "a".repeat(MAX_PATH_BYTES - 1));
    let path = CanonicalPath::try_from(longest.clone()).expect("allowed length");
    assert_eq!((path.as_ref(), path.to_string()), (longest.as_str(), longest.clone()));
    let too_long = CanonicalError::TooLong { len: MAX_PATH_BYTES + 1, max: MAX_PATH_BYTES };
    assert_eq!(CanonicalPath::try_from(longest + "a"), Err(too_long.clone()));
    let doubled = |len: usize| format!("//{}", "a".repeat(len - 2));
    assert_eq!(normalize_path_cow(&doubled(MAX_PATH_BYTES)).expect("allowed length").len(), MAX_PATH_BYTES - 1);
    assert_eq!(normalize_path_cow(&doubled(MAX_PATH_BYTES + 1)), Err(too_long));
}

#[test]
fn test_canonical_path_deserialize_enforces_invariants() {
    let valid = normalize_path("/files/hello%20world.txt").unwrap();
    let json = serde_json::to_string(&valid).unwrap();
    let roundtrip: haldir_core::canonical::CanonicalPath = serde_json::from_str(&json).unwrap();
    assert_eq!(roundtrip, valid);

    let root: haldir_core::canonical::CanonicalPath = serde_json::from_str(r#""/""#).unwrap();
    assert_eq!(root.as_str(), "/");

    for invalid in [
        r#""""#,
        r#""relative/path""#,
        r#""/../etc/passwd""#,
        r#""/a/./b""#,
        r#""/a//b""#,
        r#""/a/b/""#,
        r#""/a\u0000b""#,
    ] {
        assert!(
            serde_json::from_str::<haldir_core::canonical::CanonicalPath>(invalid).is_err(),
            "expected deserialization failure for {invalid}"
        );
    }

    let overlong_json = format!(r#""/{}""#, "a".repeat(4096));
    assert!(serde_json::from_str::<haldir_core::canonical::CanonicalPath>(&overlong_json).is_err());
}

#[test]
fn test_canonical_ip_unwraps_ipv4_mapped_v6() {
    let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
    assert_eq!(
        canonical_ip(mapped),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))
    );
    let native_v6: IpAddr = "2001:db8::1".parse().unwrap();
    assert_eq!(canonical_ip(native_v6), native_v6);
    let native_v4: IpAddr = "198.51.100.2".parse().unwrap();
    assert_eq!(canonical_ip(native_v4), native_v4);
}

#[test]
fn test_resolve_client_ip_ignores_spoofed_xff_from_untrusted_peer() {
    let trusted: Vec<IpNet> = vec!["127.0.0.1/8".parse().unwrap(), "::1/128".parse().unwrap()];
    let untrusted_peer: IpAddr = "198.51.100.4".parse().unwrap();
    assert_eq!(
        resolve_client_ip(untrusted_peer, Some("10.0.0.1"), &trusted),
        untrusted_peer
    );
    assert_eq!(
        resolve_ja4(untrusted_peer, Some("t13d1516h2_8daaf6152771_e5627efa2ab1"), &trusted),
        None
    );

    let trusted_peer: IpAddr = "127.0.0.1".parse().unwrap();
    assert_eq!(
        resolve_client_ip(trusted_peer, Some("10.0.0.1"), &trusted),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    );
    assert_eq!(
        resolve_client_ip(trusted_peer, Some("198.51.100.9, 127.0.0.2"), &trusted),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))
    );
    assert_eq!(
        resolve_client_ip(trusted_peer, Some("::ffff:203.0.113.8"), &trusted),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))
    );
    assert_eq!(
        resolve_ja4(trusted_peer, Some("t13d1516h2_8daaf6152771_e5627efa2ab1"), &trusted),
        Some("t13d1516h2_8daaf6152771_e5627efa2ab1".to_owned())
    );
    assert_eq!(resolve_ja4(trusted_peer, Some("   "), &trusted), None);
    assert_eq!(
        validate_ja4_trusted("  t13d1516h2_8daaf6152771_e5627efa2ab1  "),
        Some("t13d1516h2_8daaf6152771_e5627efa2ab1")
    );
    assert_eq!(validate_ja4_trusted("   "), None);
    assert_eq!(validate_ja4_trusted("bad space"), None);
    assert_eq!(validate_ja4_trusted(&"a".repeat(129)), None);

    // >64 non-ignored headers exercise the heap overflow path deterministically.
    let many_lower: Vec<String> = (0..72).map(|i| format!("x-custom-{i}")).collect();
    let many_upper: Vec<String> = (0..72).map(|i| format!("X-Custom-{i}")).collect();
    let many_lower_refs: Vec<&str> = many_lower.iter().map(String::as_str).collect();
    let many_upper_refs: Vec<&str> = many_upper.iter().map(String::as_str).collect();
    assert_eq!(
        compute_http_fingerprint("GET", &many_lower_refs, Some("ua"), Some("ja4")),
        compute_http_fingerprint("POST", &many_upper_refs, Some("ua"), Some("ja4")),
    );

    // Fingerprint is stable across HTTP methods (GET -> POST) and wire header-order permutations
    // (preventing Nginx/Chromium header-order drift), while remaining sensitive to the kept header
    // set (case-insensitive), User-Agent, and JA4.
    let fp_a = compute_http_fingerprint("GET", &["Host", "User-Agent"], Some("bot/1"), Some("ja4a"));
    let fp_post = compute_http_fingerprint("POST", &["Host", "User-Agent"], Some("bot/1"), Some("ja4a"));
    let fp_post_json = compute_http_fingerprint(
        "POST",
        &[
            "Host",
            "Content-Type",
            "Content-Length",
            "Transfer-Encoding",
            "Expect",
            "Content-Encoding",
            "User-Agent",
        ],
        Some("bot/1"),
        Some("ja4a"),
    );
    let fp_b = compute_http_fingerprint("GET", &["User-Agent", "Host"], Some("bot/1"), Some("ja4a"));
    let fp_a_repeat =
        compute_http_fingerprint("get", &["host", "user-agent"], Some("bot/1"), Some("ja4a"));
    let fp_diff_ua =
        compute_http_fingerprint("GET", &["Host", "User-Agent"], Some("bot/2"), Some("ja4a"));
    let fp_diff_ja4 =
        compute_http_fingerprint("GET", &["Host", "User-Agent"], Some("bot/1"), Some("ja4b"));
    let fp_long_header = compute_http_fingerprint(
        "GET",
        &["X-Very-Long-Custom-Header-Name-Exceeding-Sixty-Four-Bytes-Buffer-Size-Check"],
        Some("bot/1"),
        Some("ja4a"),
    );
    let fp_long_header_lower = compute_http_fingerprint(
        "POST",
        &["x-very-long-custom-header-name-exceeding-sixty-four-bytes-buffer-size-check"],
        Some("bot/1"),
        Some("ja4a"),
    );
    let fp_proxy_auth_request = compute_http_fingerprint(
        "GET",
        &[
            "Host",
            "X-Original-URI",
            "X-Original-URL",
            "X-Original-Method",
            "X-Forwarded-Uri",
            "X-Forwarded-Method",
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
            "X-Forwarded-Prefix",
            "X-Forwarded-For",
            "X-Real-IP",
            "Forwarded",
            "User-Agent",
        ],
        Some("bot/1"),
        Some("ja4a"),
    );
    let fp_proxy_lower = compute_http_fingerprint(
        "GET",
        &[
            "host",
            "x-original-uri",
            "x-forwarded-uri",
            "x-forwarded-method",
            "x-forwarded-host",
            "x-forwarded-for",
            "x-real-ip",
            "user-agent",
        ],
        Some("bot/1"),
        Some("ja4a"),
    );
    let fp_volatile_auth_nav = compute_http_fingerprint(
        "GET",
        &["Host", "Referer", "Authorization", "Cookie", "User-Agent"],
        Some("bot/1"),
        Some("ja4a"),
    );
    let fp_volatile_all = compute_http_fingerprint(
        "GET",
        &[
            "Host",
            "Referer",
            "Authorization",
            "X-Api-Key",
            "Cookie",
            "Origin",
            "X-Requested-With",
            "X-Api-Version",
            "Cache-Control",
            "Pragma",
            "If-None-Match",
            "If-Modified-Since",
            "Range",
            "DNT",
            "Upgrade-Insecure-Requests",
            "Priority",
            "Purpose",
            "Sec-Fetch-Site",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Dest",
            "Sec-Fetch-User",
            "User-Agent",
        ],
        Some("bot/1"),
        Some("ja4a"),
    );
    let fp_extra_client_hdr = compute_http_fingerprint(
        "GET",
        &["Host", "Accept-Language", "User-Agent"],
        Some("bot/1"),
        Some("ja4a"),
    );
    assert_eq!(fp_a, fp_a_repeat);
    assert_eq!(fp_a, fp_post);
    assert_eq!(fp_a, fp_post_json);
    assert_eq!(fp_a, fp_proxy_auth_request);
    assert_eq!(fp_a, fp_proxy_lower);
    assert_eq!(fp_a, fp_volatile_auth_nav);
    assert_eq!(fp_a, fp_volatile_all);
    assert_eq!(fp_long_header, fp_long_header_lower);
    assert_eq!(fp_a, fp_b);
    assert_ne!(fp_a, fp_extra_client_hdr);
    assert_ne!(fp_a, fp_diff_ua);
    assert_ne!(fp_a, fp_diff_ja4);

    let key = ActorKey::Workload {
        cluster: "prod".to_owned(),
        namespace: "payments".to_owned(),
        pod: "api-0".to_owned(),
        pod_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4))),
    };
    assert_eq!(key.ip(), Some(IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4))));
}

#[test]
fn test_policy_defaults_inline_shadow_mode_true_and_rejects_invalid_budget() {
    let default_cfg = HaldirConfig::default();
    assert_eq!(default_cfg.mode, DeploymentMode::Standalone);
    assert_eq!(default_cfg.inline_decision_timeout_ms, 10);
    assert_eq!(
        default_cfg.trusted_proxies,
        vec![
            "127.0.0.1/8".parse::<IpNet>().unwrap(),
            "::1/128".parse::<IpNet>().unwrap()
        ]
    );
    assert!(!default_cfg.nat_safe_inline_blocking);
    assert!(!default_cfg.heuristic_blocking);
    assert!(default_cfg.standalone_scanner_xdp_drop);
    assert_eq!(default_cfg.blocked_ai_sink, BlockedAiSink::Tarpit);
    assert!(default_cfg.validate().is_ok());

    let mut inline_cfg = HaldirConfig::from_toml(
        r#"
mode = "inline"

[http]
listen_addr = "127.0.0.1:8080"
upstream_url = "http://127.0.0.1:3000"
"#,
    )
    .unwrap();
    assert_eq!(inline_cfg.mode, DeploymentMode::Inline);
    assert!(inline_cfg.shadow_mode);
    assert_eq!(inline_cfg.inline_decision_timeout_ms, 10);
    assert!(inline_cfg.validate().is_ok());

    inline_cfg.inline_decision_timeout_ms = 0;
    assert!(inline_cfg.validate().is_err());

    let explicit_active = HaldirConfig::from_toml(
        r#"
mode = "inline"
shadow_mode = false
"#,
    )
    .unwrap();
    assert!(!explicit_active.shadow_mode);

    let full_toml = r#"
mode = "forward_auth"
allowlist_cidrs = ["10.0.0.0/8"]
trusted_proxies = ["127.0.0.1/8", "::1/128"]
inline_decision_timeout_ms = 10
nat_safe_inline_blocking = true
heuristic_blocking = false
standalone_scanner_xdp_drop = true
blocked_ai_sink = "drop"

[http]
enabled = true
listen_addr = "127.0.0.1:8080"
admin_listen_addr = "127.0.0.1:9090"

[ssh]
enabled = true
listen_addr = "127.0.0.1:2222"

[storage]
sqlite_path = "data/haldir.db"

[llm]
enabled = false

[canary]
active_key_version = 1

[classifier]
block_ttl_secs = 600
tarpit_ttl_secs = 300
max_ttl_secs = 3600

[router]
max_concurrent_llm_tier1 = 2
max_concurrent_llm_tier2 = 1

[enforce]
firewall_dry_run = true

[tetragon]
enabled = false

[observability]
log_level = "info"
"#;
    let parsed_full = HaldirConfig::from_toml(full_toml).unwrap();
    assert_eq!(parsed_full.mode, DeploymentMode::ForwardAuth);
    assert!(parsed_full.shadow_mode);
    assert!(parsed_full.nat_safe_inline_blocking);
    assert_eq!(parsed_full.blocked_ai_sink, BlockedAiSink::Drop);
    assert!(parsed_full.is_allowlisted("::ffff:10.1.2.3".parse().unwrap()));
    assert!(!parsed_full.is_allowlisted("203.0.113.5".parse().unwrap()));

    assert!(
        HaldirConfig::from_toml("mode = \"inline\"\ninline_decision_timeout_ms = 0\n").is_err()
    );
}

#[test]
fn test_policy_validates_native_http_tls_and_check_listen_addr() {
    for invalid in [
        "[http]\ntls_cert_path = \"/etc/haldir/tls.crt\"\n",
        "[http]\ntls_key_path = \"/etc/haldir/tls.key\"\n",
        "[http]\ntls_cert_path = \"\"\ntls_key_path = \"/etc/haldir/tls.key\"\n",
        "[http]\ntls_cert_path = \"/etc/haldir/tls.crt\"\ntls_key_path = \"   \"\n",
    ] {
        assert!(
            HaldirConfig::from_toml(invalid).is_err(),
            "incomplete or empty native HTTP TLS paths must fail closed: {invalid:?}"
        );
    }

    let tls_ok = HaldirConfig::from_toml(
        "[http]\ntls_cert_path = \"/etc/haldir/tls.crt\"\ntls_key_path = \"/etc/haldir/tls.key\"\n",
    )
    .expect("both non-empty TLS paths must validate");
    assert_eq!(
        tls_ok.http.tls_cert_path.as_deref(),
        Some("/etc/haldir/tls.crt")
    );
    assert_eq!(
        tls_ok.http.tls_key_path.as_deref(),
        Some("/etc/haldir/tls.key")
    );

    for bad_check in [
        "[http]\ncheck_listen_addr = \"\"\n",
        "[http]\ncheck_listen_addr = \"   \"\n",
        "[http]\nadmin_listen_addr = \"127.0.0.1:9090\"\ncheck_listen_addr = \"127.0.0.1:9090\"\n",
        "[http]\nlisten_addr = \"127.0.0.1:8080\"\ncheck_listen_addr = \"127.0.0.1:8080\"\n",
    ] {
        assert!(
            HaldirConfig::from_toml(bad_check).is_err(),
            "invalid check_listen_addr must fail closed: {bad_check:?}"
        );
    }

    let split_ok = HaldirConfig::from_toml(
        "[http]\nadmin_listen_addr = \"127.0.0.1:9090\"\ncheck_listen_addr = \"127.0.0.1:9091\"\n",
    )
    .expect("distinct check_listen_addr must validate");
    assert_eq!(
        split_ok.http.check_listen_addr.as_deref(),
        Some("127.0.0.1:9091")
    );

    let eph_ok = HaldirConfig::from_toml(
        "[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\ncheck_listen_addr = \"127.0.0.1:0\"\n",
    )
    .expect("ephemeral port 0 addresses must not conflict");
    assert_eq!(
        eph_ok.http.check_listen_addr.as_deref(),
        Some("127.0.0.1:0")
    );
}

#[test]
fn test_policy_validates_alert_webhook_env_and_auth_header_env() {
    for valid in [
        "[enforce]\nalert_webhook_url_env = \"HALDIR_ALERT_URL\"\nalert_format = \"slack\"\n",
        "[enforce]\nalert_webhook_url_env = \"HALDIR_ALERT_URL\"\nalert_auth_header_env = \"HALDIR_ALERT_AUTH\"\nalert_format = \"ocsf\"\n",
        "[enforce]\nalert_webhook_url = \"https://hooks.example.com/a\"\nalert_webhook_url_env = \"HALDIR_ALERT_URL\"\nalert_format = \"discord\"\n",
    ] {
        let cfg = HaldirConfig::from_toml(valid).expect("valid alert env config");
        assert_eq!(cfg.enforce.alert_webhook_url_env.as_deref(), Some("HALDIR_ALERT_URL"));
    }

    for invalid in [
        "[enforce]\nalert_webhook_url_env = \"HALDIR_ALERT_URL\"\n",
        "[enforce]\nalert_webhook_url_env = \"HALDIR_ALERT_URL\"\nalert_format = \"pagerduty\"\n",
        "[enforce]\nalert_webhook_url_env = \"   \"\nalert_format = \"slack\"\n",
        "[enforce]\nalert_webhook_url = \"\"\nalert_webhook_url_env = \"\"\nalert_format = \"slack\"\n",
        "[enforce]\nalert_webhook_url_env = \"HALDIR_ALERT_URL\"\nalert_auth_header_env = \"  \"\nalert_format = \"ocsf\"\n",
        "[enforce]\nalert_auth_header_env = \"\"\n",
    ] {
        assert!(
            HaldirConfig::from_toml(invalid).is_err(),
            "expected invalid alert env config to fail closed: {invalid:?}"
        );
    }
}

#[test]
fn test_proxy_v2_parser_valid_truncated_and_malformed() {
    let mut v4_frame = build_proxy_v2_ipv4(
        Ipv4Addr::new(203, 0, 113, 42),
        Ipv4Addr::new(10, 0, 0, 1),
        51234,
        8080,
    );
    v4_frame.extend_from_slice(b"GET / HTTP/1.1\r\n");
    assert_eq!(
        parse_proxy_v2_header(&v4_frame),
        Ok(ProxyV2Parse::Parsed {
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))),
            consumed: 28,
        })
    );

    let v6_src: Ipv6Addr = "2001:db8::cafe".parse().unwrap();
    let v6_dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let v6_frame = build_proxy_v2_ipv6(v6_src, v6_dst, 40000, 2222);
    assert_eq!(
        parse_proxy_v2_header(&v6_frame),
        Ok(ProxyV2Parse::Parsed {
            src_ip: Some(IpAddr::V6(v6_src)),
            consumed: 52,
        })
    );

    // IPv4-mapped IPv6 inside PROXY v2 unwraps to canonical IPv4.
    let mapped_v6: Ipv6Addr = "::ffff:198.51.100.55".parse().unwrap();
    let mapped_frame = build_proxy_v2_ipv6(mapped_v6, v6_dst, 40001, 2222);
    assert_eq!(
        parse_proxy_v2_header(&mapped_frame),
        Ok(ProxyV2Parse::Parsed {
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55))),
            consumed: 52,
        })
    );

    // 7-byte truncated signature asks for more bytes.
    assert_eq!(
        parse_proxy_v2_header(&PROXY_V2_SIG[..7]),
        Ok(ProxyV2Parse::NeedMore(9))
    );

    // Plain HTTP request is immediately recognized as NotProxyV2.
    assert_eq!(
        parse_proxy_v2_header(b"GET / HTTP/1.1\r\n"),
        Ok(ProxyV2Parse::NotProxyV2)
    );

    // LOCAL command yields src_ip = None and consumes full frame.
    let mut local_frame = Vec::from(PROXY_V2_SIG);
    local_frame.push(0x20); // version 2, LOCAL
    local_frame.push(0x00); // UNSPEC
    local_frame.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        parse_proxy_v2_header(&local_frame),
        Ok(ProxyV2Parse::Parsed {
            src_ip: None,
            consumed: 16,
        })
    );

    // Corrupted version returns Malformed.
    let mut bad_ver = build_proxy_v2_ipv4(
        Ipv4Addr::new(1, 2, 3, 4),
        Ipv4Addr::new(5, 6, 7, 8),
        1,
        2,
    );
    bad_ver[12] = 0x31;
    assert_eq!(parse_proxy_v2_header(&bad_ver), Err(ProxyV2Error::Malformed));

    // Corrupted family returns Malformed.
    let mut bad_fam = build_proxy_v2_ipv4(
        Ipv4Addr::new(1, 2, 3, 4),
        Ipv4Addr::new(5, 6, 7, 8),
        1,
        2,
    );
    bad_fam[13] = 0x91;
    assert_eq!(parse_proxy_v2_header(&bad_fam), Err(ProxyV2Error::Malformed));

    // Declared payload length too short for AF_INET returns Malformed.
    let mut short_v4 = Vec::from(PROXY_V2_SIG);
    short_v4.push(0x21);
    short_v4.push(0x11);
    short_v4.extend_from_slice(&8u16.to_be_bytes());
    short_v4.extend_from_slice(&[0u8; 8]);
    assert_eq!(parse_proxy_v2_header(&short_v4), Err(ProxyV2Error::Malformed));
}

#[test]
fn test_observability_rotation_validation_and_label_helpers() {
    use haldir_core::{ActorClass, CanaryKind, ConfigError, ContainmentState, EnforcementAction};

    // Backward-compatible defaults when omitted from TOML.
    let default_cfg = HaldirConfig::from_toml("[observability]\nlog_level = \"debug\"\n")
        .expect("default observability config");
    assert_eq!(default_cfg.observability.audit_max_bytes, 50 * 1024 * 1024);
    assert_eq!(default_cfg.observability.audit_max_backups, 5);

    // Explicit bounds at valid extremes.
    let custom = HaldirConfig::from_toml(
        "[observability]\naudit_jsonl_path = \"/var/log/haldir/audit.jsonl\"\naudit_max_bytes = 1048576\naudit_max_backups = 100\n",
    )
    .expect("valid custom rotation settings");
    assert_eq!(custom.observability.audit_max_bytes, 1_048_576);
    assert_eq!(custom.observability.audit_max_backups, 100);

    let zero_backups = HaldirConfig::from_toml("[observability]\naudit_max_backups = 0\n")
        .expect("zero backups allowed (truncate in place)");
    assert_eq!(zero_backups.observability.audit_max_backups, 0);

    // Invalid rotation & empty path values fail closed.
    assert_eq!(
        HaldirConfig::from_toml("[observability]\naudit_max_bytes = 0\n"),
        Err(ConfigError::InvalidValue {
            field: "observability.audit_max_bytes",
            reason: "must be > 0",
        })
    );
    assert_eq!(
        HaldirConfig::from_toml("[observability]\naudit_max_backups = 101\n"),
        Err(ConfigError::InvalidValue {
            field: "observability.audit_max_backups",
            reason: "must be <= 100",
        })
    );
    for blank in [
        "[observability]\naudit_jsonl_path = \"\"\n",
        "[observability]\naudit_jsonl_path = \"   \"\n",
    ] {
        assert_eq!(
            HaldirConfig::from_toml(blank),
            Err(ConfigError::InvalidValue {
                field: "observability.audit_jsonl_path",
                reason: "must not be empty when set",
            })
        );
    }

    // Canonical flat SIEM label helpers.
    assert_eq!(DeploymentMode::Standalone.as_str(), "standalone");
    assert_eq!(DeploymentMode::Inline.as_str(), "inline");
    assert_eq!(DeploymentMode::ForwardAuth.as_str(), "forward_auth");
    assert_eq!(ActorClass::Unknown.as_str(), "unknown");
    assert_eq!(ActorClass::Benign.as_str(), "benign");
    assert_eq!(ActorClass::Scanner.as_str(), "scanner");
    assert_eq!(ActorClass::HumanAttacker.as_str(), "human_attacker");
    assert_eq!(ActorClass::AiAgent.as_str(), "ai_agent");
    assert_eq!(ContainmentState::PassThrough.as_str(), "pass_through");
    assert_eq!(ContainmentState::Monitored.as_str(), "monitored");
    assert_eq!(ContainmentState::DecoyStateful.as_str(), "decoy_stateful");
    assert_eq!(ContainmentState::Tarpitted.as_str(), "tarpitted");
    assert_eq!(ContainmentState::Blocked.as_str(), "blocked");
    assert_eq!(CanaryKind::Route.as_str(), "route");
    assert_eq!(CanaryKind::McpBaitTool.as_str(), "mcp_bait_tool");
    assert_eq!(
        EnforcementAction::AuditOnly {
            reason: "test".to_owned()
        }
        .action_kind(),
        "audit_only"
    );
}

proptest! {
    #[test]
    fn prop_normalize_path_never_panics_and_is_clean(raw in "\\PC{0,256}") {
        if let Ok(normalized) = normalize_path(&raw) {
            let s = normalized.as_str();
            prop_assert!(s.starts_with('/'));
            prop_assert!(!s.contains("//"));
            prop_assert!(!s.contains('\0'));
            prop_assert!(!s.split('/').any(|seg| seg == ".." || seg == "."));
            if !s.contains('%') {
                let again = normalize_path(s).unwrap();
                prop_assert_eq!(again.as_str(), s);
            }
        }
    }

    #[test]
    fn prop_parse_proxy_v2_never_panics_and_respects_bounds(buf in prop::collection::vec(any::<u8>(), 0..128)) {
        if let Ok(ProxyV2Parse::Parsed { consumed, .. }) = parse_proxy_v2_header(&buf) {
            prop_assert!(consumed >= 16);
            prop_assert!(consumed <= buf.len());
        }
    }
}

#[test]
fn storage_row_cap_has_a_default_and_rejects_values_that_would_erase_history() {
    let parse = |storage: &str| HaldirConfig::from_toml(&format!("[storage]\n{storage}"));
    assert_eq!(parse("retention_days = 30").expect("old file").storage.max_event_rows, 0);
    assert_eq!(parse("max_event_rows = 0").expect("no cap").storage.max_event_rows, 0);
    assert_eq!(parse("max_event_rows = 1000").expect("minimum").storage.max_event_rows, 1_000);
    assert!(parse("max_event_rows = 999").is_err());
}

#[test]
fn mapped_ipv6_cidrs_in_allowlist_and_trusted_proxies_match_ipv4_clients() {
    let cfg = HaldirConfig::from_toml(
        "allowlist_cidrs = [\"::ffff:10.0.0.0/104\"]\ntrusted_proxies = [\"::ffff:10.0.0.0/104\"]\n",
    )
    .expect("mapped networks load");
    let proxy: IpAddr = "10.1.2.3".parse().unwrap();
    let visitor: IpAddr = "203.0.113.8".parse().unwrap();
    let resolved = resolve_client_ip(proxy, Some("203.0.113.8"), &cfg.trusted_proxies);

    assert!(cfg.is_allowlisted(proxy), "allowlist: {:?}", cfg.allowlist_cidrs);
    assert!(cfg.is_allowlisted("::ffff:10.1.2.3".parse().unwrap()));
    assert!(!cfg.is_allowlisted("203.0.113.5".parse().unwrap()));
    assert_eq!(resolved, visitor, "trusted_proxies: {:?}", cfg.trusted_proxies);
}

#[test]
fn forwarded_addresses_are_read_with_a_port_and_brackets() {
    for (raw, read) in [
        ("203.0.113.9", Some("203.0.113.9")),
        (" 203.0.113.9:50123 ", Some("203.0.113.9")),
        ("2001:db8::9", Some("2001:db8::9")),
        ("[2001:db8::9]", Some("2001:db8::9")),
        ("[2001:db8::9]:50123", Some("2001:db8::9")),
        ("[::ffff:203.0.113.9]:50123", Some("203.0.113.9")),
        ("", None),
        ("unknown", None),
        ("203.0.113.9:", None),
        ("203.0.113.9:70000", None),
        ("203.0.113.9:80:80", None),
        ("203.0.113.9 198.51.100.1", None),
        ("[203.0.113.9]", None),
        ("[2001:db8::9", None),
        ("shop.example:443", None),
    ] {
        assert_eq!(parse_forwarded_ip(raw), read.map(|ip| ip.parse().unwrap()), "{raw:?}");
    }

    let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
    let resolve = |header| resolve_client_ip("10.0.0.1".parse().unwrap(), Some(header), &trusted).to_string();
    assert_eq!(resolve("203.0.113.9:50123, 10.0.0.4"), "203.0.113.9");
    // What a visitor wrote stands further left than the address that the proxy added.
    assert_eq!(resolve("198.51.100.1:1, 203.0.113.9:50123, 10.0.0.4:443"), "203.0.113.9");
    assert_eq!(resolve("198.51.100.1, unknown, 10.0.0.4"), "10.0.0.4", "an unreadable hop ends the search");
}

#[test]
fn mapped_ipv6_peer_cidrs_are_read_as_the_ipv4_networks_they_name() {
    let peers = |list: &str| {
        let text = format!("[http]\npeer_allowed_cidrs = [{list}]\n");
        let nets = HaldirConfig::from_toml(&text).expect("peer networks load").http.peer_allowed_cidrs;
        nets.iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    assert_eq!(peers("\"::ffff:192.0.2.0/120\", \"::ffff:192.0.2.7/128\""), ["192.0.2.0/24", "192.0.2.7/32"]);
    let native = ["192.0.2.1/24", "2001:db8::1/64", "::ffff:0.0.0.0/95"];
    assert_eq!(peers(&native.map(|n| format!("\"{n}\"")).join(", ")), native, "other networks stay as written");
}

#[test]
fn native_networks_in_policy_lists_stay_as_written() {
    let cfg = HaldirConfig::from_toml(
        "allowlist_cidrs = [\"127.0.0.1/8\", \"2001:db8::1/32\", \"::ffff:0:0/95\"]\ntrusted_proxies = [\"127.0.0.1/8\", \"2001:db8::1/64\"]\n",
    )
    .expect("native networks load");
    let nets = |list: &[&str]| list.iter().map(|n| n.parse::<IpNet>().unwrap()).collect::<Vec<_>>();
    assert_eq!(cfg.allowlist_cidrs, nets(&["127.0.0.1/8", "2001:db8::1/32", "::ffff:0:0/95"]));
    assert_eq!(cfg.trusted_proxies, nets(&["127.0.0.1/8", "2001:db8::1/64"]));
}

/// `/` in `exclude_paths` switches the WAF off. That is allowed, but nobody was told.
#[test]
fn excluding_the_whole_site_from_the_waf_is_reported() {
    let notices = |waf: &str| {
        let cfg = HaldirConfig::from_toml(&format!("[waf]\n{waf}\n")).expect("config");
        cfg.notices().into_iter().map(|(section, _)| section).collect::<Vec<_>>()
    };
    assert_eq!(notices("enabled = true\nexclude_paths = [\"/health\", \"/\"]"), ["waf"]);
    assert_eq!(notices("enabled = true\nexclude_paths = [\"/a/..\"]"), ["waf"]);
    assert!(notices("enabled = true\nexclude_paths = [\"/health\", \"/wp-admin/\"]").is_empty());
    assert!(notices("enabled = false\nexclude_paths = [\"/\"]").is_empty());
}

#[test]
fn test_client_ip_header_is_one_of_three_or_unset() {
    assert_eq!(HaldirConfig::default().http.client_ip_header, None);
    for name in ["X-Haldir-Client-IP", "X-Forwarded-For", "x-real-ip"] {
        let cfg = HaldirConfig::from_toml(&format!("[http]\nclient_ip_header = \"{name}\"\n")).expect(name);
        assert_eq!(cfg.http.client_ip_header.as_deref(), Some(name));
    }
    // With a misspelt name all visitors would be one.
    for name in ["", " X-Real-IP", "X-Forwared-For", "Forwarded"] {
        let err = HaldirConfig::from_toml(&format!("[http]\nclient_ip_header = \"{name}\"\n")).expect_err(name);
        assert!(err.to_string().contains("http.client_ip_header"), "{name}: {err}");
    }
}
