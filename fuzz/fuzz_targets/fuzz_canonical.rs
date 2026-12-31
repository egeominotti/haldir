#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use haldir_core::{
    CanonicalError, MAX_AUDIT_PATH_BYTES, audit_safe_path, canonical_ip,
    contains_encoded_or_raw_null, normalize_path, normalize_path_cow, parse_forwarded_ip,
};
use libfuzzer_sys::fuzz_target;

fn exercise(input: &str) {
    let has_null = contains_encoded_or_raw_null(input);
    let owned = normalize_path(input);
    let cow = normalize_path_cow(input);

    match (&owned, &cow) {
        (Ok(o), Ok(c)) => {
            assert_eq!(o.as_str(), c.as_ref());
            assert!(o.as_str().starts_with('/'));
            assert!(!o.as_str().as_bytes().contains(&0));
        }
        (Err(e1), Err(e2)) => assert_eq!(e1, e2),
        _ => panic!("normalize_path and normalize_path_cow diverged"),
    }

    let logged = audit_safe_path(input);
    assert!(logged.len() <= MAX_AUDIT_PATH_BYTES);
    assert!(!logged.contains(['?', '#']) && !logged.chars().any(char::is_control));

    if has_null {
        assert_eq!(owned, Err(CanonicalError::NullByte));
    }

    if let Some(ip) = parse_forwarded_ip(input) {
        assert_eq!(ip, canonical_ip(ip));
        if let IpAddr::V6(v6) = ip {
            assert!(v6.to_ipv4_mapped().is_none());
        }
        assert_eq!(parse_forwarded_ip(&ip.to_string()), Some(ip));
        if let IpAddr::V4(v4) = ip {
            let mapped = v4.to_ipv6_mapped();
            assert_eq!(parse_forwarded_ip(&mapped.to_string()), Some(IpAddr::V4(v4)));
            assert_eq!(parse_forwarded_ip(&format!("[{mapped}]")), Some(IpAddr::V4(v4)));
            assert_eq!(parse_forwarded_ip(&format!("[{mapped}]:443")), Some(IpAddr::V4(v4)));
        }
    }
}

fn exercise_forwarded_ip_canonicalization(data: &[u8]) {
    let port = data
        .get(4..6)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(443, u16::from_be_bytes);

    if let Some(&[a, b, c, d]) = data.get(..4) {
        let v4 = Ipv4Addr::new(a, b, c, d);
        let mapped = v4.to_ipv6_mapped();
        let hex_mapped = format!(
            "::ffff:{:04x}:{:04x}",
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d]),
        );
        for candidate in [
            format!("{v4}"),
            format!("{v4}:{port}"),
            format!(" {mapped} "),
            format!("[{mapped}]"),
            format!("[{mapped}]:{port}"),
            hex_mapped.clone(),
            format!("[{hex_mapped}]"),
            format!("[{hex_mapped}]:{port}"),
        ] {
            assert_eq!(parse_forwarded_ip(&candidate), Some(IpAddr::V4(v4)));
        }
    }

    if let Some(v6_bytes) = data.get(..16).and_then(|s| <[u8; 16]>::try_from(s).ok()) {
        let v6 = Ipv6Addr::from(v6_bytes);
        let expected = canonical_ip(IpAddr::V6(v6));
        assert_eq!(parse_forwarded_ip(&v6.to_string()), Some(expected));
        assert_eq!(parse_forwarded_ip(&format!("[{v6}]")), Some(expected));
        assert_eq!(parse_forwarded_ip(&format!("[{v6}]:{port}")), Some(expected));
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(exact) = std::str::from_utf8(data) {
        exercise(exact);
    }
    let lossy = String::from_utf8_lossy(data);
    exercise(&lossy);
    exercise_forwarded_ip_canonicalization(data);
});
