#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use haldir_core::{
    AdaptiveRateGuard, LoginAttemptGuard, LoginPathClass, MAX_LOGIN_TRACKED_IPS,
    MAX_RATE_TRACKED_IPS, MAX_SCRIPT_PROBE_IPS, ScriptProbeGuard, WafConfig, WafRequestView,
    classify_login_submission, inspect_request, is_inline_404_probe_path, is_path_excluded,
    is_probeable_script_path, is_suspicious_secret_path, script_probe_path_hash,
};
use libfuzzer_sys::fuzz_target;

const METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];
const CONTENT_TYPES: [Option<&str>; 8] = [
    None,
    Some("application/json"),
    Some("application/x-www-form-urlencoded"),
    Some("text/plain; charset=utf-8"),
    Some("application/vnd.api+json"),
    Some("image/png"),
    Some("image/svg+xml"),
    Some("multipart/form-data; boundary=fuzz"),
];

fuzz_target!(|data: &[u8]| {
    let flags = data.first().copied().unwrap_or(0);
    let rest = data.get(1..).unwrap_or(&[]);

    let method = METHODS[usize::from(flags & 0x07) % METHODS.len()];
    let is_http10 = (flags & 0x08) != 0;
    let content_type = CONTENT_TYPES[usize::from((flags >> 4) & 0x07)];

    let split_pos = rest
        .windows(2)
        .position(|w| w == b"\0\0")
        .unwrap_or(rest.len());
    let head_bytes = rest.get(..split_pos).unwrap_or(&[]);
    let body_bytes = rest.get(split_pos.saturating_add(2)..);

    let head_text = String::from_utf8_lossy(head_bytes);
    let mut lines = head_text.lines();
    let path = lines.next().unwrap_or("/");
    let query = lines.next().filter(|q| !q.is_empty());

    let mut headers: Vec<(&str, &str)> = Vec::with_capacity(18);
    if let Some(ct) = content_type {
        headers.push(("content-type", ct));
    }
    for line in lines.take(16) {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim(), v.trim()));
        }
    }

    let exclude_paths = vec!["/api/editor".to_owned(), "/health".to_owned()];
    let _ = is_path_excluded(path, &exclude_paths);
    let _ = is_probeable_script_path(path, None);
    let _ = is_inline_404_probe_path(path);
    let _ = is_suspicious_secret_path(path);
    let path_hash = script_probe_path_hash(path);

    let mut cfg = WafConfig {
        enabled: true,
        ..WafConfig::default()
    };
    let login_class = classify_login_submission(&cfg, "POST", path);
    assert!(classify_login_submission(&cfg, "GET", path).is_none());
    let view = WafRequestView {
        method,
        path,
        query,
        headers: &headers,
        body: body_bytes,
        is_http10,
    };
    if let Some(finding) = inspect_request(&cfg, &view) {
        assert!(!finding.kind.as_str().is_empty());
        assert!(!finding.fingerprint.is_empty());
        assert!(!finding.location.is_empty());
    }

    // The same body as packed data and in another character set.
    for label in [("content-encoding", "deflate"), ("content-type", "text/plain; charset=utf-7")] {
        let _ = inspect_request(&cfg, &WafRequestView { method: "POST", headers: &[label], ..view });
    }

    cfg.exclude_paths = exclude_paths;
    if is_path_excluded(path, &cfg.exclude_paths) {
        assert!(inspect_request(&cfg, &view).is_none());
    }

    let mut guard = AdaptiveRateGuard::new();
    let mut probe_guard = ScriptProbeGuard::new();
    let mut login_guard = LoginAttemptGuard::new();
    let login_class = login_class.unwrap_or(LoginPathClass::Enforced);
    let mut now_ms: u64 = 1_000_000;
    for (idx, chunk) in rest.chunks(5).take(64).enumerate() {
        let a = chunk.first().copied().unwrap_or(1);
        let b = chunk.get(1).copied().unwrap_or(2);
        let c = chunk.get(2).copied().unwrap_or(3);
        let d = chunk.get(3).copied().unwrap_or(4);
        let step = u64::from(chunk.get(4).copied().unwrap_or(0)).saturating_mul(500);
        now_ms = now_ms.saturating_add(step);
        let ip = if idx % 3 == 0 {
            IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0x0db8,
                0,
                0,
                0,
                0,
                u16::from_be_bytes([a, b]),
                u16::from_be_bytes([c, d]),
            ))
        } else {
            IpAddr::V4(Ipv4Addr::new(a, b, c, d))
        };
        let limit_rpm = u32::from(d % 16);
        let _ = guard.check_and_record(ip, now_ms, limit_rpm);
        assert!(guard.tracked_ips() <= MAX_RATE_TRACKED_IPS);
        let _ = probe_guard.check_and_record(ip, path_hash ^ u64::from(a), now_ms, limit_rpm);
        assert!(probe_guard.tracked_ips() <= MAX_SCRIPT_PROBE_IPS);
        assert!(login_guard.record(login_class, ip, now_ms) >= 1);
        assert!(login_guard.tracked_ips(login_class) <= MAX_LOGIN_TRACKED_IPS);
    }
});
