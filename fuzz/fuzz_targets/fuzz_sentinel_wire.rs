#![no_main]

use haldir_core::sentinel::{SentinelVerdictDecision, validate_sentinel_verdict};
use haldir_core::{EnforcementAction, HaldirConfig, SentinelConfig, SentinelMode};
use haldir_sentinel_proto::features::{Q8_MAX, Q8_MIN, RawRequestView, extract_static_features};
use haldir_sentinel_proto::window_ring::RingWindow;
use haldir_sentinel_proto::wire::{
    SentinelEventFrame, SentinelHeartbeatFrame, SentinelVerdictFrame, sign_verdict_mac,
    verify_verdict_mac,
};
use libfuzzer_sys::fuzz_target;

const METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];

fuzz_target!(|data: &[u8]| {
    let mut cfg = HaldirConfig {
        shadow_mode: false,
        nat_safe_inline_blocking: data.first().is_some_and(|b| b & 1 == 1),
        ..HaldirConfig::default()
    };
    cfg.sentinel = SentinelConfig {
        enabled: true,
        mode: SentinelMode::Tarpit,
        anomaly_enforce: data.first().is_some_and(|b| b & 2 != 0),
        ..SentinelConfig::default()
    };

    if let Ok(event) = SentinelEventFrame::decode(data) {
        assert_eq!(event.encode().as_slice(), data);
        let mut ring = RingWindow::new();
        ring.push(&event);
        let (seq, summary, count) = ring.materialize();
        assert_eq!(count, 1);
        for val in &seq[0] {
            assert!(*val >= Q8_MIN && *val <= Q8_MAX);
        }
        assert!(summary.iter().all(|v| v.is_finite()));
    }

    if let Ok(mut verdict) = SentinelVerdictFrame::decode(data) {
        assert_eq!(verdict.encode().as_slice(), data);
        let secret = b"fuzz-sentinel-mac-secret";
        let _ = verify_verdict_mac(secret, &verdict);
        verdict.mac_blake3 = sign_verdict_mac(secret, &verdict);
        assert!(verify_verdict_mac(secret, &verdict));

        if let SentinelVerdictDecision::EnforceTarpit { action, .. } =
            validate_sentinel_verdict(&verdict, &cfg, verdict.ts_ms)
        {
            assert!(matches!(
                action,
                EnforcementAction::TarpitIp { .. } | EnforcementAction::TarpitCidr { .. }
            ));
        }
    }

    if let Ok(hb) = SentinelHeartbeatFrame::decode(data) {
        assert_eq!(hb.encode().as_slice(), data);
    }

    let flags = data.first().copied().unwrap_or(0);
    let method = METHODS[usize::from(flags) % METHODS.len()];
    let text = String::from_utf8_lossy(data.get(1..).unwrap_or(&[]));
    let mut lines = text.lines();
    let path = lines.next().unwrap_or("/");
    let query = lines.next().filter(|q| !q.is_empty());
    let mut headers = Vec::with_capacity(16);
    for line in lines.take(16) {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim(), v.trim()));
        }
    }
    let extracted = extract_static_features(&RawRequestView {
        method,
        path,
        query,
        host: Some("example.com"),
        allowed_origin: Some("https://example.com"),
        headers: &headers,
    });
    for &val in &extracted.static_features {
        assert!(val >= Q8_MIN && val <= Q8_MAX);
    }
});
