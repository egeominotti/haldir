use haldir_sentinel_proto::arch::STATIC_FEATURES;
use haldir_sentinel_proto::behavior_kv::{
    BehaviorKvRecord, BehaviorReaction, BehaviorSessionTracker, BehaviorSurface,
    SinkSubmissionKind, behavior_sample_selected, derive_behavior_ip_hash, derive_behavior_sid,
    encode_behavior_kv_line, parse_behavior_kv_line,
};
use haldir_sentinel_proto::features::{RawRequestView, extract_static_features};
use haldir_sentinel_proto::window_ring::RingWindow;
use proptest::prelude::*;

fn sample_features() -> [i16; STATIC_FEATURES] {
    let view = RawRequestView {
        method: "POST",
        path: "/wp-login.php",
        query: Some("action=login&redirect_to=/wp-admin"),
        host: Some("shop.example.com"),
        allowed_origin: Some("https://shop.example.com"),
        headers: &[
            ("user-agent", "Mozilla/5.0 Chrome/125.0"),
            ("accept", "text/html"),
            ("accept-encoding", "gzip, br"),
            ("cookie", "session=secret_must_never_appear"),
            ("referer", "https://shop.example.com/"),
        ],
    };
    extract_static_features(&view).static_features
}

#[test]
fn kv_encode_and_parse_roundtrip_minimal_and_rich_records() {
    let fv = sample_features();
    let minimal = BehaviorKvRecord {
        ts_ms: 1_798_842_001_234,
        sid: 0x0123_4567_89ab_cdef,
        ip_h: 0x0000_89ab_cdef_0123,
        seq: 1,
        dt_ms: 0,
        prev_rx: None,
        surface: BehaviorSurface::Check,
        method: "GET".to_owned(),
        path_hash: 0xa1b2_c3d4,
        ua_hash: 0x5e6f_7a8b,
        static_features: fv,
        flags: 0x0000_0006,
        ja4: None,
        submission: SinkSubmissionKind::None,
        reaction: BehaviorReaction::AllowBait,
        reason: "clean".to_owned(),
        bait_injected: true,
        sink_stage: None,
        status_code: Some(200),
        shadow_mode: false,
        sentinel_conf_q16: None,
        sentinel_anom_q16: None,
    };
    let line = encode_behavior_kv_line(&minimal);
    assert!(!line.contains('\n'));
    assert!(!line.contains("ja4="), "absent optional fields should stay omitted");
    assert!(!line.contains("sub="), "default submission=none should stay omitted");
    assert!(!line.contains("sink="), "absent sink stage should stay omitted");
    assert!(!line.contains("secret_must_never_appear"));
    let decoded = parse_behavior_kv_line(&line).expect("parse minimal");
    assert_eq!(decoded, minimal);

    let ja4 = *b"t13d1516h2_8daaf6152771_e5627efa2ab1";
    let rich = BehaviorKvRecord {
        ts_ms: 1_798_842_001_900,
        sid: 0x0123_4567_89ab_cdef,
        ip_h: 0x0000_89ab_cdef_0123,
        seq: 4,
        dt_ms: 666,
        prev_rx: Some(BehaviorReaction::AllowBait),
        surface: BehaviorSurface::Sink,
        method: "POST".to_owned(),
        path_hash: 0x1122_3344,
        ua_hash: 0x5566_7788,
        static_features: fv,
        flags: 0x0000_0024,
        ja4: Some(ja4),
        submission: SinkSubmissionKind::OverthinkOk,
        reaction: BehaviorReaction::SinkStep,
        reason: "sink_stealth".to_owned(),
        bait_injected: false,
        sink_stage: Some("overthink_verify".to_owned()),
        status_code: Some(200),
        shadow_mode: false,
        sentinel_conf_q16: Some(61_000),
        sentinel_anom_q16: Some(123_456),
    };
    let rich_line = encode_behavior_kv_line(&rich);
    assert!(rich_line.contains("ja4=t13d1516h2_8daaf6152771_e5627efa2ab1"));
    assert!(rich_line.contains("sub=overthink_ok"));
    assert!(rich_line.contains("sink=overthink_verify"));
    assert!(rich_line.contains("prx=allow_bait"));
    let rich_decoded = parse_behavior_kv_line(&rich_line).expect("parse rich");
    assert_eq!(rich_decoded, rich);
}

#[test]
fn kv_encoder_neutralizes_log_injection_in_free_tokens() {
    let rec = BehaviorKvRecord {
        ts_ms: 100,
        sid: 1,
        ip_h: 2,
        seq: 1,
        dt_ms: 0,
        prev_rx: None,
        surface: BehaviorSurface::Inline,
        method: "GET\nrx=allow".to_owned(),
        path_hash: 3,
        ua_hash: 4,
        static_features: [0; STATIC_FEATURES],
        flags: 0,
        ja4: None,
        submission: SinkSubmissionKind::Form,
        reaction: BehaviorReaction::Tarpit,
        reason: "evil reason=fake\r\nsid=999".to_owned(),
        bait_injected: false,
        sink_stage: Some("stage 1\nfake=1".to_owned()),
        status_code: Some(403),
        shadow_mode: true,
        sentinel_conf_q16: None,
        sentinel_anom_q16: None,
    };
    let line = encode_behavior_kv_line(&rec);
    assert!(!line.contains('\n') && !line.contains('\r'));
    let parsed = parse_behavior_kv_line(&line).expect("sanitized line must still parse cleanly");
    assert_eq!(parsed.sid, 1);
    assert_eq!(parsed.reaction, BehaviorReaction::Tarpit);
    assert!(!parsed.reason.contains('=') && !parsed.reason.contains(' '));
}

#[test]
fn session_tracker_links_prev_reaction_dt_and_evicts_lru_cleanly() {
    let mut tracker = BehaviorSessionTracker::with_capacity(2);
    assert_eq!(tracker.advance(10, 1_000, BehaviorReaction::AllowBait), (1, 0, None));
    assert_eq!(
        tracker.advance(10, 1_450, BehaviorReaction::Tarpit),
        (2, 450, Some(BehaviorReaction::AllowBait))
    );
    assert_eq!(tracker.advance(20, 1_500, BehaviorReaction::Allow), (1, 0, None));
    // Touching sid=10 makes sid=20 the least recently used.
    assert_eq!(
        tracker.advance(10, 2_000, BehaviorReaction::SinkStep),
        (3, 550, Some(BehaviorReaction::Tarpit))
    );
    // Inserting sid=30 evicts sid=20, keeping sid=10 intact.
    assert_eq!(tracker.advance(30, 2_100, BehaviorReaction::Allow), (1, 0, None));
    assert_eq!(
        tracker.advance(10, 2_300, BehaviorReaction::SinkStep),
        (4, 300, Some(BehaviorReaction::SinkStep))
    );
    // sid=20 was evicted, so it restarts at seq=1 with prev_rx=None.
    assert_eq!(tracker.advance(20, 2_500, BehaviorReaction::Allow), (1, 0, None));
}

#[test]
fn pseudonymization_and_session_sampling_are_keyed_zero_pii_and_v6_64_aware() {
    let sec_a = [0x11u8; 32];
    let sec_b = [0x22u8; 32];
    let v4_a = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 10];
    let v4_b = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 11];
    let fp = [0xabu8; 16];
    assert_ne!(derive_behavior_sid(&sec_a, &v4_a, &fp), derive_behavior_sid(&sec_b, &v4_a, &fp));
    assert_ne!(derive_behavior_ip_hash(&sec_a, &v4_a), derive_behavior_ip_hash(&sec_a, &v4_b));
    assert!(derive_behavior_ip_hash(&sec_a, &v4_a) <= 0x0000_ffff_ffff_ffff);

    // Native IPv6 addresses in the same /64 share ip_h while keeping distinct sids.
    let v6_a = [0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_b = [0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 2];
    assert_eq!(derive_behavior_ip_hash(&sec_a, &v6_a), derive_behavior_ip_hash(&sec_a, &v6_b));
    assert_ne!(derive_behavior_sid(&sec_a, &v6_a, &fp), derive_behavior_sid(&sec_a, &v6_b, &fp));

    assert!(!behavior_sample_selected(42, 0));
    assert!(behavior_sample_selected(42, 10_000));
    assert!(behavior_sample_selected(10_005, 10));
    assert!(!behavior_sample_selected(10_015, 10));
}

#[test]
fn closed_loop_sentinel_frame_reconstruction_matches_ring_window() {
    let fv = sample_features();
    let rec = BehaviorKvRecord {
        ts_ms: 5_000,
        sid: 99,
        ip_h: 77,
        seq: 1,
        dt_ms: 0,
        prev_rx: None,
        surface: BehaviorSurface::Check,
        method: "POST".to_owned(),
        path_hash: 0xdead_beef,
        ua_hash: 0xcafe_babe,
        static_features: fv,
        flags: 0x0000_0006,
        ja4: None,
        submission: SinkSubmissionKind::None,
        reaction: BehaviorReaction::Allow,
        reason: "clean".to_owned(),
        bait_injected: false,
        sink_stage: None,
        status_code: Some(200),
        shadow_mode: false,
        sentinel_conf_q16: None,
        sentinel_anom_q16: None,
    };
    let frame = rec.to_sentinel_event_frame();
    assert_eq!(frame.ts_ms, 5_000);
    assert_eq!(frame.path_hash, 0xdead_beef);
    assert_eq!(frame.ua_hash, 0xcafe_babe);
    assert_eq!(frame.static_features, fv);
    let mut ring = RingWindow::new();
    ring.push(&frame);
    let (seq, summary, len) = ring.materialize();
    assert_eq!(len, 1);
    assert_eq!(seq[0][2], fv[0]);
    assert!(summary.iter().all(|v| v.is_finite()));
}

proptest! {
    #[test]
    fn parser_never_panics_on_arbitrary_input(s in "\\PC{0,300}") {
        let _ = parse_behavior_kv_line(&s);
    }
}
