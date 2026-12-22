use proptest::prelude::*;

use haldir_sentinel_proto::arch::{
    EVENT_FEATURES, EXPECTED_PARAM_COUNT, MAX_TENSORS, SUMMARY_FEATURES, TENSOR_SPECS, TensorId,
    WINDOW_LEN,
};
use haldir_sentinel_proto::features::{
    FLAG_HAS_QUERY, FLAG_MISSING_UA, FLAG_NON_GET_METHOD, FLAG_PATH_INVALID, FLAG_STATUS_4XX,
    FLAG_STATUS_404, FLAG_STATUS_AUTH_ERR, FLAG_UA_COHERENCE_MISMATCH, Q8_MAX, Q8_MIN, Q8_ONE,
    RawRequestView, STATUS_FLAGS_MASK, apply_response_status_flags, extract_static_features,
    is_proxy_injected_header, log2_q8, shannon_entropy_q8, status_flags_for_http_code,
};
use haldir_sentinel_proto::hmdl_format::{
    HMDL_ARCH_V1, HMDL_FLAG_INT8_PER_CHANNEL, HMDL_HEADER_LEN, HMDL_MAGIC, HMDL_SIG_DOMAIN,
    HMDL_TENSOR_DESC_LEN, HMDL_VERSION, HmdlFormatError, HmdlHeader, MAX_HMDL_BYTES,
    ML_DSA_65_SIG_LEN, append_hmdl_signature, compute_payload_blake3, parse_hmdl_envelope,
    parse_hmdl_header_and_sig, serialize_hmdl_unsigned,
};
use haldir_sentinel_proto::window_ring::RingWindow;
use haldir_sentinel_proto::wire::{
    EVENT_FRAME_LEN, HEARTBEAT_FRAME_LEN, SentinelClass, SentinelEventFrame,
    SentinelHeartbeatFrame, SentinelVerdictFrame, TargetScope, VERDICT_FRAME_LEN, VerdictTrigger,
    WireError, sign_verdict_mac, verify_verdict_mac,
};

fn build_valid_header() -> HmdlHeader {
    HmdlHeader {
        magic: HMDL_MAGIC,
        version: HMDL_VERSION,
        arch_id: HMDL_ARCH_V1,
        flags: HMDL_FLAG_INT8_PER_CHANNEL,
        created_unix_secs: 1_766_340_000,
        param_count: EXPECTED_PARAM_COUNT as u32,
        tensor_count: TENSOR_SPECS.len() as u32,
        payload_len: 0,
        model_id: [0xA5; 16],
        tarpit_prob_q16: 60_292,
        shadow_prob_q16: 49_152,
        anomaly_mse_q16: 65_536,
        min_window_events: 6,
        eval_stride: 4,
        reserved: [0; 18],
        payload_blake3: [0; 32],
    }
}

fn build_valid_hmdl_bytes() -> Vec<u8> {
    let owned: Vec<(TensorId, Vec<u8>)> = TENSOR_SPECS
        .iter()
        .enumerate()
        .map(|(idx, spec)| {
            let len = spec.byte_len().expect("spec byte_len must be defined");
            (spec.id, vec![(idx as u8).wrapping_mul(3); len])
        })
        .collect();
    let refs: Vec<(TensorId, &[u8])> = owned
        .iter()
        .map(|(id, bytes)| (*id, bytes.as_slice()))
        .collect();
    let unsigned =
        serialize_hmdl_unsigned(&build_valid_header(), &refs).expect("serialize unsigned");
    append_hmdl_signature(unsigned, &[0x42; ML_DSA_65_SIG_LEN]).expect("append sig")
}

#[test]
fn test_arch_tensor_specs_exact_param_count() {
    assert_eq!(TENSOR_SPECS.len(), 53);
    assert!(TENSOR_SPECS.len() <= MAX_TENSORS);
    assert_eq!(EXPECTED_PARAM_COUNT, 2_098_548);
    let mut learned_sum = 0usize;
    for (idx, spec) in TENSOR_SPECS.iter().enumerate() {
        assert_eq!(spec.id.as_u16() as usize, idx);
        assert_eq!(TensorId::from_u16(idx as u16), Some(spec.id));
        let elems = spec.elem_count().expect("valid element count");
        assert!(elems > 0);
        let bytes = spec.byte_len().expect("valid byte len");
        assert_eq!(bytes, elems * spec.dtype.byte_size());
        if spec.is_learned_param {
            learned_sum += elems;
        }
    }
    assert_eq!(learned_sum, EXPECTED_PARAM_COUNT);
    assert_eq!(TensorId::from_u16(53), None);
}

#[test]
fn test_event_verdict_heartbeat_exact_wire_sizes_and_roundtrip() {
    assert_eq!(EVENT_FRAME_LEN, 112);
    assert_eq!(VERDICT_FRAME_LEN, 92);
    assert_eq!(HEARTBEAT_FRAME_LEN, 16);

    let event = SentinelEventFrame {
        ts_ms: 1_766_340_000_123,
        actor_ip: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        session_fp: [0xAB; 16],
        path_hash: 0xDEAD_BEEF,
        ua_hash: 0xCAFE_BABE,
        static_features: core::array::from_fn(|i| (i as i16) * 16 - 100),
        flags: FLAG_HAS_QUERY | FLAG_NON_GET_METHOD,
    };
    let event_bytes = event.encode();
    assert_eq!(event_bytes.len(), 112);
    assert_eq!(SentinelEventFrame::decode(&event_bytes), Ok(event));

    let mut bad_magic = event_bytes;
    bad_magic[0] ^= 0x01;
    assert_eq!(
        SentinelEventFrame::decode(&bad_magic),
        Err(WireError::InvalidMagic)
    );
    let mut bad_ver = event_bytes;
    bad_ver[2] = 2;
    assert_eq!(
        SentinelEventFrame::decode(&bad_ver),
        Err(WireError::InvalidVersion)
    );
    let mut bad_res = event_bytes;
    bad_res[111] = 1;
    assert_eq!(
        SentinelEventFrame::decode(&bad_res),
        Err(WireError::NonZeroReserved)
    );
    assert_eq!(
        SentinelEventFrame::decode(&event_bytes[..111]),
        Err(WireError::InvalidLength)
    );

    let secret = b"sentinel-unit-test-secret-0123456789";
    let mut verdict = SentinelVerdictFrame {
        ts_ms: 1_766_340_000_999,
        actor_ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        session_fp: [0x55; 16],
        predicted_class: SentinelClass::StealthAiAgent,
        confidence_q16: 61_000,
        anomaly_mse_q16: 123_456,
        window_events: 12,
        trigger_kind: VerdictTrigger::Both,
        target_scope: TargetScope::Session,
        model_id_prefix: [1, 2, 3, 4],
        mac_blake3: [0; 32],
    };
    verdict.mac_blake3 = sign_verdict_mac(secret, &verdict);
    let verdict_bytes = verdict.encode();
    assert_eq!(verdict_bytes.len(), 92);
    let decoded = SentinelVerdictFrame::decode(&verdict_bytes).expect("decode verdict");
    assert_eq!(decoded, verdict);
    assert!(verify_verdict_mac(secret, &decoded));

    let mut tampered_mac = decoded;
    tampered_mac.mac_blake3[0] ^= 0x01;
    assert!(!verify_verdict_mac(secret, &tampered_mac));
    let mut tampered_class = decoded;
    tampered_class.predicted_class = SentinelClass::Benign;
    assert!(!verify_verdict_mac(secret, &tampered_class));

    let hb = SentinelHeartbeatFrame {
        ts_ms: 1_766_340_001_000,
    };
    let hb_bytes = hb.encode();
    assert_eq!(hb_bytes.len(), 16);
    assert_eq!(SentinelHeartbeatFrame::decode(&hb_bytes), Ok(hb));
}

#[test]
fn test_proxy_invariant_features_match_caddy_vs_forward_auth() {
    for h in [
        "X-Forwarded-For",
        "X-Forwarded-Proto",
        "X-Haldir-Client-IP",
        "Cf-Ray",
        "CF-Connecting-IP",
        "Cdn-Loop",
        "Via",
        "X-Real-IP",
        "X-Original-URI",
        "Connection",
        "Host",
        "X-Request-Id",
        "Link",
    ] {
        assert!(is_proxy_injected_header(h), "expected proxy header: {h}");
    }
    assert!(!is_proxy_injected_header("User-Agent"));
    assert!(!is_proxy_injected_header("Sec-Fetch-Site"));

    let clean_headers = [
        ("Host", "shop.example"),
        ("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"),
        ("Accept", "text/html,application/xhtml+xml"),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        ("Accept-Language", "en-US,en;q=0.9"),
        ("Referer", "https://shop.example/products"),
        ("Cookie", "PRESENT"),
        ("Sec-Fetch-Site", "same-origin"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-Dest", "document"),
        ("Sec-Ch-Ua", "\"Chromium\";v=\"131\""),
        ("Authorization", "PRESENT"),
    ];
    let proxied_headers = [
        ("Host", "shop.example"),
        ("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"),
        ("Accept", "text/html,application/xhtml+xml"),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        ("Accept-Language", "en-US,en;q=0.9"),
        ("Referer", "https://shop.example/products"),
        ("Cookie", "session=real-secret-value; cart=42"),
        ("Sec-Fetch-Site", "same-origin"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-Dest", "document"),
        ("Sec-Ch-Ua", "\"Chromium\";v=\"131\""),
        ("Authorization", "Bearer top-secret-token"),
        ("X-Forwarded-For", "203.0.113.10"),
        ("X-Haldir-Client-IP", "203.0.113.10"),
        ("Cf-Ray", "8f1234567890abcd-MXP"),
        ("Cdn-Loop", "cloudflare"),
        ("Via", "1.1 Caddy"),
        ("X-Real-IP", "203.0.113.10"),
        ("X-Original-URI", "/products/item-42?ref=nav"),
        ("Connection", "keep-alive"),
    ];

    let caddy = extract_static_features(&RawRequestView {
        method: "GET",
        path: "/products/item-42",
        query: Some("ref=nav"),
        host: Some("shop.example"),
        allowed_origin: Some("https://shop.example"),
        headers: &clean_headers,
    });
    let forward_auth = extract_static_features(&RawRequestView {
        method: "GET",
        path: "/products/item-42",
        query: Some("ref=nav"),
        host: Some("shop.example"),
        allowed_origin: Some("https://shop.example"),
        headers: &proxied_headers,
    });

    assert_eq!(caddy, forward_auth);
    assert_eq!(caddy.static_features[10], 256); // has_referer
    assert_eq!(caddy.static_features[11], 256); // referer_same_origin
    assert_eq!(caddy.static_features[12], 256); // has_cookie
    assert_eq!(caddy.static_features[13], 11 * 64); // 11 non-proxy client headers (count / 4.0)
    assert_eq!(caddy.static_features[16], 4 * 256); // sec_fetch_coherence
    assert_eq!(caddy.static_features[22], 2 * 256); // Authorization only
    assert_eq!(caddy.canonical_flags, FLAG_HAS_QUERY);
}

#[test]
fn test_feature_extractor_extremes_clamped_no_panic() {
    assert_eq!(log2_q8(0), 0);
    assert_eq!(log2_q8(1), 0);
    assert_eq!(log2_q8(2), 256);
    assert_eq!(log2_q8(u64::MAX), Q8_MAX);
    assert_eq!(shannon_entropy_q8(b""), 0);
    assert_eq!(shannon_entropy_q8(b"aaaa"), 0);
    assert!(shannon_entropy_q8(b"\x00\x01\x02\x03") > 500);

    let empty = extract_static_features(&RawRequestView {
        method: "POST",
        path: "",
        query: None,
        host: None,
        allowed_origin: None,
        headers: &[],
    });
    assert_eq!(
        empty.canonical_flags,
        FLAG_PATH_INVALID | FLAG_NON_GET_METHOD | FLAG_MISSING_UA
    );
    assert!(empty.static_features.iter().all(|&v| (Q8_MIN..=Q8_MAX).contains(&v)));

    let big_path = format!("/{}", "a/".repeat(32_768));
    let big_query = (0..120).map(|i| format!("k{i}=v{i}")).collect::<Vec<_>>().join("&");
    let many_headers: Vec<(&str, &str)> = (0..200).map(|_| ("X-Custom-Header", "val")).collect();
    let extreme = extract_static_features(&RawRequestView {
        method: "DELETE",
        path: &big_path,
        query: Some(&big_query),
        host: Some("shop.example"),
        allowed_origin: None,
        headers: &many_headers,
    });
    assert!(extreme.static_features.iter().all(|&v| (Q8_MIN..=Q8_MAX).contains(&v)));
    assert_eq!(extreme.static_features[13], Q8_MAX);
}

#[test]
fn test_scaled_count_features_unclipped_across_full_caps() {
    let make_query = |n: usize| (0..n).map(|i| format!("k{i}=v{i}")).collect::<Vec<_>>().join("&");
    let q16 = make_query(16);
    let q32 = make_query(32);
    let q40 = make_query(40);
    let fq = |q: &str| {
        extract_static_features(&RawRequestView {
            method: "GET",
            path: "/search",
            query: Some(q),
            host: Some("shop.example"),
            allowed_origin: None,
            headers: &[],
        })
        .static_features[4]
    };
    assert_eq!(fq(&q16), 2048);
    assert_eq!(fq(&q32), 4096);
    assert_eq!(fq(&q40), 4096);
    assert_ne!(fq(&q16), fq(&q32));

    let fh = |n: usize| {
        let hdrs: Vec<(&str, &str)> = (0..n).map(|_| ("X-Custom-Header", "v")).collect();
        extract_static_features(&RawRequestView {
            method: "GET",
            path: "/",
            query: None,
            host: Some("shop.example"),
            allowed_origin: None,
            headers: &hdrs,
        })
        .static_features[13]
    };
    assert_eq!(fh(16), 1024);
    assert_eq!(fh(32), 2048);
    assert_eq!(fh(64), 4096);
    assert_eq!(fh(100), 4096);
    assert!(fh(16) < fh(32) && fh(32) < fh(64));

    let mut ring = RingWindow::new();
    for i in 0..32u64 {
        ring.push(&SentinelEventFrame {
            ts_ms: 10_000 + i * 20, // all 32 events within 620ms (<= 1s and <= 10s)
            actor_ip: [0; 16],
            session_fp: [0; 16],
            path_hash: i as u32,
            ua_hash: 1,
            static_features: [0; 24],
            flags: 0,
        });
    }
    let (seq, _, active) = ring.materialize();
    assert_eq!(active, 32);
    assert_eq!(seq[15][29], 1024); // burst_1s: 16 * 64
    assert_eq!(seq[31][29], 2048); // burst_1s: 32 * 64
    assert_eq!(seq[15][30], 256); // burst_10s: 16 * 16
    assert_eq!(seq[31][30], 512); // burst_10s: 32 * 16
    assert!(seq[15][29] < seq[31][29] && seq[31][29] <= Q8_MAX);
    assert!(seq[15][30] < seq[31][30] && seq[31][30] <= Q8_MAX);
}

#[test]
fn test_hmdl_header_rejects_invalid_flags_window_and_thresholds() {
    let valid = build_valid_hmdl_bytes();
    let payload_len = usize::try_from(
        u64::from_le_bytes(valid[28..36].try_into().expect("8 bytes")),
    )
    .expect("fits usize");

    type HeaderCase = (&'static str, fn(&mut [u8]), HmdlFormatError);
    let cases: [HeaderCase; 7] = [
        ("flags==0", |b| b[8..12].copy_from_slice(&0u32.to_le_bytes()), HmdlFormatError::InvalidFlags),
        ("eval_stride==0", |b| b[61] = 0, HmdlFormatError::InvalidWindowConfig),
        ("eval_stride==33", |b| b[61] = 33, HmdlFormatError::InvalidWindowConfig),
        ("min_window_events==3", |b| b[60] = 3, HmdlFormatError::InvalidWindowConfig),
        ("min_window_events==33", |b| b[60] = 33, HmdlFormatError::InvalidWindowConfig),
        ("tarpit_prob_q16==0", |b| {
            b[52..54].copy_from_slice(&0u16.to_le_bytes());
            b[54..56].copy_from_slice(&0u16.to_le_bytes());
        }, HmdlFormatError::InvalidThresholds),
        ("shadow>tarpit", |b| {
            b[52..54].copy_from_slice(&40_000u16.to_le_bytes());
            b[54..56].copy_from_slice(&50_000u16.to_le_bytes());
        }, HmdlFormatError::InvalidThresholds),
    ];

    for (label, mutate, expected_err) in cases {
        let mut mutated = valid.clone();
        mutate(&mut mutated);
        let prefix: [u8; 80] = mutated[..80].try_into().expect("80 bytes");
        let digest = compute_payload_blake3(
            &prefix,
            &mutated[HMDL_HEADER_LEN..HMDL_HEADER_LEN + payload_len],
        );
        mutated[80..112].copy_from_slice(&digest);
        assert_eq!(parse_hmdl_header_and_sig(&mutated), Err(expected_err), "header_and_sig case: {label}");
        assert_eq!(parse_hmdl_envelope(&mutated), Err(expected_err), "envelope case: {label}");
    }
}

#[test]
fn test_hmdl_envelope_roundtrip_and_bounds_rejection() {
    assert_eq!(HMDL_HEADER_LEN, 112);
    assert_eq!(HMDL_TENSOR_DESC_LEN, 40);
    assert_eq!(ML_DSA_65_SIG_LEN, 3309);
    assert_eq!(MAX_HMDL_BYTES, 32 * 1024 * 1024);
    assert_eq!(HMDL_SIG_DOMAIN, b"haldir-hmdl-v1");

    let valid = build_valid_hmdl_bytes();
    let parsed = parse_hmdl_envelope(&valid).expect("valid hmdl must parse");
    assert_eq!(parsed.header.param_count, EXPECTED_PARAM_COUNT as u32);
    assert_eq!(parsed.descriptors.len(), 53);
    assert_eq!(parsed.signature, &[0x42; ML_DSA_65_SIG_LEN]);
    let in_w = parsed
        .tensor_bytes(TensorId::InProjWeight)
        .expect("in_proj weight slice");
    assert_eq!(in_w.len(), 128 * 32);

    // Truncated input
    assert_eq!(
        parse_hmdl_envelope(&valid[..valid.len() - 1]),
        Err(HmdlFormatError::LengthMismatch)
    );

    // Non-zero reserved byte in header (recompute BLAKE3 so reserved check triggers)
    let mut bad_res = valid.clone();
    bad_res[62] = 1;
    let payload_len = parsed.header.payload_len as usize;
    let prefix: [u8; 80] = bad_res[..80].try_into().expect("80 bytes");
    let digest = compute_payload_blake3(&prefix, &bad_res[HMDL_HEADER_LEN..HMDL_HEADER_LEN + payload_len]);
    bad_res[80..112].copy_from_slice(&digest);
    assert_eq!(
        parse_hmdl_envelope(&bad_res),
        Err(HmdlFormatError::NonZeroReserved)
    );

    // Mismatched BLAKE3 digest
    let mut bad_digest = valid.clone();
    bad_digest[HMDL_HEADER_LEN + 2200] ^= 0x80;
    assert_eq!(
        parse_hmdl_envelope(&bad_digest),
        Err(HmdlFormatError::DigestMismatch)
    );

    // Wrong tensor shape (recompute BLAKE3 so shape check triggers)
    let mut bad_shape = valid.clone();
    bad_shape[HMDL_HEADER_LEN + 4] = 99;
    let prefix_s: [u8; 80] = bad_shape[..80].try_into().expect("80 bytes");
    let d_s = compute_payload_blake3(&prefix_s, &bad_shape[HMDL_HEADER_LEN..HMDL_HEADER_LEN + payload_len]);
    bad_shape[80..112].copy_from_slice(&d_s);
    assert_eq!(
        parse_hmdl_envelope(&bad_shape),
        Err(HmdlFormatError::InvalidTensorShape)
    );

    // Overlapping tensor offset (point descriptor 1 to descriptor 0 offset = 0)
    let mut bad_overlap = valid;
    let desc1_off = HMDL_HEADER_LEN + HMDL_TENSOR_DESC_LEN + 20;
    bad_overlap[desc1_off..desc1_off + 8].copy_from_slice(&0u64.to_le_bytes());
    let prefix_o: [u8; 80] = bad_overlap[..80].try_into().expect("80 bytes");
    let d_o = compute_payload_blake3(&prefix_o, &bad_overlap[HMDL_HEADER_LEN..HMDL_HEADER_LEN + payload_len]);
    bad_overlap[80..112].copy_from_slice(&d_o);
    assert_eq!(
        parse_hmdl_envelope(&bad_overlap),
        Err(HmdlFormatError::OverlappingTensors)
    );
}

#[test]
fn test_ring_window_temporal_features_backward_ts_and_wraparound() {
    let mut ring = RingWindow::new();
    assert!(ring.is_empty());
    assert_eq!(ring.last_ts_ms(), None);

    let make_ev = |ts_ms: u64, path_hash: u32, ua_hash: u32, prefix: i16, cookie: i16, referer: i16| {
        let mut s = [0i16; 24];
        s[8] = prefix; // full idx 10
        s[10] = referer; // full idx 14
        s[12] = cookie; // full idx 16
        s[16] = 4 * 256; // full idx 20 sec_fetch_coherence
        s[5] = 512; // full idx 7 path_entropy
        SentinelEventFrame {
            ts_ms,
            actor_ip: [0; 16],
            session_fp: [0; 16],
            path_hash,
            ua_hash,
            static_features: s,
            flags: 0,
        }
    };

    ring.push(&make_ev(10_000, 1, 10, 256, 256, 256));
    ring.push(&make_ev(10_500, 1, 10, 256, 0, 256)); // same path, same prefix, burst_1s=2
    ring.push(&make_ev(9_000, 2, 20, 512, 0, 0)); // backward ts => dt == 0, ua_changed = 256

    assert_eq!(ring.len(), 3);
    assert_eq!(ring.distinct_ua_count(), 2);
    assert_eq!(ring.last_ts_ms(), Some(9_000));
    assert!((ring.cookie_ratio() - (1.0 / 3.0)).abs() < 1e-5);
    assert!((ring.referer_ratio() - (2.0 / 3.0)).abs() < 1e-5);

    let (seq, summary, active) = ring.materialize();
    assert_eq!(active, 3);
    assert_eq!(seq[0][0], 0); // first dt_log_ms
    assert_eq!(seq[0][28], 256); // first path is novel
    assert_eq!(seq[1][11], 256); // same_path_prev
    assert_eq!(seq[1][12], 256); // same_prefix_prev
    assert_eq!(seq[1][28], 0); // repeated path not novel
    assert_eq!(seq[1][29], 2 * 64); // burst_1s (count / 4.0)
    assert_eq!(seq[2][0], 0); // backward ts clamped dt=0 => log2(1+0)=0
    assert_eq!(seq[2][27], 256); // ua_changed
    assert_eq!(seq[2][28], 256); // path_novelty
    assert!(summary.iter().all(|v| v.is_finite()));

    for i in 0..40u64 {
        ring.push(&make_ev(20_000 + i * 200, i as u32 + 100, 99, 0, 256, 0));
    }
    assert_eq!(ring.len(), WINDOW_LEN);
    assert_eq!(ring.total_events(), 43);
    let (seq2, summary2, active2) = ring.materialize();
    assert_eq!(active2, WINDOW_LEN);
    assert_eq!(seq2[0].len(), EVENT_FEATURES);
    assert_eq!(summary2.len(), SUMMARY_FEATURES);
    assert!(summary2.iter().all(|v| v.is_finite()));
    assert!(seq2.iter().flatten().all(|&v| (Q8_MIN..=Q8_MAX).contains(&v)));
}

#[test]
fn test_ua_coherence_mismatch_and_semantic_path_api_classification() {
    // 1. Spoofed desktop Chrome/Firefox/Safari missing all 5 browser coherence headers sets FLAG_UA_COHERENCE_MISMATCH.
    let spoofed_hdrs = [
        ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"),
        ("Accept", "text/html,application/xhtml+xml"),
        ("Accept-Encoding", "gzip, br"),
    ];
    let spoofed = extract_static_features(&RawRequestView {
        method: "GET",
        path: "/product/item-1",
        query: None,
        host: Some("shop.example"),
        allowed_origin: None,
        headers: &spoofed_hdrs,
    });
    assert_ne!(spoofed.canonical_flags & FLAG_UA_COHERENCE_MISMATCH, 0);
    assert_eq!(spoofed.static_features[23], spoofed.canonical_flags as i16);

    // 2. Real privacy Firefox (no Cookie, no Referer, no Sec-Ch-Ua, HAS Accept-Language + Sec-Fetch) is NOT flagged.
    let real_ff_hdrs = [
        ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:134.0) Gecko/20100101 Firefox/134.0"),
        ("Accept", "text/html"),
        ("Accept-Language", "it-IT,it;q=0.9"),
        ("Accept-Encoding", "gzip, deflate, br"),
    ];
    let real_ff = extract_static_features(&RawRequestView {
        method: "GET",
        path: "/shop/",
        query: None,
        host: Some("shop.example"),
        allowed_origin: None,
        headers: &real_ff_hdrs,
    });
    assert_eq!(real_ff.canonical_flags & FLAG_UA_COHERENCE_MISMATCH, 0);

    // 3. CLI UA is NOT flagged as spoofed browser coherence mismatch.
    let cli_hdrs = [("User-Agent", "curl/8.7.1"), ("Accept", "*/*")];
    let cli = extract_static_features(&RawRequestView {
        method: "GET",
        path: "/graphql",
        query: None,
        host: Some("shop.example"),
        allowed_origin: None,
        headers: &cli_hdrs,
    });
    assert_eq!(cli.canonical_flags & FLAG_UA_COHERENCE_MISMATCH, 0);

    // 4. Webhooks (/wc-api/, /webhook) -> path_class 4; /?wc-ajax=checkout -> path_class 2.
    let wh = extract_static_features(&RawRequestView {
        method: "POST",
        path: "/wc-api/WC_Gateway_Paypal/",
        query: None,
        host: Some("shop.example"),
        allowed_origin: None,
        headers: &[("User-Agent", "PayPal/AUHD-214.0")],
    });
    assert_eq!(wh.static_features[7], 4 * Q8_ONE);

    let wc_ajax = extract_static_features(&RawRequestView {
        method: "POST",
        path: "/",
        query: Some("wc-ajax=checkout"),
        host: Some("shop.example"),
        allowed_origin: None,
        headers: &real_ff_hdrs,
    });
    assert_eq!(wc_ajax.static_features[7], 2 * Q8_ONE);

    // 5. WooCommerce REST query auth (consumer_key + consumer_secret) sets auth bit (>= 2 * Q8_ONE).
    let woo_api = extract_static_features(&RawRequestView {
        method: "GET",
        path: "/wp-json/wc/v3/products",
        query: Some("consumer_key=ck_test&consumer_secret=cs_test"),
        host: Some("shop.example"),
        allowed_origin: None,
        headers: &[("User-Agent", "WooCommerce API Client-PHP-1.3.0"), ("Accept", "application/json")],
    });
    assert_eq!(woo_api.static_features[7], 4 * Q8_ONE);
    assert!(woo_api.static_features[22] >= 2 * Q8_ONE);

    // 6. Legitimate social/uptime crawlers map to ua_family 6 (GoodBots).
    for ua in ["facebookexternalhit/1.1", "Mozilla/5.0+(compatible; UptimeRobot/2.0)"] {
        let bot = extract_static_features(&RawRequestView {
            method: "GET",
            path: "/",
            query: None,
            host: Some("shop.example"),
            allowed_origin: None,
            headers: &[("User-Agent", ua)],
        });
        assert_eq!(bot.static_features[15], 6 * Q8_ONE, "expected GoodBot family 6 for {ua}");
    }
}

#[test]
fn test_response_status_flags_encoding_and_frame_application() {
    assert_eq!(status_flags_for_http_code(200), 0);
    assert_eq!(status_flags_for_http_code(302), 0);
    assert_eq!(status_flags_for_http_code(500), 0);
    assert_eq!(status_flags_for_http_code(400), FLAG_STATUS_4XX);
    assert_eq!(status_flags_for_http_code(404), FLAG_STATUS_4XX | FLAG_STATUS_404);
    assert_eq!(status_flags_for_http_code(401), FLAG_STATUS_4XX | FLAG_STATUS_AUTH_ERR);
    assert_eq!(status_flags_for_http_code(403), FLAG_STATUS_4XX | FLAG_STATUS_AUTH_ERR);
    assert_eq!(status_flags_for_http_code(429), FLAG_STATUS_4XX | FLAG_STATUS_AUTH_ERR);
    assert_eq!(
        STATUS_FLAGS_MASK,
        FLAG_STATUS_4XX | FLAG_STATUS_404 | FLAG_STATUS_AUTH_ERR
    );

    let mut frame = SentinelEventFrame {
        ts_ms: 1_766_340_000_000,
        actor_ip: [0; 16],
        session_fp: [0; 16],
        path_hash: 1,
        ua_hash: 2,
        static_features: [0; 24],
        flags: FLAG_HAS_QUERY,
    };
    frame.static_features[23] = FLAG_HAS_QUERY as i16;
    apply_response_status_flags(&mut frame, 404);
    assert_eq!(frame.flags, FLAG_HAS_QUERY | FLAG_STATUS_4XX | FLAG_STATUS_404);
    assert_eq!(frame.static_features[23], frame.flags as i16);
    assert!((Q8_MIN..=Q8_MAX).contains(&frame.static_features[23]));
}

proptest! {
    #[test]
    fn prop_decoders_never_panic_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = SentinelEventFrame::decode(&data);
        let _ = SentinelVerdictFrame::decode(&data);
        let _ = SentinelHeartbeatFrame::decode(&data);
        let _ = parse_hmdl_envelope(&data);
    }
}
