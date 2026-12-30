use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;

use haldir_core::{
    ActorClass, ActorKey, AdaptiveRateGuard, AuditRecord, CanaryId, CanaryKind, ContainmentState,
    KillChainStage, MAX_RATE_TRACKED_IPS, WafConfig, WafRequestView, correlate_audit_records,
    derive_polymorphic_canary_id, derive_ssh_default_credentials, derive_stealth_bait_prefix,
    format_stealth_bait_path, format_stealth_html_comment, format_stealth_link_header,
    inspect_request, is_path_excluded, polymorphic_time_bucket, stealth_anchor_label,
    stealth_json_ld_metadata,
};

const FORBIDDEN_FINGERPRINTS: [&str; 6] = [
    "haldir",
    "x-api-schema-ref",
    "x-request-trace",
    "_internal/audit",
    "automated audit",
    "build-ref:",
];

fn assert_zero_fingerprint(label: &str, value: &str) {
    let lower = value.to_ascii_lowercase();
    for forbidden in FORBIDDEN_FINGERPRINTS {
        assert!(
            !lower.contains(forbidden),
            "{label} leaked forbidden fingerprint {forbidden:?}: {value:?}"
        );
    }
}

fn hex_canary_token(id: CanaryId) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for byte in id.0 {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn arb_ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        any::<[u8; 4]>().prop_map(|[a, b, c, d]| IpAddr::V4(Ipv4Addr::new(a, b, c, d))),
        any::<[u8; 4]>().prop_map(|[a, b, c, d]| IpAddr::V6(Ipv6Addr::new(
            0,
            0,
            0,
            0,
            0,
            0xffff,
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d]),
        ))),
        any::<[u16; 8]>().prop_map(|s| IpAddr::V6(Ipv6Addr::from(s))),
    ]
}

fn arb_canary_id_pool() -> impl Strategy<Value = Option<CanaryId>> {
    prop_oneof![
        Just(None),
        (0u8..4).prop_map(|idx| Some(CanaryId([idx, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, idx]))),
    ]
}

fn arb_audit_record() -> impl Strategy<Value = AuditRecord> {
    (
        any::<u64>(),
        0u8..6,
        arb_canary_id_pool(),
        0u8..6,
    )
        .prop_map(|(timestamp_ms, ip_slot, canary_id, layer_idx)| {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, ip_slot + 1));
            let (decision, reason, canary_kind) = match layer_idx {
                0 => ("waf_tarpit", "zero_rule_waf:syntactic_sqli", None),
                1 => ("decoy_service", "decoy_service:redis:get:aws:credentials", Some(CanaryKind::AwsAccessKey)),
                2 => ("internal_api_decoy", "internal_api:secrets_read", Some(CanaryKind::ApiKey)),
                3 => ("deny_blocked", "hard_canary_tripped", Some(CanaryKind::BearerToken)),
                4 => ("ssh_tarpit", "lateral_movement:curl_internal", None),
                _ => ("kernel_alert", "tetragon_kprobe:canary_read", None),
            };
            AuditRecord {
                timestamp_ms,
                actor: ActorKey::Ip(ip),
                actor_class: ActorClass::HumanAttacker,
                containment: ContainmentState::Tarpitted,
                offense_count: 1,
                canary_id,
                canary_kind,
                action: None,
                decision: decision.to_owned(),
                shadow_mode: false,
                reason: reason.to_owned(),
            }
        })
}

proptest! {
    #[test]
    fn prop_stealth_helpers_zero_fingerprint(
        node_secret in any::<[u8; 32]>(),
        path in "/[a-zA-Z0-9/_\\-.]{0,48}",
        now_ms in any::<u64>(),
    ) {
        let bucket = polymorphic_time_bucket(now_ms);
        let canary_id = derive_polymorphic_canary_id(&node_secret, "web", &path, bucket);
        let token = hex_canary_token(canary_id);

        let prefix = derive_stealth_bait_prefix(&node_secret, None);
        let bait_path = format_stealth_bait_path(&prefix, &token);
        let html_comment = format_stealth_html_comment(&node_secret, &token, &bait_path);
        let link_header = format_stealth_link_header(haldir_core::stealth_link_rel(&node_secret), &bait_path);
        let anchor_label = stealth_anchor_label(&node_secret);
        let (ld_type, ld_name, ld_prop) = stealth_json_ld_metadata(&node_secret);
        let ssh_creds = derive_ssh_default_credentials(&node_secret);

        assert_zero_fingerprint("derive_stealth_bait_prefix", &prefix);
        assert_zero_fingerprint("format_stealth_bait_path", &bait_path);
        assert_zero_fingerprint("format_stealth_html_comment", &html_comment);
        assert_zero_fingerprint("format_stealth_link_header", &link_header);
        assert_zero_fingerprint("stealth_anchor_label", anchor_label);
        assert_zero_fingerprint("stealth_json_ld_metadata.type", ld_type);
        assert_zero_fingerprint("stealth_json_ld_metadata.name", ld_name);
        assert_zero_fingerprint("stealth_json_ld_metadata.prop", ld_prop);
        for (idx, (user, pass)) in ssh_creds.iter().enumerate() {
            assert!(!user.is_empty(), "empty ssh username at slot {idx}");
            assert!(!pass.is_empty(), "empty ssh password at slot {idx}");
            assert_zero_fingerprint("derive_ssh_default_credentials.user", user);
            assert_zero_fingerprint("derive_ssh_default_credentials.pass", pass);
        }

        prop_assert_eq!(ssh_creds[0].0.as_str(), "root");
        prop_assert_ne!(ssh_creds[0].0.as_str(), ssh_creds[1].0.as_str());
        prop_assert_eq!(derive_stealth_bait_prefix(&node_secret, None), prefix);
        prop_assert_eq!(derive_ssh_default_credentials(&node_secret), ssh_creds);
    }

    #[test]
    fn prop_correlator_determinism_and_no_false_waf_collapse(
        records in prop::collection::vec(arb_audit_record(), 0..40),
        waf_timestamps in prop::collection::vec(any::<u64>(), 1..16),
        shared_waf_canary in arb_canary_id_pool(),
    ) {
        let c1 = correlate_audit_records(&records);
        let c2 = correlate_audit_records(&records);
        prop_assert_eq!(&c1, &c2);

        let mut reversed = records.clone();
        reversed.reverse();
        let c_rev = correlate_audit_records(&reversed);
        prop_assert_eq!(&c1, &c_rev);

        for camp in &c1 {
            prop_assert!(camp.first_seen_ms <= camp.last_seen_ms);
            prop_assert!(camp.event_count >= 2);
            prop_assert!(!camp.campaign_id.is_empty());
            prop_assert!(
                camp.layers.len() >= 2
                    || (camp.stages.contains(&KillChainStage::KernelPostExploit) && camp.stages.len() >= 2)
            );
        }

        // Pure single-layer WAF records across distinct IPs must NEVER collapse into a campaign,
        // even when carrying identical or non-None `canary_id`s.
        let waf_only: Vec<AuditRecord> = waf_timestamps
            .iter()
            .enumerate()
            .map(|(idx, &ts)| AuditRecord {
                timestamp_ms: ts,
                actor: ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, (idx as u8).saturating_add(1)))),
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Tarpitted,
                offense_count: 1,
                canary_id: shared_waf_canary,
                canary_kind: None,
                action: None,
                decision: "waf_tarpit".to_owned(),
                shadow_mode: false,
                reason: "zero_rule_waf:syntactic_sqli".to_owned(),
            })
            .collect();
        prop_assert!(correlate_audit_records(&waf_only).is_empty());
    }

    #[test]
    fn prop_waf_exclude_backslash_and_rate_guard_bounds(
        seg_before in "[a-zA-Z0-9._\\-/]{0,20}",
        bs_variant in prop_oneof![
            Just("\\"),
            Just("%5c"),
            Just("%5C"),
            Just("%255c"),
            Just("%255C"),
            Just("%25%35%63"),
        ],
        seg_after in "[a-zA-Z0-9._\\-/]{0,20}",
        append_dotdot in any::<bool>(),
        rate_ops in prop::collection::vec((arb_ip(), any::<u64>(), any::<u32>()), 0..48),
        raw_path in "\\PC{0,96}",
        raw_query in prop::option::of("\\PC{0,128}"),
        raw_ua in "\\PC{0,64}",
        raw_cookie in "\\PC{0,64}",
        raw_body in prop::collection::vec(any::<u8>(), 0..256),
        is_http10 in any::<bool>(),
    ) {
        let excludes = vec!["/api/editor".to_owned()];
        let tail = if append_dotdot { "/.." } else { "" };
        let attack_path = format!("/api/editor/{seg_before}{bs_variant}{seg_after}{tail}");
        prop_assert!(
            !is_path_excluded(&attack_path, &excludes),
            "backslash escape path must never be excluded: {attack_path:?}"
        );

        let mut guard = AdaptiveRateGuard::new();
        for (ip, now_ms, limit_rpm) in rate_ops {
            let before = guard.tracked_ips();
            let limited = guard.check_and_record(ip, now_ms, limit_rpm);
            let after = guard.tracked_ips();
            prop_assert!(after <= MAX_RATE_TRACKED_IPS);
            if limit_rpm == 0 {
                prop_assert!(!limited);
                prop_assert_eq!(after, before);
            }
        }

        let cfg = WafConfig { enabled: true, ..WafConfig::default() };
        let headers = [("User-Agent", raw_ua.as_str()), ("Cookie", raw_cookie.as_str())];
        let req = WafRequestView {
            method: "POST",
            path: &raw_path,
            query: raw_query.as_deref(),
            headers: &headers,
            body: Some(&raw_body),
            is_http10,
        };
        let _ = inspect_request(&cfg, &req);
    }
}
