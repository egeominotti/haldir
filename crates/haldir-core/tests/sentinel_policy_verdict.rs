use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use haldir_core::sentinel::{
    MAX_VERDICT_SKEW_MS, SentinelClass, SentinelVerdictDecision, SentinelVerdictFrame, TargetScope,
    VerdictTrigger, validate_sentinel_verdict,
};
use haldir_core::{
    ActorKey, AuditRecord, ContainmentState, EnforcementAction, HaldirConfig, KillChainLayer,
    KillChainStage, SentinelConfig, SentinelMode, classify_audit_event, correlate_audit_records,
};

fn v4_bytes(ip: Ipv4Addr) -> [u8; 16] {
    ip.to_ipv6_mapped().octets()
}

fn v6_bytes(ip: Ipv6Addr) -> [u8; 16] {
    ip.octets()
}

fn base_verdict(ts_ms: u64, actor_ip: [u8; 16]) -> SentinelVerdictFrame {
    SentinelVerdictFrame {
        ts_ms,
        actor_ip,
        session_fp: [0x42; 16],
        predicted_class: SentinelClass::StealthAiAgent,
        confidence_q16: 62_000,
        anomaly_mse_q16: 0,
        window_events: 8,
        trigger_kind: VerdictTrigger::Classifier,
        target_scope: TargetScope::Session,
        model_id_prefix: [1, 2, 3, 4],
        mac_blake3: [0; 32],
    }
}

fn tarpit_policy() -> HaldirConfig {
    let mut cfg = HaldirConfig {
        shadow_mode: false,
        nat_safe_inline_blocking: true,
        ..HaldirConfig::default()
    };
    cfg.sentinel = SentinelConfig {
        enabled: true,
        mode: SentinelMode::Tarpit,
        ..SentinelConfig::default()
    };
    cfg
}

fn make_audit(ts_ms: u64, ip: IpAddr, reason: &str) -> AuditRecord {
    AuditRecord {
        timestamp_ms: ts_ms,
        actor: ActorKey::Ip(ip),
        actor_class: haldir_core::ActorClass::AiAgent,
        containment: ContainmentState::Tarpitted,
        offense_count: 1,
        canary_id: None,
        canary_kind: None,
        action: None,
        decision: "serve_tarpit".to_owned(),
        shadow_mode: false,
        reason: reason.to_owned(),
    }
}

#[test]
fn test_sentinel_config_defaults_and_toml_roundtrip() {
    let cfg = HaldirConfig::default();
    let s = &cfg.sentinel;
    assert!(!s.enabled);
    assert_eq!(s.socket_path, "/run/haldir/sentinel.sock");
    assert_eq!(s.mode, SentinelMode::Shadow);
    assert_eq!(s.secret_env, "HALDIR_SENTINEL_SECRET");
    assert_eq!(s.shadow_threshold, 0.75);
    assert_eq!(s.tarpit_threshold, 0.92);
    assert!(!s.anomaly_enforce);
    assert_eq!(s.anomaly_mse_threshold, 0.0);
    assert_eq!(s.min_window_events, 6);
    assert_eq!(s.tarpit_ttl_secs, 1800);
    assert_eq!(s.queue_capacity, 2048);

    let parsed = HaldirConfig::from_toml(
        r#"
        [sentinel]
        enabled = true
        mode = "tarpit"
        shadow_threshold = 0.70
        tarpit_threshold = 0.95
        anomaly_enforce = true
        anomaly_mse_threshold = 0.125
        min_window_events = 8
        tarpit_ttl_secs = 900
        queue_capacity = 512
        "#,
    )
    .expect("valid sentinel TOML");
    assert!(parsed.sentinel.enabled);
    assert_eq!(parsed.sentinel.mode, SentinelMode::Tarpit);
    assert_eq!(parsed.sentinel.min_window_events, 8);
    assert_eq!(parsed.sentinel.queue_capacity, 512);
    assert_eq!(parsed.sentinel.anomaly_mse_threshold, 0.125);
    assert!(parsed.sentinel.anomaly_enforce);
}

#[test]
fn test_sentinel_config_validation_bounds() {
    let cases = vec![
        ("shadow_gt_tarpit", "[sentinel]\nshadow_threshold = 0.95\ntarpit_threshold = 0.90\n"),
        ("shadow_too_low", "[sentinel]\nshadow_threshold = 0.49\n"),
        ("tarpit_too_high", "[sentinel]\ntarpit_threshold = 0.9991\n"),
        ("anomaly_negative", "[sentinel]\nanomaly_mse_threshold = -0.01\n"),
        ("window_too_small", "[sentinel]\nmin_window_events = 3\n"),
        ("window_too_large", "[sentinel]\nmin_window_events = 33\n"),
        ("ttl_zero", "[sentinel]\ntarpit_ttl_secs = 0\n"),
        ("queue_too_small", "[sentinel]\nqueue_capacity = 63\n"),
        ("queue_too_large", "[sentinel]\nqueue_capacity = 16385\n"),
        ("blank_socket_enabled", "[sentinel]\nenabled = true\nsocket_path = \"   \"\n"),
        ("blank_secret_env_enabled", "[sentinel]\nenabled = true\nsecret_env = \"\"\n"),
        ("nan_shadow", "[sentinel]\nshadow_threshold = nan\n"),
        ("inf_tarpit", "[sentinel]\ntarpit_threshold = inf\n"),
        ("nan_anomaly", "[sentinel]\nanomaly_mse_threshold = nan\n"),
    ];
    for (name, toml_src) in cases {
        let err = HaldirConfig::from_toml(toml_src);
        assert!(err.is_err(), "expected validation error for case `{name}`");
    }

    // Blank socket_path/secret_env remain allowed while disabled (matches [decoy_services] opt-in pattern).
    let disabled = HaldirConfig::from_toml(
        "[sentinel]\nenabled = false\nsocket_path = \"\"\nsecret_env = \"\"\n",
    );
    assert!(disabled.is_ok());
}

#[test]
fn test_validate_sentinel_verdict_rejects_allowlisted_v4_v6_and_mapped() {
    let mut cfg = tarpit_policy();
    cfg.allowlist_cidrs = vec![
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("v4 net")),
        IpNet::V6(Ipv6Net::new(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0, 0, 0, 0, 0), 48).expect("v6 net")),
    ];
    let now_ms = 1_000_000;

    // IPv4-mapped allowlisted IPv4
    let v4_mapped = base_verdict(now_ms, v4_bytes(Ipv4Addr::new(10, 20, 30, 40)));
    assert_eq!(
        validate_sentinel_verdict(&v4_mapped, &cfg, now_ms),
        SentinelVerdictDecision::Reject("allowlisted")
    );

    // Native IPv6 in allowlist
    let v6 = base_verdict(
        now_ms,
        v6_bytes(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x0001, 0, 0, 0, 0x42)),
    );
    assert_eq!(
        validate_sentinel_verdict(&v6, &cfg, now_ms),
        SentinelVerdictDecision::Reject("allowlisted")
    );

    // Direct 10.x IPv4 in low 4 bytes of ::ffff: mapped form with IpOrPrefix scope
    let mut mapped_prefix = base_verdict(now_ms, v4_bytes(Ipv4Addr::new(10, 1, 2, 3)));
    mapped_prefix.target_scope = TargetScope::IpOrPrefix;
    mapped_prefix.trigger_kind = VerdictTrigger::AnomalyOnly;
    mapped_prefix.anomaly_mse_q16 = 50_000;
    assert_eq!(
        validate_sentinel_verdict(&mapped_prefix, &cfg, now_ms),
        SentinelVerdictDecision::Reject("allowlisted")
    );
}

#[test]
fn test_validate_sentinel_verdict_ipv6_cidr_overlap_falls_back_to_tarpit_ip() {
    let mut cfg = tarpit_policy();
    cfg.allowlist_cidrs = vec![IpNet::V6(
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0001, 0, 0, 0, 1), 128)
            .expect("v6 /128 allowlist"),
    )];
    let now_ms = 2_000_000;

    // Attacker in the same /64 as the allowlisted /128 host must NOT widen to TarpitCidr.
    let neighbor_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0001, 0, 0, 0, 0x99);
    let mut neighbor = base_verdict(now_ms, v6_bytes(neighbor_v6));
    neighbor.target_scope = TargetScope::IpOrPrefix;
    match validate_sentinel_verdict(&neighbor, &cfg, now_ms) {
        SentinelVerdictDecision::EnforceTarpit { action, .. } => {
            assert_eq!(
                action,
                EnforcementAction::TarpitIp {
                    actor: ActorKey::Ip(IpAddr::V6(neighbor_v6)),
                    ttl_secs: cfg.sentinel.tarpit_ttl_secs,
                }
            );
            assert!(haldir_core::is_peer_sync_action_permitted(&action, &cfg.allowlist_cidrs));
        }
        other => panic!("expected TarpitIp fallback on allowlist /128 overlap, got {other:?}"),
    }

    // Non-overlapping IPv6 /64 still emits TarpitCidr.
    let other_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0002, 0, 0, 0, 0x99);
    let mut other = base_verdict(now_ms, v6_bytes(other_v6));
    other.target_scope = TargetScope::IpOrPrefix;
    let expected_cidr = IpNet::V6(
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0x0002, 0, 0, 0, 0), 64)
            .expect("v6 /64"),
    );
    match validate_sentinel_verdict(&other, &cfg, now_ms) {
        SentinelVerdictDecision::EnforceTarpit { action, .. } => {
            assert_eq!(
                action,
                EnforcementAction::TarpitCidr {
                    cidr: expected_cidr,
                    ttl_secs: cfg.sentinel.tarpit_ttl_secs,
                }
            );
            assert!(haldir_core::is_peer_sync_action_permitted(&action, &cfg.allowlist_cidrs));
        }
        other => panic!("expected TarpitCidr for non-overlapping IPv6, got {other:?}"),
    }
}

#[test]
fn test_validate_sentinel_verdict_rejects_skew_and_short_windows() {
    let cfg = tarpit_policy();
    let now_ms = 1_000_000;
    let attacker = v4_bytes(Ipv4Addr::new(198, 51, 100, 7));

    let stale = base_verdict(now_ms - MAX_VERDICT_SKEW_MS - 1, attacker);
    assert!(matches!(
        validate_sentinel_verdict(&stale, &cfg, now_ms),
        SentinelVerdictDecision::Reject("stale_timestamp")
    ));

    let future = base_verdict(now_ms + MAX_VERDICT_SKEW_MS + 1, attacker);
    assert!(matches!(
        validate_sentinel_verdict(&future, &cfg, now_ms),
        SentinelVerdictDecision::Reject("stale_timestamp")
    ));

    // Boundary skew (exact 30_000ms) is accepted.
    let edge = base_verdict(now_ms - MAX_VERDICT_SKEW_MS, attacker);
    assert!(matches!(
        validate_sentinel_verdict(&edge, &cfg, now_ms),
        SentinelVerdictDecision::EnforceTarpit { .. }
    ));

    // Underflow-safe check when ts_ms >> now_ms or now_ms == 0.
    let far_future = base_verdict(u64::MAX, attacker);
    assert!(matches!(
        validate_sentinel_verdict(&far_future, &cfg, 0),
        SentinelVerdictDecision::Reject("stale_timestamp")
    ));

    let mut short_window = base_verdict(now_ms, attacker);
    short_window.window_events = cfg.sentinel.min_window_events - 1;
    assert!(matches!(
        validate_sentinel_verdict(&short_window, &cfg, now_ms),
        SentinelVerdictDecision::Reject("window_too_small")
    ));
}

#[test]
fn test_validate_sentinel_verdict_classifier_thresholds_modes_and_scopes() {
    let now_ms = 5_000_000;
    let attacker_v4 = Ipv4Addr::new(203, 0, 113, 42);
    let attacker_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 0x5678, 0, 0, 0, 0x99);
    let mut cfg = tarpit_policy();
    cfg.classifier.max_ttl_secs = 1200; // Caps sentinel.tarpit_ttl_secs (1800 -> 1200).

    // Below shadow threshold (0.75) -> Reject.
    let mut low = base_verdict(now_ms, v4_bytes(attacker_v4));
    low.confidence_q16 = 49_151; // 49151 / 65535 < 0.75
    assert!(matches!(
        validate_sentinel_verdict(&low, &cfg, now_ms),
        SentinelVerdictDecision::Reject(_)
    ));

    // Benign predicted class with Classifier trigger -> Reject.
    let mut benign = base_verdict(now_ms, v4_bytes(attacker_v4));
    benign.predicted_class = SentinelClass::Benign;
    assert!(matches!(
        validate_sentinel_verdict(&benign, &cfg, now_ms),
        SentinelVerdictDecision::Reject(_)
    ));

    // [0.75, 0.92) -> AuditOnly even in Tarpit mode.
    let mut mid = base_verdict(now_ms, v4_bytes(attacker_v4));
    mid.confidence_q16 = 49_152; // >= 0.75, < 0.92
    assert!(matches!(
        validate_sentinel_verdict(&mid, &cfg, now_ms),
        SentinelVerdictDecision::AuditOnly {
            predicted_class: SentinelClass::StealthAiAgent,
            trigger: VerdictTrigger::Classifier,
            ..
        }
    ));

    // >= 0.92 in Shadow mode -> AuditOnly.
    let mut shadow_cfg = cfg.clone();
    shadow_cfg.sentinel.mode = SentinelMode::Shadow;
    let high = base_verdict(now_ms, v4_bytes(attacker_v4));
    assert!(matches!(
        validate_sentinel_verdict(&high, &shadow_cfg, now_ms),
        SentinelVerdictDecision::AuditOnly { .. }
    ));

    // >= 0.92 in Tarpit mode while policy.shadow_mode = true -> AuditOnly.
    let mut global_shadow_cfg = cfg.clone();
    global_shadow_cfg.shadow_mode = true;
    assert!(matches!(
        validate_sentinel_verdict(&high, &global_shadow_cfg, now_ms),
        SentinelVerdictDecision::AuditOnly { .. }
    ));

    // >= 0.92 in Tarpit mode with Session scope -> TarpitIp(ActorKey::Session) with capped TTL.
    match validate_sentinel_verdict(&high, &cfg, now_ms) {
        SentinelVerdictDecision::EnforceTarpit {
            action,
            actor,
            ttl_secs,
            reason,
            ..
        } => {
            assert_eq!(ttl_secs, 1200);
            assert!(reason.starts_with("edge_sentinel:stealth_ai_agent:"));
            assert_eq!(
                actor,
                ActorKey::Session {
                    ip: IpAddr::V4(attacker_v4),
                    fingerprint: [0x42; 16],
                }
            );
            assert_eq!(
                action,
                EnforcementAction::TarpitIp {
                    actor: actor.clone(),
                    ttl_secs: 1200,
                }
            );
        }
        other => panic!("expected EnforceTarpit(TarpitIp Session), got {other:?}"),
    }

    // IpOrPrefix + IPv4 -> TarpitIp(ActorKey::Ip).
    let mut v4_prefix = high;
    v4_prefix.target_scope = TargetScope::IpOrPrefix;
    match validate_sentinel_verdict(&v4_prefix, &cfg, now_ms) {
        SentinelVerdictDecision::EnforceTarpit { action, .. } => {
            assert_eq!(
                action,
                EnforcementAction::TarpitIp {
                    actor: ActorKey::Ip(IpAddr::V4(attacker_v4)),
                    ttl_secs: 1200,
                }
            );
        }
        other => panic!("expected EnforceTarpit(TarpitIp), got {other:?}"),
    }

    // IpOrPrefix + native IPv6 -> TarpitCidr(/64).
    let mut v6_prefix = high;
    v6_prefix.actor_ip = v6_bytes(attacker_v6);
    v6_prefix.target_scope = TargetScope::IpOrPrefix;
    let expected_cidr = IpNet::V6(
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 0x5678, 0, 0, 0, 0), 64)
            .expect("v6 /64"),
    );
    match validate_sentinel_verdict(&v6_prefix, &cfg, now_ms) {
        SentinelVerdictDecision::EnforceTarpit { action, .. } => {
            assert_eq!(
                action,
                EnforcementAction::TarpitCidr {
                    cidr: expected_cidr,
                    ttl_secs: 1200,
                }
            );
        }
        other => panic!("expected EnforceTarpit(TarpitCidr /64), got {other:?}"),
    }

    // Session scope + native IPv6 with nat_safe_inline_blocking = true stays NAT-safe Session TarpitIp.
    let mut v6_session = high;
    v6_session.actor_ip = v6_bytes(attacker_v6);
    v6_session.target_scope = TargetScope::Session;
    match validate_sentinel_verdict(&v6_session, &cfg, now_ms) {
        SentinelVerdictDecision::EnforceTarpit { action, .. } => {
            assert!(matches!(
                action,
                EnforcementAction::TarpitIp {
                    actor: ActorKey::Session { .. },
                    ..
                }
            ));
        }
        other => panic!("expected NAT-safe Session TarpitIp, got {other:?}"),
    }
}

#[test]
fn test_validate_sentinel_verdict_anomaly_only_and_both_triggers() {
    let now_ms = 9_000_000;
    let attacker = v4_bytes(Ipv4Addr::new(192, 0, 2, 55));
    let mut cfg = tarpit_policy();

    // AnomalyOnly permits Benign + low confidence; AuditOnly when anomaly_enforce = false.
    let mut anom = base_verdict(now_ms, attacker);
    anom.predicted_class = SentinelClass::Benign;
    anom.confidence_q16 = 500;
    anom.trigger_kind = VerdictTrigger::AnomalyOnly;
    anom.anomaly_mse_q16 = 16_384; // 0.25 in Q16.16

    assert!(matches!(
        validate_sentinel_verdict(&anom, &cfg, now_ms),
        SentinelVerdictDecision::AuditOnly {
            predicted_class: SentinelClass::Benign,
            trigger: VerdictTrigger::AnomalyOnly,
            ..
        }
    ));

    // Zero anomaly MSE is always rejected for AnomalyOnly.
    let mut zero_anom = anom;
    zero_anom.anomaly_mse_q16 = 0;
    assert!(matches!(
        validate_sentinel_verdict(&zero_anom, &cfg, now_ms),
        SentinelVerdictDecision::Reject(_)
    ));

    // With anomaly_enforce = true and threshold = 0.0 (trust model) -> EnforceTarpit.
    cfg.sentinel.anomaly_enforce = true;
    assert!(matches!(
        validate_sentinel_verdict(&anom, &cfg, now_ms),
        SentinelVerdictDecision::EnforceTarpit {
            action: EnforcementAction::TarpitIp { .. },
            trigger: VerdictTrigger::AnomalyOnly,
            ..
        }
    ));

    // Explicit anomaly_mse_threshold floor rejects lower MSE.
    cfg.sentinel.anomaly_mse_threshold = 0.5;
    assert!(matches!(
        validate_sentinel_verdict(&anom, &cfg, now_ms),
        SentinelVerdictDecision::Reject(_)
    ));
    anom.anomaly_mse_q16 = 32_768; // 0.5 in Q16.16
    assert!(matches!(
        validate_sentinel_verdict(&anom, &cfg, now_ms),
        SentinelVerdictDecision::EnforceTarpit { .. }
    ));

    // VerdictTrigger::Both requires non-benign + shadow_threshold + anomaly gate.
    let mut both = base_verdict(now_ms, attacker);
    both.trigger_kind = VerdictTrigger::Both;
    both.confidence_q16 = 50_000; // >= 0.75, < 0.92
    both.anomaly_mse_q16 = 32_768;
    // anomaly_enforce = true -> enforces even when confidence < tarpit_threshold.
    assert!(matches!(
        validate_sentinel_verdict(&both, &cfg, now_ms),
        SentinelVerdictDecision::EnforceTarpit {
            trigger: VerdictTrigger::Both,
            ..
        }
    ));
    // anomaly_enforce = false + confidence < tarpit_threshold -> AuditOnly.
    cfg.sentinel.anomaly_enforce = false;
    assert!(matches!(
        validate_sentinel_verdict(&both, &cfg, now_ms),
        SentinelVerdictDecision::AuditOnly {
            trigger: VerdictTrigger::Both,
            ..
        }
    ));
    // Fails anomaly gate -> Reject.
    both.anomaly_mse_q16 = 1000;
    assert!(matches!(
        validate_sentinel_verdict(&both, &cfg, now_ms),
        SentinelVerdictDecision::Reject(_)
    ));
}

#[test]
fn test_correlator_edge_sentinel_layer_and_cross_layer_campaign() {
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    let ev_sentinel = make_audit(1_000, ip, "edge_sentinel:stealth_ai_agent:conf=0.950:anom=0.0123");
    assert_eq!(
        classify_audit_event(&ev_sentinel),
        (KillChainLayer::EdgeSentinel, KillChainStage::Recon)
    );
    assert_eq!(KillChainLayer::EdgeSentinel.as_str(), "edge_sentinel");

    let ev_canary = make_audit(2_000, ip, "hard_canary_tripped");
    let ev_waf = make_audit(3_000, ip, "zero_rule_waf:syntactic_sqli:query");

    let campaigns = correlate_audit_records(&[ev_sentinel, ev_canary, ev_waf]);
    assert_eq!(campaigns.len(), 1);
    assert_eq!(campaigns[0].severity, "critical");
    assert!(campaigns[0].layers.contains(&KillChainLayer::EdgeSentinel));
    assert!(campaigns[0].layers.contains(&KillChainLayer::HttpCanary));
    assert!(campaigns[0].layers.contains(&KillChainLayer::ZeroRuleWaf));
}
