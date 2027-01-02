use std::net::{IpAddr, Ipv4Addr};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, ContainmentState, EdlEntry,
    EnforcementAction, MitreFramework, StixBundleInput, classify_action_mitre, classify_audit_mitre,
    correlate_audit_records, render_stix_bundle,
};
use ipnet::IpNet;

fn sample_audit(
    ip: Ipv4Addr,
    actor_class: ActorClass,
    containment: ContainmentState,
    canary_kind: Option<CanaryKind>,
    decision: &str,
    reason: &str,
) -> AuditRecord {
    AuditRecord {
        timestamp_ms: 1_700_000_000_000,
        actor: ActorKey::Ip(IpAddr::V4(ip)),
        actor_class,
        containment,
        offense_count: 1,
        canary_id: canary_kind.map(|_| CanaryId([0xAB; 8])),
        canary_kind,
        action: None,
        decision: decision.to_owned(),
        shadow_mode: false,
        reason: reason.to_owned(),
    }
}

#[test]
fn mitre_classifier_maps_exploit_waf_ai_ssh_kernel_and_d3fend() {
    let exploit = sample_audit(
        Ipv4Addr::new(198, 51, 100, 10),
        ActorClass::Scanner,
        ContainmentState::Blocked,
        None,
        "block",
        "exploit_trap:log4shell_jndi",
    );
    let refs = classify_audit_mitre(&exploit);
    assert!(refs.iter().any(|r| r.id == "T1190" && r.framework == MitreFramework::Attack));
    assert!(refs.iter().any(|r| r.framework == MitreFramework::D3fend));

    let webshell = sample_audit(
        Ipv4Addr::new(198, 51, 100, 11),
        ActorClass::Scanner,
        ContainmentState::Blocked,
        None,
        "block",
        "exploit_trap:webshell_probe",
    );
    assert!(classify_audit_mitre(&webshell).iter().any(|r| r.id == "T1505.003"));

    let ai_mcp = sample_audit(
        Ipv4Addr::new(198, 51, 100, 12),
        ActorClass::AiAgent,
        ContainmentState::Tarpitted,
        Some(CanaryKind::McpBaitTool),
        "tarpit",
        "mcp_bait_tool_invoked",
    );
    let ai_refs = classify_audit_mitre(&ai_mcp);
    assert!(ai_refs.iter().any(|r| r.framework == MitreFramework::Atlas && r.id.starts_with("AML.T")));
    assert!(ai_refs.iter().any(|r| r.framework == MitreFramework::D3fend && r.id == "D3-DTP"));

    let aws_canary = sample_audit(
        Ipv4Addr::new(198, 51, 100, 13),
        ActorClass::HumanAttacker,
        ContainmentState::Blocked,
        Some(CanaryKind::AwsAccessKey),
        "revoke",
        "aws_access_key_trip",
    );
    let aws_refs = classify_audit_mitre(&aws_canary);
    assert!(aws_refs.iter().any(|r| r.id == "T1552.001"));
    assert!(aws_refs.iter().any(|r| r.id == "D3-DC"));

    let ssh = sample_audit(
        Ipv4Addr::new(198, 51, 100, 14),
        ActorClass::HumanAttacker,
        ContainmentState::DecoyStateful,
        None,
        "audit",
        "ssh_lateral_movement_command",
    );
    assert!(classify_audit_mitre(&ssh).iter().any(|r| r.id == "T1021.004"));

    let kernel = sample_audit(
        Ipv4Addr::new(198, 51, 100, 15),
        ActorClass::HumanAttacker,
        ContainmentState::Blocked,
        None,
        "tetragon_kprobe",
        "tetragon:ld_so_preload_write",
    );
    let k_refs = classify_audit_mitre(&kernel);
    assert!(k_refs.iter().any(|r| r.id == "T1574.006"));

    let ai_guard = sample_audit(
        Ipv4Addr::new(198, 51, 100, 16),
        ActorClass::AiAgent,
        ContainmentState::Tarpitted,
        None,
        "waf_tarpit",
        "zero_rule_waf:prompt_injection",
    );
    let g_refs = classify_audit_mitre(&ai_guard);
    assert!(g_refs.iter().any(|r| r.id == "AML.T0051" && r.framework == MitreFramework::Atlas));
}

#[test]
fn correlated_campaign_carries_deduplicated_mitre_techniques() {
    let ip = Ipv4Addr::new(203, 0, 113, 42);
    let events = vec![
        sample_audit(
            ip,
            ActorClass::AiAgent,
            ContainmentState::Tarpitted,
            Some(CanaryKind::Route),
            "tarpit",
            "stealth_canary_route",
        ),
        sample_audit(
            ip,
            ActorClass::AiAgent,
            ContainmentState::Blocked,
            None,
            "waf_block",
            "zero_rule_waf:sqli",
        ),
    ];
    let campaigns = correlate_audit_records(&events);
    assert_eq!(campaigns.len(), 1);
    let ids: Vec<&str> = campaigns[0].mitre_techniques.iter().map(|t| t.id.as_ref()).collect();
    assert!(ids.contains(&"T1190"), "expected T1190 in {ids:?}");
    assert!(ids.contains(&"D3-DTP"), "expected D3-DTP in {ids:?}");
    let unique: std::collections::BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(ids.len(), unique.len(), "mitre_techniques must be deduplicated");
}

#[test]
fn classify_action_mitre_returns_non_empty_mappings_for_enforcement_actions() {
    let drop_refs = classify_action_mitre(
        &EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            ttl_secs: 3600,
        },
        None,
    );
    assert!(!drop_refs.is_empty());
    let revoke_refs = classify_action_mitre(
        &EnforcementAction::RevokeCredential {
            canary_id: CanaryId([1; 8]),
            token_hash: [2; 32],
        },
        None,
    );
    assert!(revoke_refs.iter().any(|r| r.id == "T1552.001"));
    assert!(revoke_refs.iter().any(|r| r.id == "D3-DC"));
}

#[test]
fn stix2_bundle_excludes_allowlist_is_deterministic_and_links_mitre_attack_patterns() {
    let allowlist: Vec<IpNet> = vec!["198.51.100.0/24".parse().expect("net")];
    let entries = vec![
        EdlEntry { net: "198.51.100.77/32".parse().expect("n"), is_drop: true },
        EdlEntry { net: "203.0.113.55/32".parse().expect("n"), is_drop: true },
        EdlEntry { net: "2001:db8:abcd::/64".parse().expect("n"), is_drop: false },
    ];
    let events = vec![sample_audit(
        Ipv4Addr::new(203, 0, 113, 55),
        ActorClass::AiAgent,
        ContainmentState::Blocked,
        Some(CanaryKind::Route),
        "block",
        "exploit_trap:log4shell_jndi",
    )];
    let input = StixBundleInput {
        node_label: "haldir-prod-eu",
        now_ms: 1_700_000_000_000,
        entries: &entries,
        allowlist: &allowlist,
        audit_events: &events,
    };
    let (json1, etag1, count1) = render_stix_bundle(&input);
    let (json2, etag2, count2) = render_stix_bundle(&input);
    assert_eq!(json1, json2, "STIX JSON must be deterministic");
    assert_eq!(etag1, etag2, "STIX ETag must be deterministic");
    assert_eq!(count1, 2, "allowlisted IP must be excluded from STIX indicators");
    assert_eq!(count1, count2);
    let val: serde_json::Value = serde_json::from_str(&json1).expect("valid STIX JSON");
    assert_eq!(val["type"].as_str(), Some("bundle"));
    assert_eq!(val["spec_version"].as_str(), Some("2.1"));
    let objects = val["objects"].as_array().expect("objects");
    assert!(objects.iter().any(|o| o["type"] == "identity"));
    assert!(objects.iter().any(|o| o["type"] == "indicator" && o["pattern"] == "[ipv4-addr:value = '203.0.113.55']"));
    assert!(objects.iter().any(|o| o["type"] == "indicator" && o["pattern"] == "[ipv6-addr:value ISSUBSET '2001:db8:abcd::/64']"));
    assert!(!json1.contains("198.51.100.77"), "allowlisted IP must never leak into STIX");
    assert!(objects.iter().any(|o| o["type"] == "attack-pattern" && o["external_references"][0]["external_id"] == "T1190"));
    assert!(objects.iter().any(|o| o["type"] == "relationship" && o["relationship_type"] == "indicates"));
}
