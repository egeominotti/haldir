use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use haldir_core::{
    ActorClass, ActorKey, ActorState, AuditRecord, BlockedAiSink, CanaryId, CanaryKind,
    CanaryMatch, CanaryTripRecord, ContainmentState, CoreEffect, DeploymentMode,
    EnforcementAction, EnforcementCommand, HaldirConfig, Observation, VirtualTimestamp,
    compute_idempotency_key, evaluate,
};
use ipnet::IpNet;
use proptest::prelude::*;

fn test_ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, last))
}

fn canary_match(id: u8, kind: CanaryKind, source: &str) -> CanaryMatch {
    CanaryMatch {
        canary_id: CanaryId([id; 8]),
        kind,
        token_hash: [id.wrapping_add(1); 32],
        source: source.to_owned(),
    }
}

fn inline_config(shadow_mode: bool) -> HaldirConfig {
    HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode,
        heuristic_blocking: false,
        ..HaldirConfig::default()
    }
}

fn standalone_config(standalone_scanner_xdp_drop: bool) -> HaldirConfig {
    HaldirConfig {
        mode: DeploymentMode::Standalone,
        shadow_mode: false,
        standalone_scanner_xdp_drop,
        ..HaldirConfig::default()
    }
}

fn enforcement_actions(effects: &[CoreEffect]) -> Vec<&EnforcementAction> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            CoreEffect::EnqueueEnforcement(cmd) => Some(&cmd.action),
            _ => None,
        })
        .collect()
}

fn has_drop_ip(effects: &[CoreEffect]) -> bool {
    enforcement_actions(effects)
        .iter()
        .any(|action| matches!(action, EnforcementAction::DropIp { .. }))
}

fn has_tarpit_ip(effects: &[CoreEffect]) -> bool {
    enforcement_actions(effects)
        .iter()
        .any(|action| matches!(action, EnforcementAction::TarpitIp { .. }))
}

fn has_audit_only(effects: &[CoreEffect]) -> bool {
    enforcement_actions(effects)
        .iter()
        .any(|action| matches!(action, EnforcementAction::AuditOnly { .. }))
}

#[test]
fn test_benign_inline_never_blocked_or_tarpitted() {
    let policy = inline_config(false);
    let mut state = ActorState::new(ActorKey::Ip(test_ip(10)));

    for i in 0..100u64 {
        let now = VirtualTimestamp(i * 10);
        let (next, effects) = evaluate(state, Observation::NormalRequest, now, &policy);
        assert_eq!(next.containment, ContainmentState::PassThrough);
        assert_eq!(next.class, ActorClass::Benign);
        assert!(effects.contains(&CoreEffect::ForwardUpstream));
        assert!(!effects.contains(&CoreEffect::DenyBlocked));
        assert!(!effects.contains(&CoreEffect::ServeTarpit));
        assert!(!has_drop_ip(&effects));
        assert!(!has_tarpit_ip(&effects));
        state = next;
    }
}

#[test]
fn test_allowlist_immune_even_on_hard_canary() {
    let mut policy = inline_config(false);
    let allow_net: IpNet = "10.20.0.0/16".parse().expect("valid cidr");
    policy.allowlist_cidrs.push(allow_net);

    let mapped_v6 = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a14, 0x0007));
    let state = ActorState::new(ActorKey::Ip(mapped_v6));
    let (next, effects) = evaluate(
        state,
        Observation::CanaryTripped(canary_match(1, CanaryKind::Route, "path")),
        VirtualTimestamp(1_000),
        &policy,
    );

    assert!(!matches!(
        next.containment,
        ContainmentState::Blocked | ContainmentState::Tarpitted
    ));
    assert!(has_audit_only(&effects));
    assert!(!has_drop_ip(&effects));
    assert!(!has_tarpit_ip(&effects));
    assert!(!effects.contains(&CoreEffect::DenyBlocked));
    assert!(!effects.contains(&CoreEffect::ServeTarpit));
    assert!(effects.contains(&CoreEffect::ForwardUpstream));
}

#[test]
fn test_semantic_canary_classifies_ai_agent_and_emits_tarpit_not_drop() {
    let policy = inline_config(false);
    let state = ActorState::new(ActorKey::Ip(test_ip(20)));
    let (next, effects) = evaluate(
        state,
        Observation::CanaryTripped(canary_match(2, CanaryKind::SemanticNonce, "query")),
        VirtualTimestamp(5_000),
        &policy,
    );

    assert_eq!(next.class, ActorClass::AiAgent);
    assert_eq!(next.containment, ContainmentState::Tarpitted);
    assert_eq!(next.offense_count, 1);
    assert!(effects.contains(&CoreEffect::ServeTarpit));
    assert!(has_tarpit_ip(&effects));
    assert!(!has_drop_ip(&effects));
    assert!(!effects.contains(&CoreEffect::DenyBlocked));

    // Re-tripping semantic canary when already Blocked mid-epoch never downgrades Blocked.
    let (blocked, _) = evaluate(
        next,
        Observation::CanaryTripped(canary_match(3, CanaryKind::Route, "path")),
        VirtualTimestamp(6_000),
        &policy,
    );
    assert_eq!(blocked.containment, ContainmentState::Blocked);

    let (after_semantic, sem_effects) = evaluate(
        blocked,
        Observation::CanaryTripped(canary_match(4, CanaryKind::SemanticNonce, "cookie")),
        VirtualTimestamp(7_000),
        &policy,
    );
    assert_eq!(after_semantic.containment, ContainmentState::Blocked);
    assert!(has_tarpit_ip(&sem_effects));
    assert!(!has_drop_ip(&sem_effects));
}

#[test]
fn test_hard_canary_then_semantic_nonce_aligns_tarpit_ttl_to_active_epoch() {
    let mut policy = inline_config(false);
    policy.blocked_ai_sink = BlockedAiSink::Tarpit;
    policy.classifier.block_ttl_secs = 3_600;
    policy.classifier.tarpit_ttl_secs = 1_800;

    let actor = ActorKey::Ip(test_ip(25));
    let (blocked, block_effects) = evaluate(
        ActorState::new(actor.clone()),
        Observation::CanaryTripped(canary_match(10, CanaryKind::Route, "path")),
        VirtualTimestamp(10_000),
        &policy,
    );
    assert_eq!(blocked.class, ActorClass::Unknown);
    assert_eq!(blocked.containment, ContainmentState::Blocked);
    assert_eq!(blocked.expires_at_ms, 3_610_000);
    assert!(has_drop_ip(&block_effects));

    // Mid-epoch SemanticNonce reclassifies Unknown -> AiAgent and aligns TarpitIp TTL
    // to ceil((expires_at_ms - now) / 1000) when remaining epoch exceeds tarpit_ttl_secs.
    let (reclassified, sem_effects) = evaluate(
        blocked,
        Observation::CanaryTripped(canary_match(11, CanaryKind::SemanticNonce, "query")),
        VirtualTimestamp(20_500),
        &policy,
    );
    assert_eq!(reclassified.class, ActorClass::AiAgent);
    assert_eq!(reclassified.containment, ContainmentState::Blocked);
    assert_eq!(reclassified.expires_at_ms, 3_610_000);
    assert_eq!(reclassified.offense_count, 1);
    assert!(sem_effects.contains(&CoreEffect::ServeTarpit));
    assert!(!has_drop_ip(&sem_effects));
    let tarpit_cmd = sem_effects
        .iter()
        .find_map(|effect| match effect {
            CoreEffect::EnqueueEnforcement(cmd) => Some(cmd),
            _ => None,
        })
        .expect("expected TarpitIp command");
    assert_eq!(tarpit_cmd.ttl_secs, 3_590);
    assert_eq!(
        tarpit_cmd.action,
        EnforcementAction::TarpitIp {
            actor: actor.clone(),
            ttl_secs: 3_590,
        }
    );

    // Late in the same active epoch (610s remaining < 1800s tarpit_ttl_secs), keep tarpit_ttl_secs.
    let (_, late_effects) = evaluate(
        reclassified,
        Observation::CanaryTripped(canary_match(12, CanaryKind::SemanticNonce, "cookie")),
        VirtualTimestamp(3_000_000),
        &policy,
    );
    let late_cmd = late_effects
        .iter()
        .find_map(|effect| match effect {
            CoreEffect::EnqueueEnforcement(cmd) => Some(cmd),
            _ => None,
        })
        .expect("expected TarpitIp command");
    assert_eq!(late_cmd.ttl_secs, 1_800);
    assert_eq!(
        late_cmd.action,
        EnforcementAction::TarpitIp {
            actor,
            ttl_secs: 1_800,
        }
    );
}

#[test]
fn test_credential_canary_emits_global_revoke_plus_drop_or_tarpit_sink() {
    let cred = canary_match(9, CanaryKind::AwsAccessKey, "authorization_sigv4");

    // Non-AI actor -> RevokeCredential + DropIp.
    let mut drop_policy = inline_config(false);
    drop_policy.blocked_ai_sink = BlockedAiSink::Drop;
    let (blocked, effects) = evaluate(
        ActorState::new(ActorKey::Ip(test_ip(30))),
        Observation::CanaryTripped(cred.clone()),
        VirtualTimestamp(1_000),
        &drop_policy,
    );
    assert_eq!(blocked.containment, ContainmentState::Blocked);
    assert!(effects.contains(&CoreEffect::DenyBlocked));
    assert!(enforcement_actions(&effects).iter().any(|action| matches!(
        action,
        EnforcementAction::RevokeCredential { canary_id, token_hash }
            if *canary_id == cred.canary_id && *token_hash == cred.token_hash
    )));
    assert!(has_drop_ip(&effects));
    assert!(!has_tarpit_ip(&effects));

    // Actor already classified as AiAgent + BlockedAiSink::Tarpit -> RevokeCredential + TarpitIp.
    let mut tarpit_policy = inline_config(false);
    tarpit_policy.blocked_ai_sink = BlockedAiSink::Tarpit;
    let mut ai_state = ActorState::new(ActorKey::Ip(test_ip(31)));
    ai_state.class = ActorClass::AiAgent;
    let (ai_blocked, ai_effects) = evaluate(
        ai_state,
        Observation::CanaryTripped(cred.clone()),
        VirtualTimestamp(2_000),
        &tarpit_policy,
    );
    assert_eq!(ai_blocked.containment, ContainmentState::Blocked);
    assert!(ai_effects.contains(&CoreEffect::ServeTarpit));
    assert!(enforcement_actions(&ai_effects).iter().any(|action| matches!(
        action,
        EnforcementAction::RevokeCredential { canary_id, .. } if *canary_id == cred.canary_id
    )));
    assert!(has_tarpit_ip(&ai_effects));
    assert!(!has_drop_ip(&ai_effects));

    // nat_safe_inline_blocking = true in Inline mode avoids blanket L3 DropIp.
    let mut nat_policy = inline_config(false);
    nat_policy.nat_safe_inline_blocking = true;
    nat_policy.blocked_ai_sink = BlockedAiSink::Drop;
    let session_actor = ActorKey::Session {
        ip: test_ip(32),
        fingerprint: [0xAB; 16],
    };
    let (nat_blocked, nat_effects) = evaluate(
        ActorState::new(session_actor.clone()),
        Observation::CanaryTripped(cred),
        VirtualTimestamp(3_000),
        &nat_policy,
    );
    assert_eq!(nat_blocked.containment, ContainmentState::Blocked);
    assert!(!has_drop_ip(&nat_effects));
    assert!(enforcement_actions(&nat_effects).iter().any(|action| matches!(
        action,
        EnforcementAction::TarpitIp { actor, .. } if *actor == session_actor
    )));

    // Route and McpBaitTool are non-credential canaries: no RevokeCredential.
    for kind in [CanaryKind::Route, CanaryKind::McpBaitTool] {
        let (_, route_effects) = evaluate(
            ActorState::new(ActorKey::Ip(test_ip(33))),
            Observation::CanaryTripped(canary_match(12, kind, "route")),
            VirtualTimestamp(4_000),
            &drop_policy,
        );
        assert!(!enforcement_actions(&route_effects).iter().any(|action| {
            matches!(action, EnforcementAction::RevokeCredential { .. })
        }));
        assert!(has_drop_ip(&route_effects));
    }
}

#[test]
fn test_shadow_mode_inline_logs_audit_only_and_forwards() {
    for mode in [DeploymentMode::Inline, DeploymentMode::ForwardAuth] {
        let policy = HaldirConfig {
            mode,
            shadow_mode: true,
            ..HaldirConfig::default()
        };
        let state = ActorState::new(ActorKey::Ip(test_ip(40)));
        let (next, effects) = evaluate(
            state,
            Observation::CanaryTripped(canary_match(5, CanaryKind::BearerToken, "authorization_bearer")),
            VirtualTimestamp(1_000),
            &policy,
        );

        assert_eq!(next.containment, ContainmentState::PassThrough);
        assert_eq!(next.offense_count, 0);
        assert!(has_audit_only(&effects));
        assert!(effects.contains(&CoreEffect::ForwardUpstream));
        assert!(!has_drop_ip(&effects));
        assert!(!has_tarpit_ip(&effects));
        assert!(!effects.contains(&CoreEffect::DenyBlocked));
    }
}

#[test]
fn test_ttl_expiry_decays_to_monitored_and_increments_offense_count() {
    let mut policy = inline_config(false);
    policy.classifier.block_ttl_secs = 100;
    policy.classifier.max_ttl_secs = 350;

    let actor = ActorKey::Ip(test_ip(50));
    let route_canary = canary_match(7, CanaryKind::Route, "path");

    // Offense 1: TTL = 100s -> expires at 101_000ms.
    let (s1, e1) = evaluate(
        ActorState::new(actor),
        Observation::CanaryTripped(route_canary.clone()),
        VirtualTimestamp(1_000),
        &policy,
    );
    assert_eq!(s1.containment, ContainmentState::Blocked);
    assert_eq!(s1.offense_count, 1);
    assert_eq!(s1.expires_at_ms, 101_000);
    let key1 = e1
        .iter()
        .find_map(|e| match e {
            CoreEffect::EnqueueEnforcement(cmd) => Some(cmd.idempotency_key),
            _ => None,
        })
        .expect("expected enforcement command");

    // Mid-epoch normal request cannot downgrade Blocked and keeps offense_count == 1.
    let (s_mid, e_mid) = evaluate(
        s1.clone(),
        Observation::NormalRequest,
        VirtualTimestamp(50_000),
        &policy,
    );
    assert_eq!(s_mid.containment, ContainmentState::Blocked);
    assert_eq!(s_mid.offense_count, 1);
    assert_eq!(s_mid.expires_at_ms, 101_000);
    assert!(e_mid.contains(&CoreEffect::DenyBlocked));

    // Mid-epoch duplicate canary trip produces identical idempotency_key for deduplication.
    let (s_dup, e_dup) = evaluate(
        s_mid,
        Observation::CanaryTripped(route_canary.clone()),
        VirtualTimestamp(60_000),
        &policy,
    );
    assert_eq!(s_dup.offense_count, 1);
    let key_dup = e_dup
        .iter()
        .find_map(|e| match e {
            CoreEffect::EnqueueEnforcement(cmd) => Some(cmd.idempotency_key),
            _ => None,
        })
        .expect("expected enforcement command");
    assert_eq!(key1, key_dup);

    // Advance past expires_at_ms: decays to Monitored while keeping offense_count == 1.
    let (s_exp, e_exp) = evaluate(
        s_dup,
        Observation::NormalRequest,
        VirtualTimestamp(101_000),
        &policy,
    );
    assert_eq!(s_exp.containment, ContainmentState::Monitored);
    assert_eq!(s_exp.offense_count, 1);
    assert_eq!(s_exp.expires_at_ms, 0);
    assert!(e_exp.contains(&CoreEffect::ForwardUpstream));

    // Offense 2: doubles TTL (200s) and produces a distinct idempotency_key.
    let (s2, e2) = evaluate(
        s_exp,
        Observation::CanaryTripped(route_canary.clone()),
        VirtualTimestamp(102_000),
        &policy,
    );
    assert_eq!(s2.containment, ContainmentState::Blocked);
    assert_eq!(s2.offense_count, 2);
    assert_eq!(s2.expires_at_ms, 302_000);
    let key2 = e2
        .iter()
        .find_map(|e| match e {
            CoreEffect::EnqueueEnforcement(cmd) => Some(cmd.idempotency_key),
            _ => None,
        })
        .expect("expected enforcement command");
    assert_ne!(key1, key2);

    // Offense 3: 400s capped at max_ttl_secs = 350s.
    let (s3, _) = evaluate(
        s2,
        Observation::CanaryTripped(route_canary),
        VirtualTimestamp(302_000),
        &policy,
    );
    assert_eq!(s3.offense_count, 3);
    assert_eq!(s3.expires_at_ms, 652_000);
}

#[test]
fn test_sawtooth_cadence_distinguishes_scanner_human_ai() {
    let policy = standalone_config(false);

    // Uniform 30ms bursts -> Scanner.
    let mut scanner = ActorState::new(ActorKey::Ip(test_ip(60)));
    for i in 0..7u64 {
        let (next, _) = evaluate(
            scanner,
            Observation::DecoyProbe,
            VirtualTimestamp(i * 30),
            &policy,
        );
        scanner = next;
    }
    assert_eq!(scanner.class, ActorClass::Scanner);

    // 4s inference pause + 3x 80ms clean tool burst -> AiAgent.
    let mut ai = ActorState::new(ActorKey::Ip(test_ip(61)));
    for ts in [0u64, 4_000, 4_080, 4_160, 4_240] {
        let (next, _) = evaluate(
            ai,
            Observation::ShellCommand {
                has_typos: false,
                cmd_len: 48,
            },
            VirtualTimestamp(ts),
            &policy,
        );
        ai = next;
    }
    assert_eq!(ai.class, ActorClass::AiAgent);

    // Human jitter + typo edits -> HumanAttacker.
    let mut human = ActorState::new(ActorKey::Ip(test_ip(62)));
    for (ts, has_typos) in [
        (0u64, false),
        (650, true),
        (1_850, false),
        (2_600, true),
        (4_700, false),
    ] {
        let (next, _) = evaluate(
            human,
            Observation::ShellCommand {
                has_typos,
                cmd_len: 12,
            },
            VirtualTimestamp(ts),
            &policy,
        );
        human = next;
    }
    assert_eq!(human.class, ActorClass::HumanAttacker);
}

#[test]
fn test_standalone_scanner_xdp_drop_forbidden_in_inline() {
    // Standalone with standalone_scanner_xdp_drop = true drops confirmed scanners.
    let standalone_policy = standalone_config(true);
    let mut standalone_state = ActorState::new(ActorKey::Ip(test_ip(70)));
    let mut saw_drop = false;
    for i in 0..7u64 {
        let (next, effects) = evaluate(
            standalone_state,
            Observation::DecoyProbe,
            VirtualTimestamp(i * 30),
            &standalone_policy,
        );
        if has_drop_ip(&effects) {
            saw_drop = true;
        }
        standalone_state = next;
    }
    assert_eq!(standalone_state.class, ActorClass::Scanner);
    assert_eq!(standalone_state.containment, ContainmentState::Blocked);
    assert!(saw_drop);

    // Default Inline (heuristic_blocking = false) NEVER drops scanners on heuristics.
    let inline_policy = inline_config(false);
    let mut inline_state = ActorState::new(ActorKey::Ip(test_ip(71)));
    for i in 0..10u64 {
        let (next, effects) = evaluate(
            inline_state,
            Observation::DecoyProbe,
            VirtualTimestamp(i * 30),
            &inline_policy,
        );
        assert_ne!(next.containment, ContainmentState::Blocked);
        assert_ne!(next.containment, ContainmentState::Tarpitted);
        assert!(!has_drop_ip(&effects));
        assert!(!has_tarpit_ip(&effects));
        inline_state = next;
    }
    assert_eq!(inline_state.class, ActorClass::Scanner);

    // Opt-in heuristic_blocking = true + shadow_mode = false in Inline permits DropIp.
    let mut opt_in_inline = inline_config(false);
    opt_in_inline.heuristic_blocking = true;
    let mut opt_in_state = ActorState::new(ActorKey::Ip(test_ip(72)));
    let mut opt_in_drop = false;
    for i in 0..7u64 {
        let (next, effects) = evaluate(
            opt_in_state,
            Observation::DecoyProbe,
            VirtualTimestamp(i * 30),
            &opt_in_inline,
        );
        if has_drop_ip(&effects) {
            opt_in_drop = true;
        }
        opt_in_state = next;
    }
    assert!(opt_in_drop);
    assert_eq!(opt_in_state.containment, ContainmentState::Blocked);
}

#[test]
fn test_tetragon_file_sigkill_targets_workload_not_external_ip() {
    let policy = inline_config(false);
    let workload = ActorKey::Workload {
        cluster: "prod-us".to_owned(),
        namespace: "payments".to_owned(),
        pod: "payments-api-7f8b".to_owned(),
        pod_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9))),
    };

    // File/process SIGKILL with remote_ip = None -> IsolateWorkload ONLY, never DropIp.
    let (next_wl, wl_effects) = evaluate(
        ActorState::new(workload.clone()),
        Observation::KernelCanaryTripped {
            workload: workload.clone(),
            remote_ip: None,
            rule: "haldir-canary-sigkill".to_owned(),
        },
        VirtualTimestamp(1_000),
        &policy,
    );
    assert_eq!(next_wl.containment, ContainmentState::Blocked);
    assert!(wl_effects.contains(&CoreEffect::DenyBlocked));
    assert!(!has_drop_ip(&wl_effects));
    assert!(enforcement_actions(&wl_effects).iter().any(|action| matches!(
        action,
        EnforcementAction::IsolateWorkload { cluster, namespace, pod, pod_ip }
            if cluster == "prod-us"
                && namespace == "payments"
                && pod == "payments-api-7f8b"
                && *pod_ip == Some(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9)))
    )));

    // Network kprobe with remote_ip = Some(ip) -> DropIp.
    let remote = test_ip(77);
    let (next_net, net_effects) = evaluate(
        ActorState::new(workload.clone()),
        Observation::KernelCanaryTripped {
            workload,
            remote_ip: Some(remote),
            rule: "haldir-c2-egress".to_owned(),
        },
        VirtualTimestamp(2_000),
        &policy,
    );
    assert_eq!(next_net.containment, ContainmentState::Blocked);
    assert!(enforcement_actions(&net_effects).iter().any(|action| matches!(
        action,
        EnforcementAction::DropIp { ip, .. } if *ip == remote
    )));
}

/// `ReportKernelPolicy` in `HaldirSafety.tla`: a detect-only policy is recorded and changes
/// neither the containment of the workload, whatever it is, nor its epoch.
#[test]
fn test_detect_only_kernel_policy_reports_and_never_isolates() {
    let workload = ActorKey::Workload {
        cluster: "prod".to_owned(),
        namespace: "shop".to_owned(),
        pod: "php-0".to_owned(),
        pod_ip: None,
    };
    let report = || Observation::KernelPolicyReported {
        workload: workload.clone(),
        rule: "haldir-anti-rce".to_owned(),
    };
    let mut isolated = ActorState::new(workload.clone());
    isolated.containment = ContainmentState::Blocked;
    isolated.expires_at_ms = 5_000;
    isolated.offense_count = 1;
    for shadow in [false, true] {
        for before in [ActorState::new(workload.clone()), isolated.clone()] {
            let was_isolated = before.containment == ContainmentState::Blocked;
            let (after, effects) = evaluate(before.clone(), report(), VirtualTimestamp(1_000), &inline_config(shadow));
            assert_eq!(after, before);
            assert_eq!(effects.contains(&CoreEffect::DenyBlocked), was_isolated, "{effects:?}");
            assert!(matches!(
                enforcement_actions(&effects)[..],
                [EnforcementAction::AuditOnly { reason }]
                    if reason == "kernel_policy_detected:haldir-anti-rce prod/shop/php-0"
            ), "{effects:?}");
            assert!(effects.iter().any(|effect| matches!(
                effect,
                CoreEffect::EmitAudit(audit) if audit.shadow_mode == shadow && audit.reason == "kernel_canary_tripped"
            )), "{effects:?}");
        }
    }
    // Once the ban is over, a report does not keep it alive.
    let (after, _) = evaluate(isolated, report(), VirtualTimestamp(5_000), &inline_config(false));
    assert_eq!((after.containment, after.offense_count), (ContainmentState::Monitored, 1));
}

#[test]
fn test_enforcement_types_serde_and_idempotency_key_canonical() {
    let action_v4 = EnforcementAction::DropIp {
        ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
        ttl_secs: 3600,
    };
    let action_v6 = EnforcementAction::DropIp {
        ip: IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6405)),
        ttl_secs: 3600,
    };
    let k_v4 = compute_idempotency_key(&action_v4, Some(CanaryId([1; 8])), 2);
    let k_v6 = compute_idempotency_key(&action_v6, Some(CanaryId([1; 8])), 2);
    assert_eq!(k_v4, k_v6);
    assert_ne!(
        k_v4,
        compute_idempotency_key(&action_v4, Some(CanaryId([1; 8])), 3)
    );

    let cmd = EnforcementCommand::new(action_v4.clone(), Some(CanaryId([1; 8])), 2, 10_000, 3600);
    let trip = CanaryTripRecord {
        timestamp_ms: 10_000,
        actor: ActorKey::Ip(test_ip(5)),
        canary_id: CanaryId([1; 8]),
        kind: CanaryKind::Route,
        token_hash: [0x22; 32],
        source: "path".to_owned(),
        action: action_v4.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: 10_000,
        actor: ActorKey::Ip(test_ip(5)),
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(CanaryId([1; 8])),
        canary_kind: Some(CanaryKind::Route),
        action: Some(action_v4),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    };

    let cmd_rt: EnforcementCommand =
        serde_json::from_str(&serde_json::to_string(&cmd).expect("ser cmd")).expect("de cmd");
    let trip_rt: CanaryTripRecord =
        serde_json::from_str(&serde_json::to_string(&trip).expect("ser trip")).expect("de trip");
    let audit_rt: AuditRecord =
        serde_json::from_str(&serde_json::to_string(&audit).expect("ser audit")).expect("de audit");

    assert_eq!(cmd, cmd_rt);
    assert_eq!(trip, trip_rt);
    assert_eq!(audit, audit_rt);
}

fn arb_canary_kind() -> impl Strategy<Value = CanaryKind> {
    prop_oneof![
        Just(CanaryKind::Route),
        Just(CanaryKind::BearerToken),
        Just(CanaryKind::ApiKey),
        Just(CanaryKind::AwsAccessKey),
        Just(CanaryKind::SshPubKey),
        Just(CanaryKind::SemanticNonce),
        Just(CanaryKind::McpBaitTool),
    ]
}

fn arb_observation(workload: ActorKey) -> impl Strategy<Value = Observation> {
    let reported = workload.clone();
    prop_oneof![
        Just(Observation::KernelPolicyReported { workload: reported, rule: "fuzz-detect".to_owned() }),
        Just(Observation::NormalRequest),
        Just(Observation::DecoyProbe),
        Just(Observation::HoneypotCheckProbe),
        Just(Observation::BackendFault),
        (any::<bool>(), 0usize..256).prop_map(|(has_typos, cmd_len)| {
            Observation::ShellCommand { has_typos, cmd_len }
        }),
        (any::<u8>(), arb_canary_kind())
            .prop_map(|(id, kind)| Observation::CanaryTripped(canary_match(id, kind, "fuzz"))),
        (any::<Option<u8>>()).prop_map(move |opt_last| Observation::KernelCanaryTripped {
            workload: workload.clone(),
            remote_ip: opt_last.map(test_ip),
            rule: "fuzz-rule".to_owned(),
        }),
    ]
}

fn arb_non_canary_observation() -> impl Strategy<Value = Observation> {
    prop_oneof![
        Just(Observation::KernelPolicyReported { workload: ActorKey::Ip(test_ip(99)), rule: "fuzz-detect".to_owned() }),
        Just(Observation::NormalRequest),
        Just(Observation::DecoyProbe),
        Just(Observation::HoneypotCheckProbe),
        Just(Observation::BackendFault),
        (any::<bool>(), 0usize..256).prop_map(|(has_typos, cmd_len)| {
            Observation::ShellCommand { has_typos, cmd_len }
        }),
    ]
}

fn containment_rank(s: ContainmentState) -> u8 {
    match s {
        ContainmentState::PassThrough => 0,
        ContainmentState::Monitored => 1,
        ContainmentState::DecoyStateful => 2,
        ContainmentState::Tarpitted => 3,
        ContainmentState::Blocked => 4,
    }
}

proptest! {
    #[test]
    fn prop_allowlist_protected_and_epoch_monotonic(
        steps in prop::collection::vec(
            (0u64..10_000, arb_observation(ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))))),
            1..40
        ),
        shadow_mode in any::<bool>(),
        mode in prop_oneof![
            Just(DeploymentMode::Standalone),
            Just(DeploymentMode::Inline),
            Just(DeploymentMode::ForwardAuth),
        ],
    ) {
        let mut policy = HaldirConfig {
            mode,
            shadow_mode,
            heuristic_blocking: true,
            standalone_scanner_xdp_drop: true,
            ..HaldirConfig::default()
        };
        policy.allowlist_cidrs.push("10.0.0.0/8".parse().expect("valid cidr"));

        let mut state = ActorState::new(ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        let mut now_ms = 0u64;
        for (dt, obs) in steps {
            now_ms = now_ms.saturating_add(dt);
            let prev_containment = state.containment;
            let prev_expires = state.expires_at_ms;
            let (next, effects) = evaluate(state, obs, VirtualTimestamp(now_ms), &policy);

            // InvAllowlistProtected
            prop_assert!(!matches!(
                next.containment,
                ContainmentState::Tarpitted | ContainmentState::Blocked
            ));
            prop_assert!(!has_drop_ip(&effects));
            prop_assert!(!has_tarpit_ip(&effects));

            // Epoch monotonicity (vacuously true when never active)
            if now_ms < prev_expires && next.expires_at_ms > now_ms {
                prop_assert!(containment_rank(next.containment) >= containment_rank(prev_containment));
            }
            state = next;
        }
    }

    #[test]
    fn prop_zero_fp_benign_fail_open_and_epoch_monotonic_inline(
        steps in prop::collection::vec((0u64..5_000_000, arb_non_canary_observation()), 1..40),
        mode in prop_oneof![Just(DeploymentMode::Inline), Just(DeploymentMode::ForwardAuth)],
        shadow_mode in any::<bool>(),
    ) {
        let policy = HaldirConfig {
            mode,
            shadow_mode,
            heuristic_blocking: false,
            ..HaldirConfig::default()
        };

        let mut state = ActorState::new(ActorKey::Ip(test_ip(99)));
        let mut now_ms = 0u64;
        for (dt, obs) in steps {
            now_ms = now_ms.saturating_add(dt);
            let is_fault = matches!(obs, Observation::BackendFault);
            let (next, effects) = evaluate(state, obs, VirtualTimestamp(now_ms), &policy);

            // InvZeroFalsePositiveBenign
            prop_assert!(!matches!(
                next.containment,
                ContainmentState::Tarpitted | ContainmentState::Blocked
            ));
            prop_assert!(!has_drop_ip(&effects));
            prop_assert!(!has_tarpit_ip(&effects));

            // InvFailOpenInline
            if is_fault {
                prop_assert!(effects.contains(&CoreEffect::ForwardUpstream));
                prop_assert!(!effects.contains(&CoreEffect::DenyBlocked));
            }
            state = next;
        }
    }

    #[test]
    fn prop_epoch_monotonic_with_canaries_and_ttl_expiry(
        steps in prop::collection::vec(
            (0u64..2_500_000, arb_observation(ActorKey::Workload {
                cluster: "c".to_owned(),
                namespace: "n".to_owned(),
                pod: "p".to_owned(),
                pod_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))),
            })),
            1..50
        ),
        mode in prop_oneof![
            Just(DeploymentMode::Standalone),
            Just(DeploymentMode::Inline),
            Just(DeploymentMode::ForwardAuth),
        ],
        sink in prop_oneof![Just(BlockedAiSink::Drop), Just(BlockedAiSink::Tarpit)],
        nat_safe in any::<bool>(),
    ) {
        let mut policy = HaldirConfig {
            mode,
            shadow_mode: false,
            blocked_ai_sink: sink,
            nat_safe_inline_blocking: nat_safe,
            ..HaldirConfig::default()
        };
        policy.classifier.block_ttl_secs = 1_000;
        policy.classifier.tarpit_ttl_secs = 500;
        policy.classifier.max_ttl_secs = 4_000;

        let mut state = ActorState::new(ActorKey::Ip(test_ip(88)));
        let mut now_ms = 0u64;
        for (dt, obs) in steps {
            now_ms = now_ms.saturating_add(dt);
            let prev = state.clone();
            let was_active = matches!(
                prev.containment,
                ContainmentState::Tarpitted | ContainmentState::Blocked
            ) && now_ms < prev.expires_at_ms;
            let is_fault = matches!(obs, Observation::BackendFault);

            let (next, effects) = evaluate(state, obs, VirtualTimestamp(now_ms), &policy);

            if was_active {
                prop_assert!(
                    containment_rank(next.containment) >= containment_rank(prev.containment),
                    "downgraded mid-epoch: {:?} -> {:?} at now={} expires={}",
                    prev.containment,
                    next.containment,
                    now_ms,
                    prev.expires_at_ms
                );
                prop_assert!(next.expires_at_ms >= prev.expires_at_ms);
            }

            if matches!(mode, DeploymentMode::Inline | DeploymentMode::ForwardAuth)
                && is_fault
                && !was_active
            {
                prop_assert!(effects.contains(&CoreEffect::ForwardUpstream));
            }

            // Offense count never decreases.
            prop_assert!(next.offense_count >= prev.offense_count);

            state = next;
        }
    }
}

#[test]
fn test_exploit_trap_semantic_canary_preserves_exploit_reason_in_audit() {
    let exploit_match = CanaryMatch {
        canary_id: CanaryId([0xEE; 8]),
        kind: CanaryKind::SemanticNonce,
        token_hash: [0x11; 32],
        source: "exploit_trap:ssrf_cloud_metadata".to_owned(),
    };

    let active_policy = inline_config(false);
    let (_, active_effects) = evaluate(
        ActorState::new(ActorKey::Ip(test_ip(91))),
        Observation::CanaryTripped(exploit_match.clone()),
        VirtualTimestamp(1_000),
        &active_policy,
    );
    let active_reason = active_effects.iter().find_map(|eff| match eff {
        CoreEffect::EmitAudit(audit) => Some(audit.reason.as_str()),
        _ => None,
    });
    assert_eq!(active_reason, Some("exploit_trap:ssrf_cloud_metadata"));

    let shadow_policy = inline_config(true);
    let (_, shadow_effects) = evaluate(
        ActorState::new(ActorKey::Ip(test_ip(92))),
        Observation::CanaryTripped(exploit_match),
        VirtualTimestamp(2_000),
        &shadow_policy,
    );
    let shadow_reason = shadow_effects.iter().find_map(|eff| match eff {
        CoreEffect::EmitAudit(audit) => Some(audit.reason.as_str()),
        _ => None,
    });
    assert_eq!(shadow_reason, Some("shadow_exploit_trap:ssrf_cloud_metadata"));
}

fn class_after_steady_probes(classifier_toml: &str) -> ActorClass {
    let policy = HaldirConfig::from_toml(&format!("[classifier]\n{classifier_toml}\n"))
        .expect("an existing configuration must keep loading");
    let mut state = ActorState::new(ActorKey::Ip(test_ip(63)));
    for i in 0..500u64 {
        state = evaluate(state, Observation::DecoyProbe, VirtualTimestamp(i * 50), &policy).0;
    }
    state.class
}

#[test]
fn scanner_is_detected_when_min_events_exceeds_the_observation_window() {
    for toml in [
        "",
        "scanner_min_events = 16",
        "scanner_min_events = 17",
        "inter_arrival_window = 4",
        "scanner_min_events = 4\ninter_arrival_window = 4",
    ] {
        assert_eq!(class_after_steady_probes(toml), ActorClass::Scanner, "[classifier] {toml:?}");
    }
}

#[test]
fn scanner_min_events_below_the_window_is_used_as_written() {
    let policy = HaldirConfig::from_toml("[classifier]\nscanner_min_events = 12\n").expect("config");
    let mut state = ActorState::new(ActorKey::Ip(test_ip(64)));
    for i in 0..12u64 {
        state = evaluate(state, Observation::DecoyProbe, VirtualTimestamp(i * 50), &policy).0;
        assert_ne!(state.class, ActorClass::Scanner, "11 intervals are below the threshold of 12");
    }
    state = evaluate(state, Observation::DecoyProbe, VirtualTimestamp(600), &policy).0;
    assert_eq!(state.class, ActorClass::Scanner);
}

/// A ban in force answers every request of its actor, in shadow mode too; an address that was
/// allowlisted meanwhile gets the normal answer at once.
#[test]
fn a_ban_in_force_decides_the_answer_unless_the_actor_is_allowlisted() {
    let ip = test_ip(70);
    let observations = [
        Observation::NormalRequest,
        Observation::BackendFault,
        Observation::DecoyProbe,
        Observation::HoneypotCheckProbe,
        Observation::ShellCommand { has_typos: false, cmd_len: 4 },
        Observation::CanaryTripped(canary_match(1, CanaryKind::SemanticNonce, "test")),
        Observation::CanaryTripped(canary_match(2, CanaryKind::Route, "test")),
        Observation::KernelPolicyReported { workload: ActorKey::Ip(ip), rule: "test".to_owned() },
        Observation::KernelCanaryTripped { workload: ActorKey::Ip(ip), remote_ip: None, rule: "test".to_owned() },
    ];
    for (containment, banned_answer) in
        [(ContainmentState::Blocked, CoreEffect::DenyBlocked), (ContainmentState::Tarpitted, CoreEffect::ServeTarpit)]
    {
        for shadow_mode in [true, false] {
            for obs in &observations {
                for allowlisted in [true, false] {
                    let mut policy = inline_config(shadow_mode);
                    policy.allowlist_cidrs = if allowlisted { vec![ip.into()] } else { Vec::new() };
                    let mut state = ActorState::new(ActorKey::Ip(ip));
                    (state.containment, state.expires_at_ms) = (containment, 100_000);
                    let (_, effects) = evaluate(state, obs.clone(), VirtualTimestamp(1_000), &policy);
                    let forwards = effects.contains(&CoreEffect::ForwardUpstream);
                    let context = format!("{containment:?} shadow={shadow_mode} allowlisted={allowlisted} {obs:?}: {effects:?}");
                    assert_eq!(forwards, allowlisted, "{context}");
                    if !allowlisted && matches!(obs, Observation::NormalRequest | Observation::BackendFault) {
                        assert!(effects.contains(&banned_answer), "{context}");
                    }
                }
            }
        }
    }
}

/// The costly decoy is for people and AI agents with a long command or a suspicion against them.
#[test]
fn a_shell_command_gets_the_costly_decoy_only_when_worth_it() {
    let policy = HaldirConfig { mode: DeploymentMode::Standalone, ..HaldirConfig::default() };
    for (class, suspicion_score, cmd_len, tier_hint) in [
        (ActorClass::AiAgent, 0, 31, 0), (ActorClass::AiAgent, 0, 32, 1), (ActorClass::AiAgent, 1, 2, 1),
        (ActorClass::HumanAttacker, 2, 2, 1), (ActorClass::Scanner, 1, 64, 0),
    ] {
        let mut state = ActorState::new(ActorKey::Ip(test_ip(71)));
        (state.class, state.suspicion_score) = (class, suspicion_score);
        let obs = Observation::ShellCommand { has_typos: false, cmd_len };
        let (_, effects) = evaluate(state, obs, VirtualTimestamp(1_000), &policy);
        assert!(effects.contains(&CoreEffect::ServeDecoy { tier_hint }), "{class:?} {suspicion_score} {cmd_len}: {effects:?}");
    }
}
