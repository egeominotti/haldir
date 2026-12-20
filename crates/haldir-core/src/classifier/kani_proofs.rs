use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net};

use crate::actor::ActorKey;
use crate::canary::{CanaryId, CanaryKind, CanaryMatch};
use crate::enforcement::EnforcementAction;
use crate::policy::{BlockedAiSink, DeploymentMode, HaldirConfig};

use super::{ActorState, ContainmentState, CoreEffect, Observation, VirtualTimestamp, evaluate};

#[kani::proof]
fn verify_allowlist_and_zero_fp_invariants() {
    let Ok(allow_net) = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8) else {
        return;
    };
    let mode = if kani::any::<bool>() {
        DeploymentMode::Inline
    } else {
        DeploymentMode::ForwardAuth
    };
    let policy = HaldirConfig {
        mode,
        shadow_mode: kani::any::<bool>(),
        heuristic_blocking: false,
        allowlist_cidrs: vec![IpNet::V4(allow_net)],
        blocked_ai_sink: if kani::any::<bool>() {
            BlockedAiSink::Tarpit
        } else {
            BlockedAiSink::Drop
        },
        ..HaldirConfig::default()
    };

    // Case 1: Allowlisted actors never reach Blocked or Tarpitted or receive DropIp/TarpitIp.
    let allow_ip = IpAddr::V4(Ipv4Addr::new(10, kani::any(), kani::any(), kani::any()));
    let mut allow_state = ActorState::new(ActorKey::Ip(allow_ip));
    let mut t: u64 = 0;
    for _ in 0..3 {
        let dt: u64 = kani::any();
        t = t.saturating_add(dt);
        let choice: u8 = kani::any();
        let obs = match choice % 8 {
            0 => Observation::NormalRequest,
            1 => Observation::DecoyProbe,
            2 => Observation::HoneypotCheckProbe,
            3 => Observation::BackendFault,
            4 => Observation::ShellCommand {
                has_typos: kani::any(),
                cmd_len: kani::any::<usize>() % 128,
            },
            5 => Observation::CanaryTripped(CanaryMatch {
                canary_id: CanaryId([1; 8]),
                kind: CanaryKind::SemanticNonce,
                token_hash: [2; 32],
                source: String::new(),
            }),
            6 => Observation::CanaryTripped(CanaryMatch {
                canary_id: CanaryId([3; 8]),
                kind: CanaryKind::AwsAccessKey,
                token_hash: [4; 32],
                source: String::new(),
            }),
            _ => Observation::KernelCanaryTripped {
                workload: ActorKey::Ip(allow_ip),
                remote_ip: if kani::any::<bool>() {
                    Some(allow_ip)
                } else {
                    None
                },
                rule: String::new(),
            },
        };
        let (next, effects) = evaluate(allow_state, obs, VirtualTimestamp(t), &policy);
        assert!(!matches!(
            next.containment,
            ContainmentState::Tarpitted | ContainmentState::Blocked
        ));
        for effect in &effects {
            if let CoreEffect::EnqueueEnforcement(cmd) = effect {
                assert!(!matches!(
                    cmd.action,
                    EnforcementAction::DropIp { .. } | EnforcementAction::TarpitIp { .. }
                ));
            }
        }
        allow_state = next;
    }

    // Case 2: Non-canary inline/forward_auth sequences never reach Blocked/Tarpitted
    // and BackendFault strictly fails open with ForwardUpstream.
    let ext_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, kani::any()));
    let mut ext_state = ActorState::new(ActorKey::Ip(ext_ip));
    let mut t2: u64 = 0;
    for _ in 0..3 {
        let dt: u64 = kani::any();
        t2 = t2.saturating_add(dt);
        let choice: u8 = kani::any();
        let is_fault = choice % 5 == 3;
        let obs = match choice % 5 {
            0 => Observation::NormalRequest,
            1 => Observation::DecoyProbe,
            2 => Observation::HoneypotCheckProbe,
            3 => Observation::BackendFault,
            _ => Observation::ShellCommand {
                has_typos: kani::any(),
                cmd_len: kani::any::<usize>() % 128,
            },
        };
        let (next, effects) = evaluate(ext_state, obs, VirtualTimestamp(t2), &policy);
        assert!(!matches!(
            next.containment,
            ContainmentState::Tarpitted | ContainmentState::Blocked
        ));
        for effect in &effects {
            if let CoreEffect::EnqueueEnforcement(cmd) = effect {
                assert!(!matches!(
                    cmd.action,
                    EnforcementAction::DropIp { .. } | EnforcementAction::TarpitIp { .. }
                ));
            }
        }
        if is_fault {
            assert!(effects.iter().any(|e| matches!(e, CoreEffect::ForwardUpstream)));
        }
        ext_state = next;
    }
}
