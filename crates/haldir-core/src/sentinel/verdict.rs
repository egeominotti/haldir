use std::net::{IpAddr, Ipv6Addr};

use haldir_sentinel_proto::wire::{
    SentinelClass, SentinelVerdictFrame, TargetScope, VerdictTrigger,
};

use crate::actor::{ActorKey, canonical_ip};
use crate::classifier::ipv6_prefix_cidr_for_ip;
use crate::enforcement::EnforcementAction;
use crate::policy::{HaldirConfig, SentinelMode};

/// Maximum permitted clock skew (in milliseconds) between a verdict timestamp and `now_ms`.
pub const MAX_VERDICT_SKEW_MS: u64 = 30_000;

const CONFIDENCE_Q16_DENOM: f64 = 65_535.0;
const ANOMALY_MSE_Q16_DENOM: f64 = 65_536.0;
const DEFAULT_SENTINEL_IPV6_PREFIX_LEN: u8 = 64;

/// Pure Sans-IO decision returned after validating a [`SentinelVerdictFrame`] against policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SentinelVerdictDecision {
    Reject(&'static str),
    AuditOnly {
        actor: ActorKey,
        predicted_class: SentinelClass,
        trigger: VerdictTrigger,
        confidence_q16: u16,
        anomaly_mse_q16: u32,
        reason: String,
    },
    EnforceTarpit {
        action: EnforcementAction,
        actor: ActorKey,
        predicted_class: SentinelClass,
        trigger: VerdictTrigger,
        confidence_q16: u16,
        anomaly_mse_q16: u32,
        ttl_secs: u64,
        reason: String,
    },
}

/// Non-allocating, non-formatting core decision produced by [`evaluate_sentinel_verdict_core`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VerdictCoreDecision {
    Reject(&'static str),
    AuditOnly {
        actor: ActorKey,
        predicted_class: SentinelClass,
        trigger: VerdictTrigger,
        confidence_q16: u16,
        anomaly_mse_q16: u32,
    },
    EnforceTarpit {
        action: EnforcementAction,
        actor: ActorKey,
        predicted_class: SentinelClass,
        trigger: VerdictTrigger,
        confidence_q16: u16,
        anomaly_mse_q16: u32,
        ttl_secs: u64,
    },
}

/// Validates a MAC-verified [`SentinelVerdictFrame`] against Haldir policy invariants.
///
/// Guarantees:
/// - Rejects stale/future verdicts (`|now_ms - ts_ms| > 30_000`).
/// - Rejects allowlisted IPv4, IPv6, and `::ffff:` IPv4-mapped IPv6 targets unconditionally.
/// - Never widens an IPv6 `TarpitCidr` across any allowlisted CIDR (falls back to `TarpitIp`).
/// - Never emits `DropIp` or `DropCidr` (only `AuditOnly`, `TarpitIp`, or IPv6 `TarpitCidr`).
pub fn validate_sentinel_verdict(
    frame: &SentinelVerdictFrame,
    policy: &HaldirConfig,
    now_ms: u64,
) -> SentinelVerdictDecision {
    match evaluate_sentinel_verdict_core(frame, policy, now_ms) {
        VerdictCoreDecision::Reject(reason) => SentinelVerdictDecision::Reject(reason),
        VerdictCoreDecision::AuditOnly {
            actor,
            predicted_class,
            trigger,
            confidence_q16,
            anomaly_mse_q16,
        } => SentinelVerdictDecision::AuditOnly {
            actor,
            predicted_class,
            trigger,
            confidence_q16,
            anomaly_mse_q16,
            reason: format_verdict_reason(predicted_class, confidence_q16, anomaly_mse_q16),
        },
        VerdictCoreDecision::EnforceTarpit {
            action,
            actor,
            predicted_class,
            trigger,
            confidence_q16,
            anomaly_mse_q16,
            ttl_secs,
        } => SentinelVerdictDecision::EnforceTarpit {
            action,
            actor,
            predicted_class,
            trigger,
            confidence_q16,
            anomaly_mse_q16,
            ttl_secs,
            reason: format_verdict_reason(predicted_class, confidence_q16, anomaly_mse_q16),
        },
    }
}

fn format_verdict_reason(
    predicted_class: SentinelClass,
    confidence_q16: u16,
    anomaly_mse_q16: u32,
) -> String {
    let confidence = f64::from(confidence_q16) / CONFIDENCE_Q16_DENOM;
    let anomaly_mse = f64::from(anomaly_mse_q16) / ANOMALY_MSE_Q16_DENOM;
    format!(
        "edge_sentinel:{}:conf={confidence:.3}:anom={anomaly_mse:.4}",
        predicted_class.as_str()
    )
}

/// Pure, allocation-free, formatting-free core verdict evaluator verified directly by Kani.
pub(crate) fn evaluate_sentinel_verdict_core(
    frame: &SentinelVerdictFrame,
    policy: &HaldirConfig,
    now_ms: u64,
) -> VerdictCoreDecision {
    if now_ms.abs_diff(frame.ts_ms) > MAX_VERDICT_SKEW_MS {
        return VerdictCoreDecision::Reject("stale_timestamp");
    }

    let ip = canonical_ip(IpAddr::V6(Ipv6Addr::from(frame.actor_ip)));
    if policy.is_allowlisted(ip) {
        return VerdictCoreDecision::Reject("allowlisted");
    }

    let cfg = &policy.sentinel;
    if frame.window_events < cfg.min_window_events {
        return VerdictCoreDecision::Reject("window_too_small");
    }

    if !cfg.shadow_threshold.is_finite()
        || !cfg.tarpit_threshold.is_finite()
        || !cfg.anomaly_mse_threshold.is_finite()
        || cfg.anomaly_mse_threshold < 0.0
        || cfg.shadow_threshold > cfg.tarpit_threshold
    {
        return VerdictCoreDecision::Reject("invalid_policy");
    }

    let confidence = f64::from(frame.confidence_q16) / CONFIDENCE_Q16_DENOM;
    let anomaly_mse = f64::from(frame.anomaly_mse_q16) / ANOMALY_MSE_Q16_DENOM;
    let anomaly_ok = frame.anomaly_mse_q16 > 0
        && (cfg.anomaly_mse_threshold == 0.0 || anomaly_mse >= cfg.anomaly_mse_threshold);
    let enforce_allowed = !policy.shadow_mode && cfg.mode == SentinelMode::Tarpit;

    let should_enforce = match frame.trigger_kind {
        VerdictTrigger::Classifier => {
            if frame.predicted_class == SentinelClass::Benign {
                return VerdictCoreDecision::Reject("benign_class");
            }
            if confidence < cfg.shadow_threshold {
                return VerdictCoreDecision::Reject("below_shadow_threshold");
            }
            enforce_allowed && confidence >= cfg.tarpit_threshold
        }
        VerdictTrigger::AnomalyOnly => {
            if !anomaly_ok {
                return VerdictCoreDecision::Reject("below_anomaly_threshold");
            }
            enforce_allowed && cfg.anomaly_enforce
        }
        VerdictTrigger::Both => {
            if frame.predicted_class == SentinelClass::Benign {
                return VerdictCoreDecision::Reject("benign_class");
            }
            if confidence < cfg.shadow_threshold {
                return VerdictCoreDecision::Reject("below_shadow_threshold");
            }
            if !anomaly_ok {
                return VerdictCoreDecision::Reject("below_anomaly_threshold");
            }
            enforce_allowed && (confidence >= cfg.tarpit_threshold || cfg.anomaly_enforce)
        }
    };

    let ttl_secs = cfg.tarpit_ttl_secs.min(policy.classifier.max_ttl_secs);
    let (actor, action) = match frame.target_scope {
        TargetScope::Session
            if policy.nat_safe_inline_blocking && frame.session_fp != [0u8; 16] =>
        {
            let actor = ActorKey::Session {
                ip,
                fingerprint: frame.session_fp,
            };
            let action = EnforcementAction::TarpitIp {
                actor: actor.clone(),
                ttl_secs,
            };
            (actor, action)
        }
        TargetScope::Session => {
            let actor = ActorKey::Ip(ip);
            let action = EnforcementAction::TarpitIp {
                actor: actor.clone(),
                ttl_secs,
            };
            (actor, action)
        }
        TargetScope::IpOrPrefix => {
            let actor = ActorKey::Ip(ip);
            let prefix_len = policy
                .enforce
                .ipv6_prefix_ban_len
                .unwrap_or(DEFAULT_SENTINEL_IPV6_PREFIX_LEN);
            let action = match ipv6_prefix_cidr_for_ip(ip, Some(prefix_len)) {
                Some(cidr)
                    if !policy
                        .allowlist_cidrs
                        .iter()
                        .any(|net| net.contains(&cidr) || cidr.contains(net)) =>
                {
                    EnforcementAction::TarpitCidr { cidr, ttl_secs }
                }
                _ => EnforcementAction::TarpitIp {
                    actor: actor.clone(),
                    ttl_secs,
                },
            };
            (actor, action)
        }
    };

    if should_enforce {
        VerdictCoreDecision::EnforceTarpit {
            action,
            actor,
            predicted_class: frame.predicted_class,
            trigger: frame.trigger_kind,
            confidence_q16: frame.confidence_q16,
            anomaly_mse_q16: frame.anomaly_mse_q16,
            ttl_secs,
        }
    } else {
        VerdictCoreDecision::AuditOnly {
            actor,
            predicted_class: frame.predicted_class,
            trigger: frame.trigger_kind,
            confidence_q16: frame.confidence_q16,
            anomaly_mse_q16: frame.anomaly_mse_q16,
        }
    }
}
