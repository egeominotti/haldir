use crate::canary::CanaryKind;
use crate::correlator::{KillChainLayer, KillChainStage};
use crate::enforcement::AuditRecord;

/// Reasons written as `<prefix><details>`. The details can hold text chosen by the client (a
/// request path, a Redis key), so only the start of the reason selects the layer.
const PREFIXED_REASONS: [(&str, KillChainLayer, KillChainStage); 10] = [
    ("decoy_service:", KillChainLayer::DecoyService, KillChainStage::CredentialHarvest),
    ("internal_api:", KillChainLayer::InternalApiDecoy, KillChainStage::Recon),
    ("decoy_read:", KillChainLayer::InternalApiDecoy, KillChainStage::Recon),
    ("sealed_archive_taken", KillChainLayer::InternalApiDecoy, KillChainStage::CredentialHarvest),
    ("edge_sentinel:", KillChainLayer::EdgeSentinel, KillChainStage::Recon),
    ("response_dlp:", KillChainLayer::ZeroRuleWaf, KillChainStage::CredentialHarvest),
    ("zero_rule_waf:", KillChainLayer::ZeroRuleWaf, KillChainStage::Exploitation),
    ("waf_detection:", KillChainLayer::ZeroRuleWaf, KillChainStage::Exploitation),
    ("waf_alert:", KillChainLayer::ZeroRuleWaf, KillChainStage::Exploitation),
    ("exploit_trap:", KillChainLayer::ZeroRuleWaf, KillChainStage::Exploitation),
];

/// Drops the `[peer:<node>] ` tag that a fleet report puts in front of a peer's reasons.
fn without_peer_tag(reason: &str) -> &str {
    reason
        .strip_prefix("[peer:")
        .and_then(|rest| rest.split_once("] "))
        .map_or(reason, |(_, own)| own)
}

/// False for a record that repeats a ban decided on a peer node or entered by an operator: it
/// says nothing about which layer the actor touched.
pub(crate) fn is_detection(ev: &AuditRecord) -> bool {
    !matches!(ev.decision.as_str(), "peer_synced" | "peer_anti_entropy")
        && !without_peer_tag(&ev.reason).starts_with("operator_ban_cidr:")
}

/// Deterministically maps an [`AuditRecord`] to its `(KillChainLayer, KillChainStage)`.
pub fn classify_audit_event(ev: &AuditRecord) -> (KillChainLayer, KillChainStage) {
    let reason = ev.reason.to_ascii_lowercase();
    let own = without_peer_tag(&reason);
    let own = own.strip_prefix("shadow_").or_else(|| own.strip_prefix("allowlisted_")).unwrap_or(own);
    for (prefix, layer, stage) in PREFIXED_REASONS {
        if own.starts_with(prefix) {
            return (layer, stage);
        }
    }

    let decision = ev.decision.to_ascii_lowercase();
    let has = |xs: &[&str]| xs.iter().any(|n| reason.contains(n) || decision.contains(n));
    if has(&["tetragon", "kernel", "kprobe"]) {
        return (KillChainLayer::KernelTetragon, KillChainStage::KernelPostExploit);
    }
    if ev.canary_kind == Some(CanaryKind::SshPubKey) {
        return (KillChainLayer::SshHoneypot, KillChainStage::CredentialHarvest);
    }
    if has(&["lateral_movement", "ssh", "shell_command"]) {
        return (KillChainLayer::SshHoneypot, KillChainStage::LateralMovement);
    }
    let stage = match ev.canary_kind {
        Some(CanaryKind::AwsAccessKey | CanaryKind::BearerToken | CanaryKind::ApiKey | CanaryKind::SshPubKey) => KillChainStage::CredentialHarvest,
        _ => KillChainStage::Recon,
    };
    (KillChainLayer::HttpCanary, stage)
}
