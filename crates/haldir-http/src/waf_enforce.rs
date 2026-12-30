use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use haldir_core::{
    ActorClass, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState, EnforcementCommand,
    HaldirConfig, OffenseEscalation, WafFinding, WafFindingKind, WafMode, compute_idempotency_key, drop_action_for_ip,
    ipv6_prefix_cidr_for_ip, is_inline_404_probe_path, is_path_excluded,
    script_probe_path_hash, tarpit_action_for_actor,
};
use haldir_storage::TripToSave;

use crate::audit_log::AuditRequest;
use crate::http_guards::drop_close_response;
use crate::login_attempts::LOGIN_FINGERPRINT;
use crate::persist::{
    deterministic_canary_id, maybe_escalate_nat_sessions, now_unix_ms, persist_trip, sha256_bytes,
};
use crate::proxy_warnings::warn_banned_proxy;
use crate::state::{HttpState, RequestContext};
use crate::tarpit_sink::serve_tarpit_sink_or_maze;

const WAF_CANARY_DOMAIN: &str = "zero-rule-waf";
pub(crate) const RATE_FINGERPRINT: &str = "adaptive_rpm_exceeded";

/// Applies a zero-rule WAF finding (metrics, audit log, immediate `BanTable` enforcement,
/// NAT session/prefix escalation, and bounded async SQLite outbox persistence).
///
/// Callers MUST NOT hold `waf_rate_guard`, `waf_script_probe_guard`, `waf_not_found_probe_guard`,
/// or `actors` locks across this call.
pub(crate) fn apply_waf_finding(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, path: &str, finding: WafFinding,
) -> WafMode {
    let effective_mode = if policy.shadow_mode { WafMode::Detect } else { policy.waf.mode };
    state.waf_log.record(ctx, path, finding, effective_mode, policy.shadow_mode);
    metrics::counter!(
        "haldir_waf_detections_total",
        "kind" => finding.kind.as_str(),
        "mode" => effective_mode.as_str()
    )
    .increment(1);
    let now_ms = now_unix_ms();
    let escalate = |base: u64| {
        if finding.kind.is_volume_limit() {
            let ttl_secs = base.clamp(1, policy.classifier.max_ttl_secs.max(1));
            return OffenseEscalation { offense_count: 1, ttl_secs, record: None };
        }
        state.ban_table.escalate_offense(&ctx.actor_key, base, now_ms, policy)
    };
    let (offense, action, containment) = match effective_mode {
        WafMode::Detect => return WafMode::Detect,
        WafMode::Tarpit => {
            let o = escalate(policy.classifier.tarpit_ttl_secs);
            (o, tarpit_action_for_actor(&ctx.actor_key, o.ttl_secs, policy), ContainmentState::Tarpitted)
        }
        WafMode::Block => {
            let o = escalate(policy.classifier.block_ttl_secs);
            (o, drop_action_for_ip(ctx.client_ip, o.ttl_secs, policy), ContainmentState::Blocked)
        }
    };
    let ttl_secs = offense.ttl_secs;
    let canary_id = finding_id(&state.node_secret, finding.kind, finding.fingerprint);
    let epoch_window = epoch_window(now_ms, ttl_secs);
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), epoch_window, now_ms, ttl_secs);
    let mut cmds = vec![cmd];
    state.ban_table.apply_batch(&cmds, now_ms);
    if finding.kind.is_volume_limit() {
        // The limit counts the whole address, so once it is over, each session is: that they are many
        // does not make them one attacker.
        warn_banned_proxy(ctx.actor_key.ip(), policy);
    } else {
        maybe_escalate_nat_sessions(state, policy, &ctx.actor_key, Some(canary_id), &mut cmds, now_ms);
    }

    if state.store.is_some() {
        let reason = format!(
            "zero_rule_waf:{}:{}:{}",
            finding.kind.as_str(),
            finding.fingerprint,
            finding.location
        );
        let token_hash = sha256_bytes(format!("{reason}:{}", ctx.client_ip).as_bytes());
        let trip = CanaryTripRecord {
            timestamp_ms: now_ms,
            actor: ctx.actor_key.clone(),
            canary_id,
            kind: CanaryKind::SemanticNonce,
            token_hash,
            source: format!("zero_rule_waf:{}", finding.kind.as_str()),
            action: action.clone(),
            shadow_mode: policy.shadow_mode,
        };
        let audit = AuditRecord {
            timestamp_ms: now_ms,
            actor: ctx.actor_key.clone(),
            actor_class: ActorClass::Unknown,
            containment,
            offense_count: offense.offense_count,
            canary_id: Some(canary_id),
            canary_kind: Some(CanaryKind::SemanticNonce),
            action: Some(action),
            decision: effective_mode.as_str().to_owned(),
            shadow_mode: policy.shadow_mode,
            reason,
        };
        persist_trip(state, TripToSave { trip, cmds, audit, offense: offense.record, request: Some(AuditRequest::new(ctx, path).to_save()), given_keys: Vec::new() });
    }
    effective_mode
}

fn finding_id(node_secret: &[u8; 32], kind: WafFindingKind, fingerprint: &str) -> CanaryId {
    deterministic_canary_id(node_secret, WAF_CANARY_DOMAIN, &format!("{}:{fingerprint}", kind.as_str()))
}

fn epoch_window(now_ms: u64, ttl_secs: u64) -> u64 {
    now_ms / ttl_secs.saturating_mul(1_000).max(60_000)
}

/// Whether [`apply_waf_finding`] issued this saved ban for a volume limit. The key of a ban is made
/// from its reason, so it can be told after a restart as well.
pub fn is_volume_limit_ban(node_secret: &[u8; 32], ban: &EnforcementCommand) -> bool {
    let window = epoch_window(ban.created_at_ms, ban.ttl_secs);
    [(WafFindingKind::AdaptiveRateLimit, RATE_FINGERPRINT), (WafFindingKind::LoginBruteForce, LOGIN_FINGERPRINT)]
        .into_iter()
        .any(|(kind, fingerprint)| {
            let id = finding_id(node_secret, kind, fingerprint);
            compute_idempotency_key(&ban.action, Some(id), window) == ban.idempotency_key
        })
}

pub(crate) fn serve_waf_tarpit(
    state: &HttpState, ctx: &RequestContext, _method: &str, raw_path: &str, headers: &HeaderMap,
) -> Response {
    let uri = raw_path.parse::<Uri>().unwrap_or_else(|_| Uri::from_static("/"));
    serve_tarpit_sink_or_maze(state, ctx, &uri, headers, &[], false)
}

/// Tracks distinct upstream `404 Not Found` hits on high-signal script/backup/config/secret paths
/// in `inline` mode, switching scanners to tarpit/block once `waf.script_probe_threshold` is met.
pub(crate) fn maybe_record_inline_404_probe(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, method: &Method, path: &str,
    status: StatusCode, inbound_headers: &HeaderMap,
) -> Option<Response> {
    if status != StatusCode::NOT_FOUND
        || !policy.waf.enabled
        || policy.waf.script_probe_threshold == 0
        || policy.is_allowlisted(ctx.client_ip)
        || is_path_excluded(path, &policy.waf.exclude_paths)
        || !is_inline_404_probe_path(path)
    {
        return None;
    }
    let probe_key = ipv6_prefix_cidr_for_ip(ctx.client_ip, policy.enforce.ipv6_prefix_ban_len)
        .map_or(ctx.client_ip, |c| c.network());
    let path_hash = script_probe_path_hash(path);
    let exceeded = state
        .waf_not_found_probe_guard
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .check_and_record(probe_key, path_hash, now_unix_ms(), policy.waf.script_probe_threshold);
    if !exceeded {
        return None;
    }
    let finding = WafFinding {
        kind: WafFindingKind::NotFoundProbeFlood,
        fingerprint: "probe:inline_404_flood",
        location: "status:404",
    };
    match apply_waf_finding(state, policy, ctx, path, finding) {
        WafMode::Detect => None,
        WafMode::Tarpit => Some(serve_waf_tarpit(state, ctx, method.as_str(), path, inbound_headers)),
        WafMode::Block => Some(drop_close_response()),
    }
}
