use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use haldir_core::{
    ActorClass, AuditRecord, CanaryKind, CanaryTripRecord, ContainmentState, EnforcementCommand,
    HaldirConfig, WafFinding, WafFindingKind, WafMode, drop_action_for_ip,
    ipv6_prefix_cidr_for_ip, is_inline_404_probe_path, is_path_excluded, normalize_path,
    script_probe_path_hash, tarpit_action_for_actor,
};

use crate::context::resolve_fingerprint_hex;
use crate::http_guards::drop_close_response;
use crate::persist::{deterministic_canary_id, maybe_escalate_nat_sessions, now_unix_ms, sha256_bytes};
use crate::state::{HttpState, RequestContext};
use crate::tarpit_stream::serve_tarpit_node;

const WAF_CANARY_DOMAIN: &str = "zero-rule-waf";

/// Applies a zero-rule WAF finding (metrics, audit log, immediate `BanTable` enforcement,
/// NAT session/prefix escalation, and bounded async SQLite outbox persistence).
///
/// Callers MUST NOT hold `waf_rate_guard`, `waf_script_probe_guard`, `waf_not_found_probe_guard`,
/// or `actors` locks across this call.
pub(crate) fn apply_waf_finding(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, path: &str, finding: WafFinding,
) -> WafMode {
    let effective_mode = if policy.shadow_mode { WafMode::Detect } else { policy.waf.mode };
    tracing::warn!(
        event = "waf_detection",
        waf_kind = finding.kind.as_str(),
        waf_fingerprint = finding.fingerprint,
        waf_location = finding.location,
        waf_mode = effective_mode.as_str(),
        client_ip = %ctx.client_ip,
        path,
        shadow_mode = policy.shadow_mode,
        "zero-rule WAF detection triggered"
    );
    metrics::counter!(
        "haldir_waf_detections_total",
        "kind" => finding.kind.as_str(),
        "mode" => effective_mode.as_str()
    )
    .increment(1);
    let max_ttl = policy.classifier.max_ttl_secs;
    let (ttl_secs, action, containment) = match effective_mode {
        WafMode::Detect => return WafMode::Detect,
        WafMode::Tarpit => {
            let ttl = policy.classifier.tarpit_ttl_secs.max(1).min(max_ttl);
            (ttl, tarpit_action_for_actor(&ctx.actor_key, ttl, policy), ContainmentState::Tarpitted)
        }
        WafMode::Block => {
            let ttl = policy.classifier.block_ttl_secs.max(1).min(max_ttl);
            (ttl, drop_action_for_ip(ctx.client_ip, ttl, policy), ContainmentState::Blocked)
        }
    };

    let now_ms = now_unix_ms();
    let canary_id = deterministic_canary_id(
        &state.node_secret,
        WAF_CANARY_DOMAIN,
        &format!("{}:{}", finding.kind.as_str(), finding.fingerprint),
    );
    let epoch_window = now_ms / ttl_secs.saturating_mul(1_000).max(60_000);
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), epoch_window, now_ms, ttl_secs);
    let mut cmds = vec![cmd];
    state.ban_table.apply_batch(&cmds, now_ms);
    maybe_escalate_nat_sessions(state, policy, &ctx.actor_key, Some(canary_id), &mut cmds, now_ms);

    if let Some(store) = state.store.clone() {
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
            offense_count: 1,
            canary_id: Some(canary_id),
            canary_kind: Some(CanaryKind::SemanticNonce),
            action: Some(action),
            decision: effective_mode.as_str().to_owned(),
            shadow_mode: policy.shadow_mode,
            reason,
        };
        match state.persist_permits.clone().try_acquire_owned() {
            Ok(permit) => {
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) =
                        store.record_trip_and_enqueue_atomic_async(&trip, &cmds, &audit).await
                    {
                        tracing::warn!(error = %err, "failed to persist zero-rule WAF enforcement to SQLite");
                    }
                });
            }
            Err(_) => {
                metrics::counter!("haldir_persist_dropped_total").increment(1);
                tracing::warn!(
                    "async persistence bulkhead saturated; retaining immediate WAF BanTable enforcement"
                );
            }
        }
    }
    effective_mode
}

pub(crate) fn serve_waf_tarpit(
    state: &HttpState, ctx: &RequestContext, method: &str, raw_path: &str, headers: &HeaderMap,
) -> Response {
    let Ok(path) = normalize_path(raw_path).or_else(|_| normalize_path("/")) else {
        return drop_close_response();
    };
    let session_id = resolve_fingerprint_hex(ctx, method, headers);
    let accept_json = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/json"));
    serve_tarpit_node(state, &session_id, &path, accept_json)
}

/// Tracks distinct upstream `404 Not Found` hits on high-signal script/backup/config/secret paths
/// in `inline` mode, switching scanners to tarpit/block once `waf.script_probe_threshold` is met.
pub(crate) fn maybe_record_inline_404_probe(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, method: &Method, path: &str,
    status: StatusCode,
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
        WafMode::Tarpit => Some(serve_waf_tarpit(state, ctx, method.as_str(), path, &HeaderMap::new())),
        WafMode::Block => Some(drop_close_response()),
    }
}
