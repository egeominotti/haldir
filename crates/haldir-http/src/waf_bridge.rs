use std::net::IpAddr;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryKind, CanaryMatch, ContainmentState, EnforcementAction,
    EnforcementCommand, ExploitTrapKind, Observation, OffenseEscalation, audit_safe_path, canonical_ip,
    detect_exploit_with_source_iter, drop_action_for_ip, render_exploit_decoy, tarpit_action_for_actor,
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::admin_guard::verify_required_ingest_hmac;
use crate::audit_log::AuditRequest;
use crate::header_text::with_readable_pairs;
use crate::http_guards::{body_read_error_response, read_bounded_body};
use crate::persist::{
    deterministic_canary_id, evaluate_and_apply, now_unix_ms, record_direct_enforcement_durable,
    sha256_bytes,
};
use crate::state::{HttpConfigSnapshot, HttpState, RequestContext};
use crate::story::{Reader, respond, tell};

const MAX_WAF_ALERT_BODY_BYTES: usize = 64 * 1024;
const MAX_AUDIT_URI_BYTES: usize = 128;

fn is_trap_header_str(name: &str) -> bool {
    matches!(
        name,
        "user-agent"
            | "referer"
            | "authorization"
            | "cookie"
            | "origin"
            | "accept-language"
            | "x-api-version"
            | "x-forwarded-for"
            | "x-forwarded-host"
            | "x-original-url"
            | "x-requested-with"
    )
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WafBridgeAction {
    #[default]
    Tarpit,
    Drop,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WafAlertRequest {
    source: String,
    rule_id: String,
    category: String,
    client_ip: IpAddr,
    #[serde(default)]
    action: WafBridgeAction,
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Debug, Serialize)]
struct WafAlertResponse {
    status: &'static str,
    action: &'static str,
    client_ip: String,
}

/// Handles HMAC-SHA256 authenticated WAF alerts on the control-plane admin router ONLY
/// (`POST /_haldir/ingest/waf-alert`), routing offending IPs into the tarpit or drop list.
pub(crate) async fn handle_waf_alert(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let body =
        match read_bounded_body(body, MAX_WAF_ALERT_BODY_BYTES, state.body_read_timeout).await {
            Ok(bytes) => bytes,
            Err(status) => return body_read_error_response(status),
        };
    if let Err(resp) = verify_required_ingest_hmac(
        &state, &headers, "POST", "/_haldir/ingest/waf-alert", &body, "ingest secret not configured",
    ) {
        return resp;
    }
    let payload: WafAlertRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            warn!(error = %err, "invalid WAF bridge alert payload");
            return (StatusCode::BAD_REQUEST, "invalid JSON payload").into_response();
        }
    };
    let (source, rule_id, category) = (payload.source.trim(), payload.rule_id.trim(), payload.category.trim());
    if source.is_empty() || rule_id.is_empty() || category.is_empty() {
        return (StatusCode::BAD_REQUEST, "source, rule_id, and category must not be empty").into_response();
    }

    let ip = canonical_ip(payload.client_ip);
    let actor_key = ActorKey::Ip(ip);
    let now_ms = now_unix_ms();
    let canary_id = deterministic_canary_id(
        &state.node_secret,
        "waf-bridge",
        &format!("{source}:{rule_id}:{category}"),
    );
    let token_hash = sha256_bytes(format!("waf:{source}:{rule_id}:{category}:{ip}").as_bytes());
    let reason = format_audit_reason(source, category, rule_id, payload.uri.as_deref());
    let (status_label, action_label, containment, decision, offense, action, shadow_mode) = {
        let policy = state.policy();
        let escalate = |base| state.ban_table.escalate_offense(&actor_key, base, now_ms, &policy);
        let (st, act_lbl, cont, dec, off, act) =
            classify_waf_action(&policy, ip, &actor_key, payload.action, &reason, escalate);
        (st, act_lbl, cont, dec, off, act, policy.shadow_mode)
    };
    let ttl_secs = offense.map_or(0, |o| o.ttl_secs);

    let epoch_window = now_ms / ttl_secs.saturating_mul(1_000).max(60_000);
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), epoch_window, now_ms, ttl_secs);
    let audit = AuditRecord {
        timestamp_ms: now_ms,
        actor: actor_key.clone(),
        actor_class: ActorClass::Unknown,
        containment,
        offense_count: offense.map_or(0, |o| o.offense_count),
        canary_id: Some(canary_id),
        canary_kind: Some(CanaryKind::SemanticNonce),
        action: Some(action),
        decision: decision.to_owned(),
        shadow_mode,
        reason,
    };

    if let Err(err) = record_direct_enforcement_durable(
        &state, actor_key, canary_id, CanaryKind::SemanticNonce, token_hash, source, vec![cmd], audit,
        payload.uri.as_deref().map(AuditRequest::reported),
        offense.and_then(|o| o.record),
    ).await {
        warn!(error = %err, "failed to persist WAF bridge alert");
        return (StatusCode::INTERNAL_SERVER_ERROR, "failed to persist WAF alert").into_response();
    }
    metrics::counter!("haldir_waf_bridge_alerts_total", "source" => normalize_waf_source(source), "action" => action_label).increment(1);
    (StatusCode::ACCEPTED, Json(WafAlertResponse { status: status_label, action: action_label, client_ip: ip.to_string() })).into_response()
}

/// Scans `raw_uri` and allowlisted exploit-vector request headers for high-confidence exploit probes.
/// Reads every value of a repeated header, because all of them are forwarded.
pub(crate) fn detect_exploit_in_headers(
    raw_uri: &str,
    headers: &HeaderMap,
) -> Option<(ExploitTrapKind, bool)> {
    with_readable_pairs(headers, |pairs| detect_exploit_in_pairs(raw_uri, pairs))
}

/// Scans `raw_uri` and pre-decoded UTF-8 `(name, value)` pairs in a single linear pass.
pub(crate) fn detect_exploit_in_pairs(
    raw_uri: &str,
    pairs: &[(&str, &str)],
) -> Option<(ExploitTrapKind, bool)> {
    let iter = pairs.iter().copied().filter(|(name, _)| is_trap_header_str(name));
    detect_exploit_with_source_iter(raw_uri, iter)
}

/// Records the exploit-trap metric and builds the deterministic `SemanticNonce` canary match.
pub(crate) fn exploit_trap_canary_match(state: &HttpState, kind: ExploitTrapKind) -> CanaryMatch {
    let trap_tag = kind.as_str();
    metrics::counter!("haldir_exploit_traps_total", "kind" => trap_tag).increment(1);
    let sem_id = deterministic_canary_id(&state.node_secret, "exploit-trap-sem", trap_tag);
    CanaryMatch {
        canary_id: sem_id,
        kind: CanaryKind::SemanticNonce,
        token_hash: sha256_bytes(format!("exploit:{trap_tag}").as_bytes()),
        source: format!("exploit_trap:{trap_tag}"),
    }
}

/// The file or the answer that the exploit was after, with the keys of the one who reads it.
pub(crate) fn render_exploit_decoy_response(
    state: &HttpState, snap: &HttpConfigSnapshot, kind: ExploitTrapKind, reader: &Reader, raw_uri: &str,
) -> Response {
    respond(tell(state, snap, reader, |story| render_exploit_decoy(kind, raw_uri, story)))
}

/// Evaluates opt-in high-confidence exploit traps for non-allowlisted inline or standalone traffic.
pub(crate) fn maybe_handle_exploit_trap(
    state: &HttpState,
    ctx: &RequestContext,
    uri: &Uri,
    headers: &HeaderMap,
) -> Option<Response> {
    let policy = state.policy();
    if !policy.http.exploit_traps || policy.is_allowlisted(ctx.client_ip) {
        return None;
    }
    let raw_uri = uri.path_and_query().map_or_else(|| uri.path(), |pq| pq.as_str());
    let (kind, from_user_agent) = detect_exploit_in_headers(raw_uri, headers)?;
    let enforce_actor = if from_user_agent {
        ActorKey::Ip(ctx.client_ip)
    } else {
        ctx.actor_key.clone()
    };
    let canary_match = exploit_trap_canary_match(state, kind);
    let _ = evaluate_and_apply(
        state,
        enforce_actor,
        Observation::CanaryTripped(canary_match.clone()),
        Some(canary_match), AuditRequest::new(ctx, uri.path()),
    );
    let rx = if policy.shadow_mode { haldir_core::BehaviorReaction::ShadowTrap } else { haldir_core::BehaviorReaction::Tarpit };
    crate::behavior_hook::maybe_emit(
        state, ctx, haldir_core::BehaviorSurface::Inline, ctx.method, uri.path(), uri.query(),
        headers, now_unix_ms(), haldir_core::SinkSubmissionKind::None, rx,
        format!("exploit_trap:{}", kind.as_str()), false, None, Some(200),
    );
    if policy.shadow_mode {
        return None;
    }
    Some(render_exploit_decoy_response(state, &state.snapshot(), kind, &Reader::of(state, ctx, uri, headers), raw_uri))
}

fn classify_waf_action(
    policy: &haldir_core::HaldirConfig,
    ip: IpAddr,
    actor_key: &ActorKey,
    requested: WafBridgeAction,
    reason: &str,
    escalate: impl FnOnce(u64) -> OffenseEscalation,
) -> (&'static str, &'static str, ContainmentState, &'static str, Option<OffenseEscalation>, EnforcementAction) {
    if policy.is_allowlisted(ip) {
        let action = EnforcementAction::AuditOnly { reason: format!("allowlisted_{reason}") };
        return ("allowlisted_audit_only", "audit_only", ContainmentState::PassThrough, "audit_only", None, action);
    }
    if policy.shadow_mode {
        let action = EnforcementAction::AuditOnly { reason: format!("shadow_{reason}") };
        return ("shadow_audit_only", "audit_only", ContainmentState::Monitored, "audit_only", None, action);
    }
    match requested {
        WafBridgeAction::Tarpit => {
            let offense = escalate(policy.classifier.tarpit_ttl_secs);
            let action = tarpit_action_for_actor(actor_key, offense.ttl_secs, policy);
            ("accepted", "tarpit", ContainmentState::Tarpitted, "tarpit", Some(offense), action)
        }
        WafBridgeAction::Drop => {
            let offense = escalate(policy.classifier.block_ttl_secs);
            let action = drop_action_for_ip(ip, offense.ttl_secs, policy);
            ("accepted", "drop", ContainmentState::Blocked, "block", Some(offense), action)
        }
    }
}

fn format_audit_reason(source: &str, category: &str, rule_id: &str, uri: Option<&str>) -> String {
    match uri.map(str::trim).filter(|u| !u.is_empty()) {
        Some(raw) => {
            let path = audit_safe_path(raw);
            let end = path.floor_char_boundary(path.len().min(MAX_AUDIT_URI_BYTES));
            format!("waf_alert:{source}:{category}:{rule_id}:{}", &path[..end])
        }
        None => format!("waf_alert:{source}:{category}:{rule_id}"),
    }
}

fn normalize_waf_source(source: &str) -> &'static str {
    for candidate in ["coraza", "modsecurity", "cloudflare", "nginx", "envoy", "haproxy", "caddy", "traefik"] {
        if source.eq_ignore_ascii_case(candidate) {
            return candidate;
        }
    }
    "other"
}
