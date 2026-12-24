use std::net::IpAddr;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{
    ACCEPT_LANGUAGE, AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN, REFERER, USER_AGENT,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use haldir_core::{
    ALL_EXPLOIT_TRAP_KINDS, ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryKind,
    CanaryMatch, ContainmentState, DEFAULT_HTTP_BEARER_SCOPE, EnforcementAction,
    EnforcementCommand, ExploitTrapKind, Observation, OffenseEscalation, audit_safe_path, canonical_ip,
    detect_exploit_with_source_iter, drop_action_for_ip, render_exploit_decoy_for_path,
    tarpit_action_for_actor,
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::admin_guard::verify_required_ingest_hmac;
use crate::audit_log::AuditRequest;
use crate::http_guards::{body_read_error_response, read_bounded_body};
use crate::persist::{
    deterministic_canary_id, evaluate_and_apply, now_unix_ms, record_direct_enforcement_durable,
    sha256_bytes,
};
use crate::state::{HttpState, RequestContext};

const MAX_WAF_ALERT_BODY_BYTES: usize = 64 * 1024;
const MAX_AUDIT_URI_BYTES: usize = 128;
const MAX_EXPLOIT_VALUES_PER_HEADER: usize = 8;
static TRAP_HEADERS: [HeaderName; 11] = [
    USER_AGENT, REFERER, AUTHORIZATION, COOKIE, ORIGIN, ACCEPT_LANGUAGE,
    HeaderName::from_static("x-api-version"), HeaderName::from_static("x-forwarded-for"),
    HeaderName::from_static("x-forwarded-host"), HeaderName::from_static("x-original-url"),
    HeaderName::from_static("x-requested-with"),
];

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

/// Registers deterministic AWS `AKIA` keypairs for every exploit-trap class in `engine`
/// when not already registered (preserving prior revocations loaded from SQLite), so
/// cross-IP AWS SigV4 replays of harvested decoy keys trip `CanaryKind::AwsAccessKey`.
pub(crate) fn register_exploit_trap_aws_canaries(
    engine: &mut CanaryEngine,
    node_secret: &[u8; 32],
) {
    for kind in ALL_EXPLOIT_TRAP_KINDS {
        let aws_id = deterministic_canary_id(node_secret, "exploit-trap-aws", kind.as_str());
        if !engine.has_canary(aws_id) {
            let mut aws = engine.mint_aws_keypair(aws_id);
            aws.created_at_ms = now_unix_ms();
            engine.register_static(aws);
        }
    }
}

/// Scans `raw_uri` and allowlisted exploit-vector request headers for high-confidence exploit probes.
/// Caps each header name independently at 8 values so repeated headers cannot blind later headers.
pub(crate) fn detect_exploit_in_headers(
    raw_uri: &str,
    headers: &HeaderMap,
) -> Option<(ExploitTrapKind, bool)> {
    let iter = TRAP_HEADERS.iter().flat_map(|name| {
        headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .take(MAX_EXPLOIT_VALUES_PER_HEADER)
            .map(|val| (name.as_str(), val))
    });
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

/// Renders a passive-sanitized `200 OK` path-aware exploit decoy seeded with live `AKIA` and
/// per-path stateless `BearerToken` canaries (format-faithful artifacts for matched exploit paths).
pub(crate) fn render_exploit_decoy_response(
    state: &HttpState,
    kind: ExploitTrapKind,
    path: &str,
) -> Response {
    let snap = state.snapshot();
    let policy = &snap.policy;
    let engine = &snap.canary_engine;
    let trap_tag = kind.as_str();
    let aws_id = deterministic_canary_id(&state.node_secret, "exploit-trap-aws", trap_tag);
    let aws = engine.mint_aws_keypair(aws_id);
    let aws_secret = aws.secret.as_deref().unwrap_or("synthetic-placeholder-secret");
    let bearer_id = deterministic_canary_id(
        &state.node_secret,
        "exploit-trap-bearer",
        &format!("{trap_tag}:{path}"),
    );
    let bearer = engine.mint_stateless(
        CanaryKind::BearerToken,
        bearer_id,
        DEFAULT_HTTP_BEARER_SCOPE,
    );
    let decoy = render_exploit_decoy_for_path(
        kind, path, &aws.token, aws_secret, &bearer, &policy.http.allowed_origin,
    );
    (StatusCode::OK, [(CONTENT_TYPE, HeaderValue::from_static(decoy.content_type))], decoy.body.as_str().to_owned()).into_response()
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
    if policy.shadow_mode {
        return None;
    }
    Some(render_exploit_decoy_response(state, kind, uri.path()))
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
