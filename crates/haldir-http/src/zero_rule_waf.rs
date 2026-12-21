use std::time::Duration;

use axum::body::{Body, BodyDataStream, Bytes};
use axum::http::header::{ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE, COOKIE, HOST, REFERER, USER_AGENT};
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode, Uri, Version};
use axum::response::Response;
use futures_util::StreamExt;
use haldir_core::policy::MAX_WAF_INSPECT_POST_BODY_BYTES;
use haldir_core::{
    ActorClass, AuditRecord, CanaryKind, CanaryTripRecord, ContainmentState, EnforcementAction,
    EnforcementCommand, HaldirConfig, WafFinding, WafFindingKind, WafMode, WafRequestView,
    inspect_request, is_clean_static_asset_request, is_path_excluded, normalize_path,
};

use crate::auth_check::{block_response, tarpit_response};
use crate::context::resolve_fingerprint_hex;
use crate::http_guards::{body_read_error_response, drop_close_response};
use crate::persist::{deterministic_canary_id, now_unix_ms, sha256_bytes};
use crate::state::{HttpState, RequestContext};
use crate::tarpit_stream::serve_tarpit_node;

const MAX_WAF_VALUES_PER_HEADER: usize = 8;
const WAF_CANARY_DOMAIN: &str = "zero-rule-waf";
static WAF_INSPECTED_HEADERS: [HeaderName; 7] = [
    USER_AGENT, REFERER, COOKIE, CONTENT_TYPE, ACCEPT, ACCEPT_LANGUAGE, HOST,
];

/// Runs opt-in zero-rule WAF inspection for the `/_haldir/check` forward-auth sidecar.
#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_handle_check_waf(
    state: &HttpState, ctx: &RequestContext, method: &str, raw_path: &str, query: Option<&str>,
    headers: &HeaderMap, is_http10: bool, tarpit_status: StatusCode,
) -> Option<Response> {
    let policy = state.policy();
    let finding = detect_waf_finding(
        state, &policy, ctx, method, raw_path, query, headers, None, is_http10,
    )?;
    match apply_waf_finding(state, &policy, ctx, raw_path, finding) {
        WafMode::Detect => None,
        WafMode::Tarpit => {
            metrics::counter!("haldir_check_decisions_total", "decision" => "tarpit").increment(1);
            Some(tarpit_response(tarpit_status))
        }
        WafMode::Block => {
            metrics::counter!("haldir_check_decisions_total", "decision" => "block").increment(1);
            Some(block_response())
        }
    }
}

/// Runs opt-in zero-rule WAF inspection for standalone decoy routes.
pub(crate) fn maybe_handle_standalone_waf(
    state: &HttpState, ctx: &RequestContext, method: &str, uri: &Uri, headers: &HeaderMap,
    is_http10: bool,
) -> Option<Response> {
    enforce_surface_waf(state, ctx, method, uri, headers, None, is_http10)
}

/// Inspects an inline reverse-proxy request with the opt-in zero-rule WAF, peeking up to
/// `waf.inspect_post_body_bytes` of non-binary write bodies while forwarding the complete
/// body byte-for-byte intact on clean or `detect`/`shadow_mode` requests.
pub(crate) async fn maybe_inspect_inline_request(
    state: &HttpState, ctx: &RequestContext, req: Request<Body>,
) -> Result<Request<Body>, Response> {
    let (inspect_limit, inspect_multipart, skip) = {
        let policy = state.policy();
        let skip = !policy.waf.enabled
            || policy.is_allowlisted(ctx.client_ip)
            || is_path_excluded(req.uri().path(), &policy.waf.exclude_paths);
        (
            policy.waf.inspect_post_body_bytes.min(MAX_WAF_INSPECT_POST_BODY_BYTES),
            policy.waf.inspect_multipart,
            skip,
        )
    };
    if skip {
        return Ok(req);
    }

    let needs_body_peek = matches!(req.method(), &Method::POST | &Method::PUT | &Method::PATCH)
        && inspect_limit > 0
        && !is_non_inspectable_content_type(req.headers(), inspect_multipart);
    if !needs_body_peek {
        let is_http10 = req.version() == Version::HTTP_10;
        if let Some(resp) = enforce_surface_waf(
            state, ctx, req.method().as_str(), req.uri(), req.headers(), None, is_http10,
        ) {
            return Err(resp);
        }
        return Ok(req);
    }

    let (parts, body) = req.into_parts();
    let (prefix, stream, eof) =
        peek_body_prefix(body, inspect_limit, state.body_read_timeout).await?;
    let inspected = prefix.get(..prefix.len().min(inspect_limit)).unwrap_or(&prefix);
    let is_http10 = parts.version == Version::HTTP_10;
    if let Some(resp) = enforce_surface_waf(
        state, ctx, parts.method.as_str(), &parts.uri, &parts.headers, Some(inspected), is_http10,
    ) {
        return Err(resp);
    }

    let body = if eof {
        Body::from(prefix)
    } else {
        let head = Bytes::from(prefix);
        Body::from_stream(
            futures_util::stream::once(async move { Ok::<Bytes, axum::Error>(head) }).chain(stream),
        )
    };
    Ok(Request::from_parts(parts, body))
}

fn enforce_surface_waf(
    state: &HttpState, ctx: &RequestContext, method: &str, uri: &Uri, headers: &HeaderMap,
    body: Option<&[u8]>, is_http10: bool,
) -> Option<Response> {
    let policy = state.policy();
    let raw_path = uri.path();
    let finding = detect_waf_finding(
        state, &policy, ctx, method, raw_path, uri.query(), headers, body, is_http10,
    )?;
    match apply_waf_finding(state, &policy, ctx, raw_path, finding) {
        WafMode::Detect => None,
        WafMode::Tarpit => Some(serve_waf_tarpit(state, ctx, method, raw_path, headers)),
        WafMode::Block => Some(drop_close_response()),
    }
}

async fn peek_body_prefix(
    body: Body, limit: usize, timeout: Duration,
) -> Result<(Vec<u8>, BodyDataStream, bool), Response> {
    let mut stream = body.into_data_stream();
    let mut prefix = Vec::new();
    let mut eof = false;
    let deadline = tokio::time::Instant::now() + timeout;
    while prefix.len() < limit {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => prefix.extend_from_slice(&chunk),
            Ok(Some(Err(_))) => return Err(body_read_error_response(StatusCode::BAD_REQUEST)),
            Ok(None) => { eof = true; break; }
            Err(_) => return Err(body_read_error_response(StatusCode::REQUEST_TIMEOUT)),
        }
    }
    Ok((prefix, stream, eof))
}

#[allow(clippy::too_many_arguments)]
fn detect_waf_finding(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, method: &str, path: &str,
    query: Option<&str>, headers: &HeaderMap, body: Option<&[u8]>, is_http10: bool,
) -> Option<WafFinding> {
    if !policy.waf.enabled
        || policy.is_allowlisted(ctx.client_ip)
        || is_path_excluded(path, &policy.waf.exclude_paths)
    {
        return None;
    }
    let mut hdr_vec = Vec::with_capacity(WAF_INSPECTED_HEADERS.len());
    for name in &WAF_INSPECTED_HEADERS {
        for val in headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .take(MAX_WAF_VALUES_PER_HEADER)
        {
            hdr_vec.push((name.as_str(), val));
        }
    }
    let view = WafRequestView { method, path, query, headers: &hdr_vec, body, is_http10 };
    if let Some(finding) = inspect_request(&policy.waf, &view) {
        return Some(finding);
    }
    if policy.waf.rate_limit_rpm > 0 && !is_clean_static_asset_request(method, path, query) {
        let exceeded = state
            .waf_rate_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .check_and_record(ctx.client_ip, now_unix_ms(), policy.waf.rate_limit_rpm);
        if exceeded {
            return Some(WafFinding {
                kind: WafFindingKind::AdaptiveRateLimit,
                fingerprint: "adaptive_rpm_exceeded",
                location: "rate_guard",
            });
        }
    }
    None
}

fn apply_waf_finding(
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
            (ttl, EnforcementAction::TarpitIp { actor: ctx.actor_key.clone(), ttl_secs: ttl }, ContainmentState::Tarpitted)
        }
        WafMode::Block => {
            let ttl = policy.classifier.block_ttl_secs.max(1).min(max_ttl);
            (ttl, EnforcementAction::DropIp { ip: ctx.client_ip, ttl_secs: ttl }, ContainmentState::Blocked)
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
    state.ban_table.apply_batch(std::slice::from_ref(&cmd), now_ms);

    if let Some(store) = state.store.clone() {
        let reason = format!("zero_rule_waf:{}:{}:{}", finding.kind.as_str(), finding.fingerprint, finding.location);
        let token_hash = sha256_bytes(format!("{reason}:{}", ctx.client_ip).as_bytes());
        let trip = CanaryTripRecord {
            timestamp_ms: now_ms, actor: ctx.actor_key.clone(), canary_id,
            kind: CanaryKind::SemanticNonce, token_hash,
            source: format!("zero_rule_waf:{}", finding.kind.as_str()),
            action: action.clone(), shadow_mode: policy.shadow_mode,
        };
        let audit = AuditRecord {
            timestamp_ms: now_ms, actor: ctx.actor_key.clone(), actor_class: ActorClass::Unknown,
            containment, offense_count: 1, canary_id: Some(canary_id),
            canary_kind: Some(CanaryKind::SemanticNonce), action: Some(action),
            decision: effective_mode.as_str().to_owned(), shadow_mode: policy.shadow_mode, reason,
        };
        match state.persist_permits.clone().try_acquire_owned() {
            Ok(permit) => {
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = store.record_trip_and_enqueue_atomic_async(&trip, &[cmd], &audit).await {
                        tracing::warn!(error = %err, "failed to persist zero-rule WAF enforcement to SQLite");
                    }
                });
            }
            Err(_) => {
                metrics::counter!("haldir_persist_dropped_total").increment(1);
                tracing::warn!("async persistence bulkhead saturated; retaining immediate WAF BanTable enforcement");
            }
        }
    }
    effective_mode
}

fn serve_waf_tarpit(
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

fn is_non_inspectable_content_type(headers: &HeaderMap, inspect_multipart: bool) -> bool {
    let Some(raw) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let mime = raw.split(';').next().unwrap_or(raw).trim();
    if mime.eq_ignore_ascii_case("multipart/form-data") {
        return !inspect_multipart;
    }
    let starts_ci = |p: &str| mime.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
    let is_svg = mime.as_bytes().windows(3).any(|w| w.eq_ignore_ascii_case(b"svg"));
    (starts_ci("image/") && !is_svg)
        || starts_ci("video/") || starts_ci("audio/") || starts_ci("font/")
        || ["application/octet-stream", "application/pdf", "application/zip", "application/gzip"]
            .iter()
            .any(|m| mime.eq_ignore_ascii_case(m))
}
