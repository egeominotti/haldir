use std::time::Duration;

use axum::body::Bytes;
use axum::http::header::{CACHE_CONTROL, CONNECTION, CONTENT_ENCODING, CONTENT_RANGE, CONTENT_TYPE, RANGE};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{StreamExt, stream};
use haldir_core::policy::MAX_RESPONSE_DLP_MAX_BYTES;
use haldir_core::{
    ActorClass, AuditRecord, CanaryKind, CanaryTripRecord, ContainmentState, EnforcementCommand,
    HaldirConfig, ResponseLeakFinding, WafMode, drop_action_for_ip, inspect_response_leak,
    normalize_path, tarpit_action_for_actor,
};

use crate::discovery_bait::{is_json_content_type, media_type};
use crate::persist::{deterministic_canary_id, now_unix_ms, sha256_bytes};
use crate::state::{HttpState, RequestContext};
use crate::stealth_bait::{BufferOutcome, buffer_bounded_stream};
use crate::tarpit_sink::serve_tarpit_sink_or_maze;

const DLP_CANARY_DOMAIN: &str = "response-dlp";
const DLP_BUFFER_TIMEOUT: Duration = Duration::from_secs(5);

/// Returns `true` when an uncompressed upstream response carries a text/API/script media type
/// (or no Content-Type) eligible for Response Exfiltration / DLP inspection.
fn is_dlp_inspectable_response(headers: &HeaderMap) -> bool {
    if headers.contains_key(CONTENT_ENCODING) {
        return false;
    }
    let Some(mime) = media_type(headers) else {
        return true;
    };
    if mime.eq_ignore_ascii_case("text/event-stream") {
        return false;
    }
    let starts_ci = |p: &str| mime.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
    if starts_ci("text/") {
        return true;
    }
    is_json_content_type(headers)
        || is_multipart_byteranges(mime)
        || [
            "application/xml",
            "application/xhtml+xml",
            "application/javascript",
            "application/x-javascript",
            "application/x-httpd-php",
        ]
        .iter()
        .any(|m| mime.eq_ignore_ascii_case(m))
}

/// Judges an upstream response by up to `waf.response_dlp_max_bytes` of its body before any of it is
/// delivered. A clean response is handed back whole, to be finished like any other. `Err` is what the
/// client gets instead of a leak (system files, credentials, private keys, RCE output), or instead of
/// a part that cannot be judged.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn inspect_inline_response(
    state: &HttpState, ctx: &RequestContext, policy: &HaldirConfig, status: StatusCode,
    method: &Method, path: &str, inbound_headers: &HeaderMap, upstream: reqwest::Response,
    out_headers: &HeaderMap,
) -> Result<reqwest::Response, Response> {
    let max_bytes = policy.waf.response_dlp_max_bytes.min(MAX_RESPONSE_DLP_MAX_BYTES);
    if !policy.waf.response_dlp_enabled || max_bytes == 0 || *method == Method::HEAD
        || policy.is_allowlisted(ctx.client_ip) || !is_dlp_inspectable_response(out_headers)
    {
        return Ok(upstream);
    }

    let outcome = buffer_bounded_stream(Box::pin(upstream.bytes_stream()), max_bytes, DLP_BUFFER_TIMEOUT).await;
    let (BufferOutcome::Complete(seen)
    | BufferOutcome::Passthrough { prefix: seen, .. }
    | BufferOutcome::StreamErr { prefix: seen, .. }) = &outcome;
    if let Some(finding) = inspect_response_leak(seen)
        && let Some(resp) = enforce_dlp_finding(state, policy, ctx, path, inbound_headers, finding)
    {
        return Err(resp);
    }
    let range_asked = inbound_headers.contains_key(RANGE);
    // Scripts that cut the range out themselves do not all change the status to 206.
    let is_part = status == StatusCode::PARTIAL_CONTENT
        || (range_asked && status.is_success() && out_headers.contains_key(CONTENT_RANGE));
    if is_part && effective_dlp_mode(policy) != WafMode::Detect
        && is_unjudgeable_part(out_headers, range_asked, max_bytes)
    {
        tracing::debug!(client_ip = %ctx.client_ip, path, "refused a byte range that response DLP cannot judge");
        // Clients answer a 416 by asking for the whole, and that can be judged.
        return Err((StatusCode::RANGE_NOT_SATISFIABLE, [(CACHE_CONTROL, "no-store")]).into_response());
    }

    let body = match outcome {
        BufferOutcome::Complete(buf) => reqwest::Body::from(buf),
        BufferOutcome::Passthrough { prefix, rest } => {
            reqwest::Body::wrap_stream(stream::iter([Ok(Bytes::from(prefix))]).chain(rest))
        }
        BufferOutcome::StreamErr { prefix, err } => {
            reqwest::Body::wrap_stream(stream::iter([Ok(Bytes::from(prefix)), Err(err)]))
        }
    };
    Ok(reqwest::Response::from(axum::http::Response::new(body)))
}

/// `true` for a partial response with bytes the client picked. They can leave out just those that give
/// a leak away, unless they start at the beginning and reach as far as a whole response is looked at.
/// Ranges in another unit, such as the rows of an API, are documents of their own.
fn is_unjudgeable_part(headers: &HeaderMap, range_asked: bool, max_bytes: usize) -> bool {
    if media_type(headers).is_some_and(is_multipart_byteranges) {
        return true;
    }
    let Some(value) = headers.get(CONTENT_RANGE) else {
        return range_asked;
    };
    let value = value.to_str().unwrap_or("bytes").trim().to_ascii_lowercase();
    let Some(range) = value.strip_prefix("bytes") else {
        return false;
    };
    let judged_like_the_whole = range.trim().strip_prefix("0-").and_then(|r| r.split_once('/')).is_some_and(|(last, total)| {
        last.parse::<usize>().is_ok_and(|last| last >= max_bytes || total.parse() == Ok(last.saturating_add(1)))
    });
    !judged_like_the_whole
}

/// Apache still answers the obsolete `Request-Range` with the `x-` form.
fn is_multipart_byteranges(mime: &str) -> bool {
    mime.eq_ignore_ascii_case("multipart/byteranges") || mime.eq_ignore_ascii_case("multipart/x-byteranges")
}

fn effective_dlp_mode(policy: &HaldirConfig) -> WafMode {
    if policy.shadow_mode { WafMode::Detect } else { policy.waf.response_dlp_mode }
}

fn enforce_dlp_finding(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, path: &str,
    inbound_headers: &HeaderMap, finding: ResponseLeakFinding,
) -> Option<Response> {
    let effective_mode = effective_dlp_mode(policy);
    tracing::warn!(
        event = "response_dlp_triggered",
        leak_kind = finding.kind.as_str(),
        leak_fingerprint = finding.fingerprint,
        dlp_mode = effective_mode.as_str(),
        client_ip = %ctx.client_ip,
        path,
        shadow_mode = policy.shadow_mode,
        "response exfiltration DLP guard triggered"
    );
    metrics::counter!(
        "haldir_response_dlp_blocks_total",
        "kind" => finding.kind.as_str(),
        "mode" => effective_mode.as_str()
    )
    .increment(1);

    let now_ms = now_unix_ms();
    let escalate = |base| state.ban_table.escalate_offense(&ctx.actor_key, base, now_ms, policy);
    let (offense, action, containment) = match effective_mode {
        WafMode::Detect => return None,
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

    let canary_id = deterministic_canary_id(
        &state.node_secret,
        DLP_CANARY_DOMAIN,
        &format!("{}:{}", finding.kind.as_str(), finding.fingerprint),
    );
    let epoch_window = now_ms / ttl_secs.saturating_mul(1_000).max(60_000);
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), epoch_window, now_ms, ttl_secs);
    state.ban_table.apply_batch(std::slice::from_ref(&cmd), now_ms);

    if let Some(store) = state.store.clone() {
        let reason = format!("response_dlp:{}:{}", finding.kind.as_str(), finding.fingerprint);
        let token_hash = sha256_bytes(format!("{reason}:{}", ctx.client_ip).as_bytes());
        let trip = CanaryTripRecord {
            timestamp_ms: now_ms,
            actor: ctx.actor_key.clone(),
            canary_id,
            kind: CanaryKind::SemanticNonce,
            token_hash,
            source: format!("response_dlp:{}", finding.kind.as_str()),
            action: action.clone(),
            shadow_mode: policy.shadow_mode,
        };
        let audit = AuditRecord {
            timestamp_ms: now_ms,
            actor: ctx.actor_key.clone(),
            actor_class: ActorClass::HumanAttacker,
            containment,
            offense_count: offense.offense_count,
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
                    if let Err(err) = store.record_offense_trip_async(&trip, &[cmd], &audit, offense.record).await {
                        tracing::warn!(error = %err, "failed to persist response DLP enforcement to SQLite");
                    }
                });
            }
            Err(_) => {
                metrics::counter!("haldir_persist_dropped_total").increment(1);
                tracing::warn!("async persistence bulkhead saturated; retaining immediate DLP BanTable enforcement");
            }
        }
    }

    match effective_mode {
        WafMode::Detect => None,
        WafMode::Block => Some(
            (
                StatusCode::BAD_GATEWAY,
                [
                    (CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8")),
                    (CONNECTION, HeaderValue::from_static("close")),
                    (CACHE_CONTROL, HeaderValue::from_static("no-store")),
                ],
                "upstream response blocked",
            )
                .into_response(),
        ),
        WafMode::Tarpit => {
            let norm = normalize_path(path).or_else(|_| normalize_path("/")).ok()?;
            let uri = norm
                .as_str()
                .parse::<axum::http::Uri>()
                .unwrap_or_else(|_| axum::http::Uri::from_static("/"));
            Some(serve_tarpit_sink_or_maze(state, ctx, &uri, inbound_headers, &[], false))
        }
    }
}
