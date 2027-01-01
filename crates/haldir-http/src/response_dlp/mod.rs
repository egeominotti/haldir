mod stream;

use std::net::IpAddr;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::header::{CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, RANGE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{StreamExt, stream as futures_stream};
use haldir_core::policy::MAX_RESPONSE_DLP_MAX_BYTES;
use haldir_core::{
    ActorClass, AuditRecord, CanaryKind, CanaryTripRecord, ContainmentState, EnforcementCommand,
    HaldirConfig, ResponseLeakFinding, WafMode, audit_safe_path, drop_action_for_ip,
    inspect_response_leak, normalize_path, tarpit_action_for_actor,
};
use haldir_storage::TripToSave;

use crate::audit_log::AuditRequest;
use crate::discovery_bait::{is_json_content_type, media_type};
use crate::persist::{
    deterministic_canary_id, maybe_escalate_nat_sessions, now_unix_ms, persist_trip, sha256_bytes,
};
use crate::state::{HttpState, RequestContext};
use crate::stealth_bait::{BufferOutcome, buffer_bounded_stream};
use crate::tarpit_sink::serve_tarpit_sink_or_maze;

use stream::{Beginning, inspect_delayed_tail};

const DLP_CANARY_DOMAIN: &str = "response-dlp";
const DLP_BUFFER_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_RANGE: HeaderName = HeaderName::from_static("request-range");

/// Returns `true` when `Content-Encoding` is absent or contains exclusively `identity` tokens.
fn is_identity_or_uncompressed(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_ENCODING).iter().all(|value| {
        value.to_str().is_ok_and(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .all(|token| token.eq_ignore_ascii_case("identity"))
        })
    })
}

/// Returns `true` when an uncompressed upstream response carries a text/API/script media type
/// (or no Content-Type) eligible for Response Exfiltration / DLP inspection.
fn is_dlp_inspectable_response(headers: &HeaderMap) -> bool {
    if !is_identity_or_uncompressed(headers) {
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

/// Result of inline Response DLP inspection: preserves already-buffered complete bodies without
/// re-wrapping them into a synthetic `reqwest::Response` stream.
pub(crate) enum InspectedUpstream {
    Stream(reqwest::Response),
    Buffered(Bytes),
}

/// Judges an upstream response by up to `waf.response_dlp_max_bytes` of its body before any of it is
/// delivered. A clean response is handed back whole, to be finished like any other. `Err` is what the
/// client gets instead of a leak (system files, credentials, private keys, RCE output), or instead of
/// a part that cannot be judged. Where a leak is only reported, nothing waits: see [`Beginning`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn inspect_inline_response(
    state: &HttpState, ctx: &RequestContext, policy: &HaldirConfig, status: StatusCode,
    method: &Method, path: &str, inbound_headers: &HeaderMap, upstream: reqwest::Response,
    out_headers: &HeaderMap,
) -> Result<InspectedUpstream, Response> {
    let max_bytes = policy.waf.response_dlp_max_bytes.min(MAX_RESPONSE_DLP_MAX_BYTES);
    if !policy.waf.response_dlp_enabled || max_bytes == 0 || *method == Method::HEAD
        || policy.is_allowlisted(ctx.client_ip) || !is_dlp_inspectable_response(out_headers)
    {
        return Ok(InspectedUpstream::Stream(upstream));
    }

    if effective_dlp_mode(policy) == WafMode::Detect {
        let beginning = Beginning::new(max_bytes, ctx.client_ip, path.to_owned(), policy.shadow_mode);
        let body = reqwest::Body::wrap_stream(beginning.beside(upstream.bytes_stream()));
        return Ok(InspectedUpstream::Stream(reqwest::Response::from(axum::http::Response::new(body))));
    }

    let hint = out_headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<usize>().ok());
    let outcome = buffer_bounded_stream(Box::pin(upstream.bytes_stream()), max_bytes, DLP_BUFFER_TIMEOUT, hint).await;
    let seen: &[u8] = match &outcome {
        BufferOutcome::Complete(buf) => buf.as_ref(),
        BufferOutcome::Passthrough { prefix, .. } | BufferOutcome::StreamErr { prefix, .. } => prefix.as_slice(),
    };
    if let Some(finding) = inspect_response_leak(seen)
        && let Some(resp) = enforce_dlp_finding(state, policy, ctx, path, inbound_headers, finding)
    {
        return Err(resp);
    }
    let range_asked = inbound_headers.contains_key(RANGE) || inbound_headers.contains_key(&REQUEST_RANGE);
    // Scripts that cut the range out themselves do not all change the status to 206.
    let is_part = status == StatusCode::PARTIAL_CONTENT
        || (range_asked && status.is_success() && out_headers.contains_key(CONTENT_RANGE));
    if is_part && is_unjudgeable_part(out_headers, range_asked, max_bytes) {
        tracing::debug!(client_ip = %ctx.client_ip, path = %audit_safe_path(path), "refused a byte range that response DLP cannot judge");
        // Clients answer a 416 by asking for the whole, and that can be judged.
        return Err(StatusCode::RANGE_NOT_SATISFIABLE.into_response());
    }

    match outcome {
        BufferOutcome::Complete(buf) => Ok(InspectedUpstream::Buffered(buf)),
        BufferOutcome::Passthrough { prefix, rest } if prefix.len() < max_bytes => {
            let body = inspect_delayed_tail(prefix, rest, max_bytes, state, ctx, path);
            Ok(InspectedUpstream::Stream(reqwest::Response::from(axum::http::Response::new(body))))
        }
        BufferOutcome::Passthrough { prefix, rest } => {
            let body = reqwest::Body::wrap_stream(futures_stream::iter([Ok(Bytes::from(prefix))]).chain(rest));
            Ok(InspectedUpstream::Stream(reqwest::Response::from(axum::http::Response::new(body))))
        }
        BufferOutcome::StreamErr { prefix, err } => {
            let body = reqwest::Body::wrap_stream(futures_stream::iter([Ok(Bytes::from(prefix)), Err(err)]));
            Ok(InspectedUpstream::Stream(reqwest::Response::from(axum::http::Response::new(body))))
        }
    }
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
        last.parse::<usize>().is_ok_and(|last| {
            let end_exclusive = last.saturating_add(1);
            end_exclusive >= max_bytes || total.parse() == Ok(end_exclusive)
        })
    });
    !judged_like_the_whole
}

/// Apache still answers the obsolete `Request-Range` with the `x-` form.
fn is_multipart_byteranges(mime: &str) -> bool {
    mime.eq_ignore_ascii_case("multipart/byteranges") || mime.eq_ignore_ascii_case("multipart/x-byteranges")
}

pub(super) fn report_dlp_finding(finding: &ResponseLeakFinding, mode: WafMode, client_ip: IpAddr, path: &str, shadow_mode: bool) {
    tracing::warn!(
        event = "response_dlp_triggered",
        leak_kind = finding.kind.as_str(),
        leak_fingerprint = finding.fingerprint,
        dlp_mode = mode.as_str(),
        client_ip = %client_ip,
        path = %audit_safe_path(path),
        shadow_mode,
        "response exfiltration DLP guard triggered"
    );
    metrics::counter!("haldir_response_dlp_blocks_total", "kind" => finding.kind.as_str(), "mode" => mode.as_str()).increment(1);
}

fn effective_dlp_mode(policy: &HaldirConfig) -> WafMode {
    if policy.shadow_mode { WafMode::Detect } else { policy.waf.response_dlp_mode }
}

pub(super) fn record_and_ban_dlp_finding(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, path: &str,
    finding: ResponseLeakFinding,
) -> WafMode {
    let effective_mode = effective_dlp_mode(policy);
    report_dlp_finding(&finding, effective_mode, ctx.client_ip, path, policy.shadow_mode);

    let now_ms = now_unix_ms();
    let escalate = |base| state.ban_table.escalate_offense(&ctx.actor_key, base, now_ms, policy);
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

    let canary_id = deterministic_canary_id(
        &state.node_secret,
        DLP_CANARY_DOMAIN,
        &format!("{}:{}", finding.kind.as_str(), finding.fingerprint),
    );
    let epoch_window = now_ms / ttl_secs.saturating_mul(1_000).max(60_000);
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), epoch_window, now_ms, ttl_secs);
    let mut cmds = vec![cmd];
    state.ban_table.apply_batch(&cmds, now_ms);
    maybe_escalate_nat_sessions(state, policy, &ctx.actor_key, Some(canary_id), &mut cmds, now_ms);

    if state.store.is_some() {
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
        persist_trip(
            state,
            TripToSave {
                trip,
                cmds,
                audit,
                offense: offense.record,
                request: Some(AuditRequest::new(ctx, path).to_save()),
                given_keys: Vec::new(),
            },
        );
    }
    effective_mode
}

fn enforce_dlp_finding(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, path: &str,
    inbound_headers: &HeaderMap, finding: ResponseLeakFinding,
) -> Option<Response> {
    match record_and_ban_dlp_finding(state, policy, ctx, path, finding) {
        WafMode::Detect => None,
        WafMode::Block => Some(
            (StatusCode::BAD_GATEWAY, [(CONNECTION, HeaderValue::from_static("close"))]).into_response(),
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
