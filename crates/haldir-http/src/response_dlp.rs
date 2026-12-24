use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::header::{CACHE_CONTROL, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use haldir_core::policy::MAX_RESPONSE_DLP_MAX_BYTES;
use haldir_core::{
    ActorClass, AuditRecord, CanaryKind, CanaryTripRecord, ContainmentState, EnforcementCommand,
    HaldirConfig, ResponseLeakFinding, WafMode, drop_action_for_ip, inspect_response_leak,
    normalize_path, tarpit_action_for_actor,
};
use tokio::sync::OwnedSemaphorePermit;

use crate::discovery_bait::{is_html_content_type, is_json_content_type, media_type};
use crate::persist::{deterministic_canary_id, now_unix_ms, sha256_bytes};
use crate::state::{HttpConfigSnapshot, HttpState, RequestContext};
use crate::stealth_bait::{
    BufferOutcome, MAX_INLINE_JSON_CANARY_BYTES, attach_stealth_headers, buffer_bounded_stream,
    build_response, inject_html_canary, inject_json_body_canary, mint_polymorphic_bait,
    mint_polymorphic_core, mint_stealth_headers_with_prefix, stream_upstream,
};
use crate::tarpit_sink::serve_tarpit_sink_or_maze;

const DLP_CANARY_DOMAIN: &str = "response-dlp";
const DLP_BUFFER_TIMEOUT: Duration = Duration::from_secs(5);

/// Returns `true` when an uncompressed upstream response carries a text/API/script media type
/// (or no Content-Type) eligible for Response Exfiltration / DLP inspection.
pub(crate) fn is_dlp_inspectable_response(headers: &HeaderMap) -> bool {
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

/// Buffers up to `waf.response_dlp_max_bytes` from an inline upstream response and blocks or
/// tarpits exfiltrated system files, credentials, private keys, or RCE output before delivery.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn inspect_and_finalize_inline_response(
    state: &HttpState, ctx: &RequestContext, snap: &HttpConfigSnapshot, status: StatusCode,
    method: &Method, path: &str, inbound_headers: &HeaderMap, upstream: reqwest::Response,
    out_headers: HeaderMap, permit: OwnedSemaphorePermit,
) -> Response {
    let max_bytes = snap.policy.waf.response_dlp_max_bytes.min(MAX_RESPONSE_DLP_MAX_BYTES);
    if max_bytes == 0 || *method == Method::HEAD {
        return stream_upstream(status, out_headers, None, upstream.bytes_stream(), permit);
    }

    match buffer_bounded_stream(Box::pin(upstream.bytes_stream()), max_bytes, DLP_BUFFER_TIMEOUT).await {
        BufferOutcome::Complete(buf) => {
            if let Some(finding) = inspect_response_leak(&buf)
                && let Some(resp) = enforce_dlp_finding(state, &snap.policy, ctx, path, inbound_headers, finding)
            {
                drop(permit);
                return resp;
            }
            finalize_clean_buffered(state, snap, status, path, buf, out_headers)
        }
        BufferOutcome::Passthrough { prefix, rest } => {
            if let Some(finding) = inspect_response_leak(&prefix)
                && let Some(resp) = enforce_dlp_finding(state, &snap.policy, ctx, path, inbound_headers, finding)
            {
                drop(rest);
                drop(permit);
                return resp;
            }
            stream_upstream(status, out_headers, Some(Bytes::from(prefix)), rest, permit)
        }
        BufferOutcome::StreamErr { prefix, err } => {
            if let Some(finding) = inspect_response_leak(&prefix)
                && let Some(resp) = enforce_dlp_finding(state, &snap.policy, ctx, path, inbound_headers, finding)
            {
                drop(permit);
                return resp;
            }
            stream_upstream(status, out_headers, Some(Bytes::from(prefix)), futures_util::stream::once(async move { Err(err) }), permit)
        }
    }
}

fn finalize_clean_buffered(
    state: &HttpState,
    snap: &HttpConfigSnapshot,
    status: StatusCode,
    path: &str,
    mut buf: Vec<u8>,
    mut out_headers: HeaderMap,
) -> Response {
    let bait_enabled = snap.policy.http.inject_web_canaries;
    let json_enabled = snap.policy.http.inject_json_canaries;
    if status == StatusCode::OK && (bait_enabled || json_enabled) {
        if is_html_content_type(&out_headers) && bait_enabled {
            let bait = mint_polymorphic_bait(
                &state.node_secret, &snap.canary_engine, &snap.policy.http, path, now_unix_ms(),
            );
            let suffix = inject_html_canary(&bait, &mut out_headers);
            buf.extend_from_slice(&suffix);
            out_headers.insert(CONTENT_LENGTH, HeaderValue::from(buf.len()));
            return build_response(status, out_headers, Body::from(buf));
        }
        if is_json_content_type(&out_headers) {
            if json_enabled && buf.len() <= MAX_INLINE_JSON_CANARY_BYTES {
                let bait = mint_polymorphic_core(
                    &state.node_secret, &snap.canary_engine, &snap.cached_web_bait.bait_prefix, path, now_unix_ms(),
                );
                if bait_enabled {
                    attach_stealth_headers(
                        &mut out_headers,
                        bait.link_header_value.as_ref(),
                        bait.request_id_header_value.as_ref(),
                    );
                }
                if let Some(decorated) =
                    inject_json_body_canary(&buf, &bait, &snap.policy.http.allowed_origin)
                {
                    out_headers.insert(CONTENT_LENGTH, HeaderValue::from(decorated.len()));
                    return build_response(status, out_headers, Body::from(decorated));
                }
            } else if bait_enabled {
                let hdr = mint_stealth_headers_with_prefix(
                    &state.node_secret, &snap.canary_engine, &snap.cached_web_bait.bait_prefix, path, now_unix_ms(),
                );
                attach_stealth_headers(
                    &mut out_headers,
                    hdr.link_header_value.as_ref(),
                    hdr.request_id_header_value.as_ref(),
                );
            }
        }
    }
    build_response(status, out_headers, Body::from(buf))
}

fn enforce_dlp_finding(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, path: &str,
    inbound_headers: &HeaderMap, finding: ResponseLeakFinding,
) -> Option<Response> {
    let effective_mode = if policy.shadow_mode {
        WafMode::Detect
    } else {
        policy.waf.response_dlp_mode
    };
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
