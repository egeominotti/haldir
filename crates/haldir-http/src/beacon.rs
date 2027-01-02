//! Opt-in passive browser micro-sensor endpoints (`<prefix>/b.js`, `<prefix>/n`, `<prefix>/t`).

use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, USER_AGENT, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use haldir_core::{
    BEACON_JS_MIN, CanaryId, CanaryKind, CanaryMatch, MAX_BEACON_PAYLOAD_BYTES, Observation,
    evaluate_beacon_payload, mint_beacon_nonce,
};
use tracing::warn;

use crate::audit_log::AuditRequest;
use crate::http_guards::read_bounded_body;
use crate::persist::{evaluate_and_apply, now_unix_ms};
use crate::state::{HttpState, RequestContext};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BeaconRoute {
    Script,
    Nonce,
    Telemetry,
}

/// Returns the matching opt-in beacon route when `http.beacon.enabled = true`.
pub(crate) fn match_beacon_route(state: &HttpState, raw_path: &str) -> Option<BeaconRoute> {
    let snap = state.snapshot();
    if !snap.policy.http.beacon.enabled {
        return None;
    }
    let prefix = snap.policy.http.beacon.path_prefix.trim().trim_end_matches('/');
    let rest = raw_path.strip_prefix(prefix)?;
    match rest {
        "/b.js" => Some(BeaconRoute::Script),
        "/n" => Some(BeaconRoute::Nonce),
        "/t" => Some(BeaconRoute::Telemetry),
        _ => None,
    }
}

/// Handles `GET <prefix>/b.js`, `GET <prefix>/n`, and `POST <prefix>/t`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_beacon_request(
    state: &HttpState,
    ctx: &RequestContext,
    route: BeaconRoute,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
    surface: haldir_core::BehaviorSurface,
) -> Response {
    match route {
        BeaconRoute::Script => {
            if *method != Method::GET && *method != Method::HEAD {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            let body_str = if *method == Method::HEAD { "" } else { BEACON_JS_MIN };
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, "application/javascript; charset=utf-8"),
                    (CACHE_CONTROL, "public, max-age=3600"),
                    (X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                body_str,
            )
                .into_response()
        }
        BeaconRoute::Nonce => {
            if *method != Method::GET {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            let ua = headers.get(USER_AGENT).and_then(|v| v.to_str().ok());
            let nonce = mint_beacon_nonce(&state.node_secret, ctx.client_ip, ua, now_unix_ms());
            let payload = format!(r#"{{"n":"{nonce}"}}"#);
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, "application/json; charset=utf-8"),
                    (CACHE_CONTROL, "no-store"),
                    (X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                payload,
            )
                .into_response()
        }
        BeaconRoute::Telemetry => {
            if *method != Method::POST {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            handle_beacon_telemetry(state, ctx, uri, headers, body, surface).await
        }
    }
}

async fn handle_beacon_telemetry(
    state: &HttpState,
    ctx: &RequestContext,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
    surface: haldir_core::BehaviorSurface,
) -> Response {
    let no_content = (StatusCode::NO_CONTENT, [(CACHE_CONTROL, "no-store")]).into_response();
    let Ok(bytes) = read_bounded_body(body, MAX_BEACON_PAYLOAD_BYTES, state.body_read_timeout).await
    else {
        metrics::counter!("haldir_beacon_reports_total", "outcome" => "body_error").increment(1);
        return no_content;
    };

    let now_ms = now_unix_ms();
    let snap = state.snapshot();
    let ua = headers.get(USER_AGENT).and_then(|v| v.to_str().ok());
    let eval = match evaluate_beacon_payload(
        &state.node_secret,
        ctx.client_ip,
        ua,
        &bytes,
        now_ms,
        snap.policy.http.beacon.action,
    ) {
        Ok(eval) => eval,
        Err(_) => {
            metrics::counter!("haldir_beacon_reports_total", "outcome" => "rejected").increment(1);
            return no_content;
        }
    };

    metrics::counter!("haldir_beacon_reports_total", "outcome" => eval.reason).increment(1);
    let allowlisted = snap.policy.is_allowlisted(ctx.client_ip);
    let reaction = if eval.should_tarpit && !allowlisted {
        if snap.policy.shadow_mode {
            haldir_core::BehaviorReaction::ShadowTrap
        } else {
            haldir_core::BehaviorReaction::Tarpit
        }
    } else {
        haldir_core::BehaviorReaction::Allow
    };

    crate::behavior_hook::maybe_emit_beacon(
        state,
        ctx,
        surface,
        uri.path(),
        headers,
        now_ms,
        eval.flags,
        reaction,
        eval.reason,
    );
    crate::sentinel_hook::maybe_emit_beacon(state, ctx, uri.path(), headers, now_ms, eval.flags);

    if eval.should_tarpit && !allowlisted {
        let mut id = [0u8; 8];
        let digest = blake3::keyed_hash(&state.node_secret, eval.reason.as_bytes());
        id.copy_from_slice(&digest.as_bytes()[..8]);
        let matched = CanaryMatch {
            kind: CanaryKind::SemanticNonce,
            canary_id: CanaryId(id),
            token_hash: *digest.as_bytes(),
            source: eval.reason.to_owned(),
        };
        warn!(
            client_ip = %ctx.client_ip,
            reason = eval.reason,
            score = eval.automation_score,
            dom_canary = eval.dom_canary_tripped,
            "verified browser beacon triggered containment"
        );
        let _ = evaluate_and_apply(
            state,
            ctx.actor_key.clone(),
            Observation::CanaryTripped(matched.clone()),
            Some(matched),
            AuditRequest::new(ctx, uri.path()),
        );
    }

    no_content
}
