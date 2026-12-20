use std::net::{IpAddr, Ipv4Addr};

use axum::Router;
use axum::extract::{Extension, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use haldir_core::{CanaryMatch, CoreEffect, Observation, normalize_path};
use haldir_enforce::BanVerdict;
use tracing::warn;

use crate::context::{
    extract_credential_hash, extract_scan_headers, resolve_request_context, split_uri_path_query,
};
use crate::ingest::handle_ingest_canary_trip;
use crate::persist::{evaluate_and_apply, now_unix_ms};
use crate::state::{HttpState, PeerInfo};
use crate::waf_bridge::{
    detect_exploit_in_headers, exploit_trap_canary_match, handle_waf_alert,
};

pub(crate) const HEADER_DECISION: &str = "x-haldir-decision";
pub(crate) const HEADER_ACTION: &str = "x-haldir-action";
const CHECK_PREFIX: &str = "/_haldir/check";

/// Builds the isolated data-plane forward-auth router (`/_haldir/check`, `/_haldir/check/`, `/_haldir/check/{*suffix}`).
pub(crate) fn build_check_router(state: HttpState) -> Router {
    Router::new()
        .route(CHECK_PREFIX, any(handle_forward_auth_check))
        .route("/_haldir/check/", any(handle_forward_auth_check))
        .route("/_haldir/check/{*suffix}", any(handle_forward_auth_check))
        .with_state(state)
}

/// Builds the isolated control-plane admin router (`/_haldir/ingest/canary-trip`, `/metrics`).
pub(crate) fn build_control_admin_router(state: HttpState) -> Router {
    Router::new()
        .route("/_haldir/ingest/canary-trip", post(handle_ingest_canary_trip))
        .route("/_haldir/ingest/waf-alert", post(handle_waf_alert))
        .route("/metrics", get(handle_metrics))
        .with_state(state)
}

/// Builds the combined backward-compat admin/sidecar router used when `http.check_listen_addr` is unset.
pub(crate) fn build_admin_router(state: HttpState) -> Router {
    Router::new()
        .route(CHECK_PREFIX, any(handle_forward_auth_check))
        .route("/_haldir/check/", any(handle_forward_auth_check))
        .route("/_haldir/check/{*suffix}", any(handle_forward_auth_check))
        .route("/_haldir/ingest/canary-trip", post(handle_ingest_canary_trip))
        .route("/_haldir/ingest/waf-alert", post(handle_waf_alert))
        .route("/metrics", get(handle_metrics))
        .with_state(state)
}

async fn handle_metrics(State(state): State<HttpState>) -> Response {
    let body = match &state.metrics_renderer {
        Some(render) => render(),
        None => "# haldir metrics renderer not configured\n".to_owned(),
    };
    (
        StatusCode::OK,
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

async fn handle_forward_auth_check(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let peer = peer_ext
        .map(|ext| ext.0)
        .unwrap_or(PeerInfo {
            tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            proxy_v2_ip: None,
        });
    match evaluate_check(&state, peer, &method, &uri, &headers) {
        Ok(resp) => resp,
        Err(reason) => {
            metrics::counter!("haldir_inline_fail_open_total").increment(1);
            warn!(reason, "forward_auth check failed open");
            allow_response()
        }
    }
}

fn evaluate_check(
    state: &HttpState,
    peer: PeerInfo,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Response, &'static str> {
    let ctx = resolve_request_context(peer, method.as_str(), headers, state);
    let cred_hash = extract_credential_hash(headers);
    let now_ms = now_unix_ms();
    let tarpit_status = parse_tarpit_status(uri.query());

    // Hot path: lock-free BanTable check first (zero SQLite writes, zero LLM calls).
    match state.ban_table.check(&ctx.actor_key, cred_hash, now_ms) {
        BanVerdict::Drop => {
            metrics::counter!("haldir_check_decisions_total", "decision" => "block").increment(1);
            return Ok(block_response());
        }
        BanVerdict::Tarpit => {
            metrics::counter!("haldir_check_decisions_total", "decision" => "tarpit").increment(1);
            return Ok(tarpit_response(tarpit_status));
        }
        BanVerdict::Allow => {}
    }

    let suffix_uri = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .and_then(|s| s.strip_prefix(CHECK_PREFIX))
        .filter(|rest| rest.starts_with('/'));
    let raw_uri = if ctx.trusted_peer {
        headers
            .get("x-forwarded-uri")
            .or_else(|| headers.get("x-original-uri"))
            .and_then(|v| v.to_str().ok())
            .or(suffix_uri)
            .unwrap_or_else(|| uri.path_and_query().map_or("/", |pq| pq.as_str()))
    } else {
        suffix_uri.unwrap_or_else(|| uri.path_and_query().map_or("/", |pq| pq.as_str()))
    };
    let (raw_path, query) = split_uri_path_query(raw_uri);
    let canonical = normalize_path(raw_path).map_err(|_| "invalid_path")?;
    let scan_headers = extract_scan_headers(headers);

    if let Some(canary_match) = state
        .canary_engine()
        .scan_http_headers_and_uri(&canonical, query, &scan_headers)
    {
        return Ok(decision_from_canary(
            state,
            ctx.actor_key,
            canary_match,
            tarpit_status,
        ));
    }

    let (exploit_traps_enabled, allowlisted) = {
        let policy = state.policy();
        (policy.http.exploit_traps, policy.is_allowlisted(ctx.client_ip))
    };
    if exploit_traps_enabled
        && !allowlisted
        && let Some(kind) = detect_exploit_in_headers(raw_uri, headers)
    {
        let canary_match = exploit_trap_canary_match(state, kind);
        return Ok(decision_from_canary(
            state,
            ctx.actor_key,
            canary_match,
            tarpit_status,
        ));
    }

    metrics::counter!("haldir_check_decisions_total", "decision" => "allow").increment(1);
    Ok(allow_response())
}

fn decision_from_canary(
    state: &HttpState,
    actor_key: haldir_core::ActorKey,
    canary_match: CanaryMatch,
    tarpit_status: StatusCode,
) -> Response {
    let effects = evaluate_and_apply(
        state,
        actor_key,
        Observation::CanaryTripped(canary_match.clone()),
        Some(canary_match),
    );
    for effect in effects {
        match effect {
            CoreEffect::ServeTarpit => {
                metrics::counter!("haldir_check_decisions_total", "decision" => "tarpit")
                    .increment(1);
                return tarpit_response(tarpit_status);
            }
            CoreEffect::DenyBlocked => {
                metrics::counter!("haldir_check_decisions_total", "decision" => "block")
                    .increment(1);
                return block_response();
            }
            _ => {}
        }
    }
    metrics::counter!("haldir_check_decisions_total", "decision" => "allow").increment(1);
    allow_response()
}

fn parse_tarpit_status(query: Option<&str>) -> StatusCode {
    let Some(q) = query else {
        return StatusCode::FORBIDDEN;
    };
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "tarpit_status"
            && v == "418"
        {
            return StatusCode::IM_A_TEAPOT;
        }
    }
    StatusCode::FORBIDDEN
}

pub(crate) fn allow_response() -> Response {
    (
        StatusCode::OK,
        [(HEADER_DECISION, HeaderValue::from_static("allow"))],
        "",
    )
        .into_response()
}

pub(crate) fn block_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        [(HEADER_DECISION, HeaderValue::from_static("block"))],
        "forbidden",
    )
        .into_response()
}

pub(crate) fn tarpit_response(status: StatusCode) -> Response {
    (
        status,
        [
            (HEADER_DECISION, HeaderValue::from_static("tarpit")),
            (HEADER_ACTION, HeaderValue::from_static("tarpit")),
        ],
        "tarpit",
    )
        .into_response()
}
