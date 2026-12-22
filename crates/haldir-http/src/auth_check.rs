use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr};

use axum::Router;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, Version};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use haldir_core::{
    ActorKey, CanaryMatch, CanonicalError, CoreEffect, Observation, normalize_path_cow,
};
use haldir_enforce::BanVerdict;
use tracing::warn;

use crate::admin_guard::admin_security_guard;
use crate::admin_ops::{handle_healthz, handle_readyz, mount_control_admin_routes};
use crate::context::{
    extract_all_credential_hashes, resolve_request_context, scan_headers_iter,
    split_uri_path_query,
};
use crate::http_guards::{bad_request_close_response, has_malicious_hop_by_hop_connection};
use crate::persist::{evaluate_and_apply, now_unix_ms};
use crate::proxy_headers::{has_proxied_check_marker, select_check_method, select_check_raw_uri};
use crate::state::{HttpConfigSnapshot, HttpState, PeerInfo};
use crate::stealth_bait::{attach_stealth_headers, mint_polymorphic_bait};
use crate::waf_bridge::{detect_exploit_in_headers, exploit_trap_canary_match};

pub(crate) const HEADER_DECISION: &str = "x-haldir-decision";
pub(crate) const HEADER_ACTION: &str = "x-haldir-action";
const CHECK_PREFIX: &str = "/_haldir/check";

/// Builds the isolated data-plane forward-auth router (`/_haldir/check*`, `/healthz`, `/readyz`).
pub(crate) fn build_check_router(state: HttpState) -> Router {
    check_routes().with_state(state)
}

/// Builds the isolated control-plane admin router (ingest, admin ops, `/metrics`, probes).
pub(crate) fn build_control_admin_router(state: HttpState) -> Router {
    let base = Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz));
    mount_control_admin_routes(base)
        .layer(axum::middleware::from_fn(admin_security_guard))
        .with_state(state)
}

/// Builds the combined backward-compat admin/sidecar router used when `http.check_listen_addr` is unset.
pub(crate) fn build_admin_router(state: HttpState) -> Router {
    let control = mount_control_admin_routes(Router::new())
        .route_layer(axum::middleware::from_fn(admin_security_guard));
    check_routes().merge(control).with_state(state)
}

fn check_routes() -> Router<HttpState> {
    Router::new()
        .route(CHECK_PREFIX, any(handle_forward_auth_check))
        .route("/_haldir/check/", any(handle_forward_auth_check))
        .route("/_haldir/check/{*suffix}", any(handle_forward_auth_check))
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
}

async fn handle_forward_auth_check(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    method: Method,
    version: Version,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let peer = peer_ext
        .map(|ext| ext.0)
        .unwrap_or(PeerInfo {
            tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            proxy_v2_ip: None,
        });
    match evaluate_check(&state, peer, &method, &uri, &headers, version == Version::HTTP_10) {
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
    is_http10: bool,
) -> Result<Response, &'static str> {
    if has_malicious_hop_by_hop_connection(headers) {
        return Ok(bad_request_close_response("invalid connection header"));
    }
    let suffix_uri = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .and_then(|s| s.strip_prefix(CHECK_PREFIX))
        .filter(|rest| rest.starts_with('/'));
    let ctx = resolve_request_context(peer, method.as_str(), headers, state);
    if ctx.trusted_peer
        && peer.proxy_v2_ip.is_none()
        && has_proxied_check_marker(suffix_uri, headers)
        && !ctx.client_ip_resolved_from_header
    {
        return Ok((
            StatusCode::BAD_REQUEST,
            "missing or invalid client ip from trusted proxy",
        )
            .into_response());
    }
    let now_ms = now_unix_ms();
    let tarpit_status = if suffix_uri.is_none() {
        parse_tarpit_status(uri.query())
    } else {
        StatusCode::FORBIDDEN
    };

    // Hot path: lock-free BanTable check first (zero SQLite writes, zero LLM calls).
    match state.ban_table.check_with_credentials_fn(
        &ctx.actor_key,
        || extract_all_credential_hashes(headers),
        now_ms,
    ) {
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

    let raw_uri = select_check_raw_uri(suffix_uri, ctx.trusted_peer, uri, headers);
    let (raw_path, query) = split_uri_path_query(raw_uri);
    let (canonical, path_invalid) = match normalize_path_cow(raw_path) {
        Ok(canonical) => (canonical, false),
        Err(CanonicalError::NullByte) => {
            return Ok((StatusCode::BAD_REQUEST, "invalid path").into_response());
        }
        Err(_) => (Cow::Borrowed("/"), true),
    };

    let snap = state.snapshot();
    let engine = &snap.canary_engine;
    let canary_match = engine
        .scan_http_headers_and_uri_iter(&canonical, query, scan_headers_iter(headers))
        .or_else(|| {
            path_invalid
                .then(|| engine.scan_raw_uri_segments(raw_path, query))
                .flatten()
        });
    if let Some(canary_match) = canary_match {
        return Ok(decision_from_canary(state, ctx.actor_key, canary_match, tarpit_status));
    }

    let policy = &snap.policy;
    let allowlisted = policy.is_allowlisted(ctx.client_ip);
    let check_method = select_check_method(ctx.trusted_peer, method, headers);
    if policy.http.wp_users_decoy
        && !allowlisted
        && !policy.shadow_mode
        && crate::internal_api_bait::is_wp_users_enum_request(check_method, canonical.as_ref(), query, headers)
    {
        metrics::counter!("haldir_check_decisions_total", "decision" => "tarpit").increment(1);
        return Ok(tarpit_response(tarpit_status));
    }
    if policy.http.exploit_traps
        && !allowlisted
        && let Some((kind, from_user_agent)) = detect_exploit_in_headers(raw_uri, headers)
    {
        let enforce_actor = if from_user_agent { ActorKey::Ip(ctx.client_ip) } else { ctx.actor_key };
        let canary_match = exploit_trap_canary_match(state, kind);
        return Ok(decision_from_canary(state, enforce_actor, canary_match, tarpit_status));
    }
    if let Some(resp) = crate::zero_rule_waf::maybe_handle_check_waf(
        state, &ctx, check_method, raw_path, query, headers, is_http10, tarpit_status,
    ) {
        return Ok(resp);
    }

    if path_invalid {
        metrics::counter!("haldir_inline_fail_open_total").increment(1);
        warn!(reason = "invalid_path", "forward_auth check failed open after clean scan");
    }

    crate::sentinel_hook::maybe_emit_check(
        &snap, state.sentinel.as_ref(), &ctx, check_method, raw_path, query, headers, now_ms, allowlisted,
    );
    metrics::counter!("haldir_check_decisions_total", "decision" => "allow").increment(1);
    Ok(allow_response_with_bait(
        &state.node_secret, &snap, canonical.as_ref(), now_ms, policy.http.inject_web_canaries && !allowlisted,
    ))
}

fn decision_from_canary(
    state: &HttpState,
    actor_key: ActorKey,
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

fn allow_response_with_bait(
    node_secret: &[u8; 32],
    snap: &HttpConfigSnapshot,
    path: &str,
    now_ms: u64,
    attach_bait: bool,
) -> Response {
    let mut resp = allow_response();
    if attach_bait {
        let bait =
            mint_polymorphic_bait(node_secret, &snap.canary_engine, &snap.policy.http, path, now_ms);
        attach_stealth_headers(
            resp.headers_mut(),
            bait.link_header_value.as_ref(),
            bait.request_id_header_value.as_ref(),
        );
    }
    resp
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
