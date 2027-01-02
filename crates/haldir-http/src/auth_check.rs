use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr};

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::header::LINK;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{any, get};
use haldir_core::{ActorKey, BehaviorReaction, BehaviorSurface, CanaryMatch, CanonicalError, CoreEffect, Observation, SinkSubmissionKind, normalize_path_cow};
use haldir_enforce::BanVerdict;
use tracing::warn;

use crate::admin_guard::admin_security_guard;
use crate::admin_ops::{handle_healthz, handle_readyz, mount_control_admin_routes};
use crate::audit_log::{AuditRequest, audit_method};
use crate::context::{
    compute_http_fingerprint_lazy, extract_all_credential_hashes, materialize_session_actor,
    resolve_request_context_lazy, split_uri_path_query,
};
use crate::decisions::count_decision;
use crate::header_text::{scan_request_pairs, with_readable_pairs};
use crate::http_guards::{bad_request_close_response, has_dropped_segments, has_malicious_hop_by_hop_connection, is_uri_unread, refuse};
use crate::note::note_banned_key;
use crate::persist::{evaluate_and_apply, now_unix_ms};
use crate::proxy_headers::{
    has_proxied_check_marker, other_check_uris, parse_tarpit_status, select_check_method,
    select_check_raw_uri,
};
use crate::proxy_warnings::{warn_unnamed_client, warn_untrusted_proxy};
use crate::state::{HttpConfigSnapshot, HttpState, PeerInfo, RequestContext};
use crate::stealth_bait::{HEADER_REQUEST_ID, mint_stealth_headers};
use crate::waf_bridge::{detect_exploit_in_pairs, exploit_trap_canary_match};
use crate::zero_rule_waf::{Counted, maybe_handle_check_waf_pairs};

pub(crate) const HEADER_DECISION: &str = "x-haldir-decision";
pub(crate) const HEADER_ACTION: &str = "x-haldir-action";
const HEADER_DECISION_NAME: HeaderName = HeaderName::from_static(HEADER_DECISION);
const HEADER_ACTION_NAME: HeaderName = HeaderName::from_static(HEADER_ACTION);
pub(crate) const CHECK_PREFIX: &str = "/_haldir/check";

/// Builds the isolated control-plane admin router (ingest, admin ops, `/metrics`, probes).
pub(crate) fn build_control_admin_router(state: HttpState) -> Router {
    let base = Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz));
    mount_control_admin_routes(base, &state)
        .layer(axum::middleware::from_fn(admin_security_guard))
        .with_state(state)
}

/// Builds the combined backward-compat admin/sidecar router used when `http.check_listen_addr` is unset.
pub(crate) fn build_admin_router(state: HttpState) -> Router {
    let control = mount_control_admin_routes(Router::new(), &state)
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
    State(state): State<HttpState>, peer_ext: Option<Extension<PeerInfo>>, method: Method, uri: Uri, headers: HeaderMap,
) -> Response {
    let peer = peer_ext.map(|ext| ext.0).unwrap_or(PeerInfo::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), None));
    handle_check_sync(&state, peer, &method, &uri, &headers)
}

/// Synchronous entry point for `/_haldir/check*` shared by `CheckService` and admin fallback.
pub(crate) fn handle_check_sync(
    state: &HttpState, peer: PeerInfo, method: &Method, uri: &Uri, headers: &HeaderMap,
) -> Response {
    let counted = Counted::default();
    let check = |other_uri| evaluate_check(state, peer, method, uri, headers, other_uri, &counted);
    let Some(others) = (if uri.path() == CHECK_PREFIX { other_check_uris(headers) } else { Some(Vec::new()) }) else {
        return bad_request_close_response("too many different uri headers");
    };
    let refused = others.into_iter().filter_map(|other| check(Some(other)).ok()).find(|r| r.status() != StatusCode::OK);
    match refused.map_or_else(|| check(None), Ok) {
        Ok(resp) => resp,
        Err(reason) => {
            metrics::counter!("haldir_inline_fail_open_total").increment(1);
            warn!(reason, "forward_auth check failed open");
            allow_response()
        }
    }
}

/// Checks one request. With `other_uri` it reads that instead of the URI that normally counts, and a clean
/// result is not reported anywhere, because the regular check of the same request follows.
fn evaluate_check(
    state: &HttpState,
    peer: PeerInfo,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    other_uri: Option<&HeaderValue>,
    counted: &Counted,
) -> Result<Response, &'static str> {
    if has_malicious_hop_by_hop_connection(headers) {
        return Ok(bad_request_close_response("invalid connection header"));
    }
    let suffix_uri = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .and_then(|s| s.strip_prefix(CHECK_PREFIX))
        .filter(|rest| rest.starts_with('/'));
    let snap = state.snapshot();
    let policy = &snap.policy;
    let (mut ctx, use_session) = resolve_request_context_lazy(peer, method.as_str(), headers, policy);
    let proxied = has_proxied_check_marker(suffix_uri, headers);
    if proxied && !ctx.trusted_peer { warn_untrusted_proxy(peer.tcp_peer); }
    if proxied && ctx.trusted_peer && peer.proxy_v2_ip.is_none() && !ctx.client_ip_resolved_from_header {
        warn_unnamed_client(peer.tcp_peer);
        return Ok(refuse(StatusCode::BAD_REQUEST, "missing or invalid client ip from trusted proxy"));
    }
    let now_ms = now_unix_ms();
    let tarpit_status = if suffix_uri.is_none() { parse_tarpit_status(uri.query()) } else { StatusCode::FORBIDDEN };

    // Hot path: lock-free BanTable check first (zero SQLite writes, zero BLAKE3 when no session rules).
    match state.ban_table.check_ip_or_session_lazy(
        ctx.client_ip, use_session,
        || compute_http_fingerprint_lazy(ctx.effective_peer_trusted, ctx.tls_ja4.as_ref(), "", headers),
        || extract_all_credential_hashes(headers), now_ms,
    ) {
        BanVerdict::Drop => {
            count_decision(state, "block");
            materialize_session_actor(&mut ctx, use_session, headers);
            note_banned_check(state, &ctx, suffix_uri, uri, headers, other_uri);
            crate::behavior_hook::maybe_emit_check_banned(state, &ctx, suffix_uri, method, uri, headers, other_uri, now_ms, BehaviorReaction::Block, "banned_drop", 403);
            return Ok(block_response());
        }
        BanVerdict::Tarpit => {
            count_decision(state, "tarpit");
            materialize_session_actor(&mut ctx, use_session, headers);
            note_banned_check(state, &ctx, suffix_uri, uri, headers, other_uri);
            crate::behavior_hook::maybe_emit_check_banned(state, &ctx, suffix_uri, method, uri, headers, other_uri, now_ms, BehaviorReaction::Tarpit, "banned_tarpit", tarpit_status.as_u16());
            return Ok(tarpit_response(tarpit_status));
        }
        BanVerdict::Allow => {}
    }

    let raw_uri = select_check_raw_uri(suffix_uri, ctx.trusted_peer, uri, headers, other_uri);
    let (raw_path, query) = split_uri_path_query(&raw_uri);
    let check_method = select_check_method(ctx.trusted_peer, method, headers);
    ctx.method = audit_method(check_method);
    let request = AuditRequest::new(&ctx, raw_path);
    let (canonical, path_invalid) = match normalize_path_cow(raw_path) {
        Ok(canonical) => (canonical, false),
        Err(CanonicalError::NullByte) => {
            return Ok(refuse(StatusCode::BAD_REQUEST, "invalid path"));
        }
        Err(_) => (Cow::Borrowed("/"), true),
    };

    let allowlisted = policy.is_allowlisted(ctx.client_ip);
    let scan_resp = with_readable_pairs(headers, |pairs| {
        let engine = &snap.canary_engine;
        let canary_match = scan_request_pairs(state, &snap, &canonical, query, pairs).or_else(|| {
            path_invalid.then(|| engine.scan_raw_uri_segments(raw_path, query)).flatten()
        });
        if let Some(canary_match) = canary_match {
            materialize_session_actor(&mut ctx, use_session, headers);
            return Some(decision_from_canary(state, &ctx, ctx.actor_key.clone(), canary_match, tarpit_status, request, check_method, raw_path, query, headers, now_ms));
        }
        if policy.http.wp_users_decoy
            && !allowlisted
            && !policy.shadow_mode
            && crate::internal_api_bait::is_wp_users_enum_request(check_method, canonical.as_ref(), query, headers)
        {
            count_decision(state, "tarpit");
            crate::behavior_hook::maybe_emit(state, &ctx, BehaviorSurface::Check, check_method, raw_path, query, headers, now_ms, SinkSubmissionKind::None, BehaviorReaction::WpDecoy, "wp_users_decoy", false, None, Some(tarpit_status.as_u16()));
            return Some(tarpit_response(tarpit_status));
        }
        if policy.http.exploit_traps
            && !allowlisted
            && let Some((kind, from_user_agent)) = detect_exploit_in_pairs(&raw_uri, pairs).or_else(|| {
                (!path_invalid && raw_path.contains('#'))
                    .then(|| detect_exploit_in_pairs(canonical.as_ref(), pairs))
                    .flatten()
            })
        {
            if !from_user_agent { materialize_session_actor(&mut ctx, use_session, headers); }
            let enforce_actor = if from_user_agent { ActorKey::Ip(ctx.client_ip) } else { ctx.actor_key.clone() };
            let canary_match = exploit_trap_canary_match(state, kind);
            return Some(decision_from_canary(state, &ctx, enforce_actor, canary_match, tarpit_status, request, check_method, raw_path, query, headers, now_ms));
        }
        maybe_handle_check_waf_pairs(
            state, policy, &mut ctx, use_session, headers, check_method, raw_path, query, pairs, tarpit_status, counted, now_ms, allowlisted,
        )
    });
    if let Some(resp) = scan_resp {
        return Ok(resp);
    }

    if (path_invalid && has_dropped_segments(raw_path)) || (!allowlisted && is_uri_unread(policy, &raw_uri)) {
        return Ok(refuse(StatusCode::BAD_REQUEST, "invalid uri"));
    }
    if other_uri.is_some() {
        return Ok(allow_response());
    }
    if path_invalid {
        metrics::counter!("haldir_inline_fail_open_total").increment(1);
        warn!(reason = "invalid_path", "forward_auth check failed open after clean scan");
    }

    if state.sentinel.is_some() && !allowlisted && snap.policy.sentinel.enabled {
        materialize_session_actor(&mut ctx, use_session, headers);
        crate::sentinel_hook::maybe_emit_check(&snap, state.sentinel.as_ref(), &ctx, check_method, raw_path, query, headers, now_ms, allowlisted);
    }
    let attach_bait = policy.http.inject_web_canaries && !allowlisted;
    if !counted.behavior_logged() {
        let rx = if attach_bait { BehaviorReaction::AllowBait } else { BehaviorReaction::Allow };
        crate::behavior_hook::maybe_emit(state, &ctx, BehaviorSurface::Check, check_method, raw_path, query, headers, now_ms, SinkSubmissionKind::None, rx, "clean", attach_bait, None, Some(200));
    }
    count_decision(state, "allow");
    Ok(allow_response_with_bait(&state.node_secret, &snap, canonical.as_ref(), now_ms, attach_bait))
}

/// The visitor is banned already. A planted key that they use is written down, and nothing else.
fn note_banned_check(state: &HttpState, ctx: &RequestContext, suffix_uri: Option<&str>, uri: &Uri, headers: &HeaderMap, other_uri: Option<&HeaderValue>) {
    let raw_uri = select_check_raw_uri(suffix_uri, ctx.trusted_peer, uri, headers, other_uri);
    let (path, query) = split_uri_path_query(&raw_uri);
    note_banned_key(state, ctx, query, path, headers);
}

#[allow(clippy::too_many_arguments)]
fn decision_from_canary(
    state: &HttpState, ctx: &RequestContext, actor_key: ActorKey, canary_match: CanaryMatch,
    tarpit_status: StatusCode, request: AuditRequest<'_>, method: &str, path: &str,
    query: Option<&str>, headers: &HeaderMap, now_ms: u64,
) -> Response {
    let reason = if canary_match.source.is_empty() { canary_match.kind.as_str().to_owned() } else { canary_match.source.clone() };
    let effects = evaluate_and_apply(state, actor_key, Observation::CanaryTripped(canary_match.clone()), Some(canary_match), request);
    for effect in effects {
        match effect {
            CoreEffect::ServeTarpit => {
                count_decision(state, "tarpit");
                crate::behavior_hook::maybe_emit(state, ctx, BehaviorSurface::Check, method, path, query, headers, now_ms, SinkSubmissionKind::None, BehaviorReaction::Tarpit, reason, false, None, Some(tarpit_status.as_u16()));
                return tarpit_response(tarpit_status);
            }
            CoreEffect::DenyBlocked => {
                count_decision(state, "block");
                crate::behavior_hook::maybe_emit(state, ctx, BehaviorSurface::Check, method, path, query, headers, now_ms, SinkSubmissionKind::None, BehaviorReaction::Block, reason, false, None, Some(403));
                return block_response();
            }
            _ => {}
        }
    }
    crate::behavior_hook::maybe_emit(state, ctx, BehaviorSurface::Check, method, path, query, headers, now_ms, SinkSubmissionKind::None, BehaviorReaction::ShadowTrap, reason, false, None, Some(200));
    count_decision(state, "allow");
    allow_response()
}

fn allow_response_with_bait(
    node_secret: &[u8; 32], snap: &HttpConfigSnapshot, path: &str, now_ms: u64, attach_bait: bool,
) -> Response {
    if !attach_bait { return allow_response(); }
    let bait = mint_stealth_headers(node_secret, &snap.canary_engine, &snap.cached_web_bait, path, now_ms);
    let mut resp = Response::new(Body::empty());
    let headers = resp.headers_mut();
    headers.reserve(4);
    headers.insert(HEADER_DECISION_NAME, HeaderValue::from_static("allow"));
    if let Some(hv) = bait.link_header_value { headers.insert(LINK, hv); }
    if let Some(hv) = bait.request_id_header_value { headers.insert(HEADER_REQUEST_ID, hv); }
    resp
}

pub(crate) fn allow_response() -> Response {
    let mut resp = Response::new(Body::empty());
    resp.headers_mut().insert(HEADER_DECISION_NAME, HeaderValue::from_static("allow"));
    resp
}

pub(crate) fn block_response() -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::FORBIDDEN;
    resp.headers_mut().insert(HEADER_DECISION_NAME, HeaderValue::from_static("block"));
    resp
}

pub(crate) fn tarpit_response(status: StatusCode) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(HEADER_DECISION_NAME, HeaderValue::from_static("tarpit"));
    headers.insert(HEADER_ACTION_NAME, HeaderValue::from_static("tarpit"));
    resp
}
