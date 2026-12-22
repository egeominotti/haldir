use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, HttpBody as _};
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use haldir_core::{
    CanonicalError, CanonicalPath, CoreEffect, Observation, normalize_path, normalize_path_cow,
};
use haldir_enforce::BanVerdict;
use tracing::warn;

use crate::context::{
    extract_all_credential_hashes, resolve_fingerprint_hex, resolve_request_context,
    scan_headers_iter,
};
use crate::decisions::count_decision;
use crate::discovery_bait::finalize_inline_response;
use crate::http_guards::{
    bad_request_close_response, drop_close_response, has_malicious_hop_by_hop_connection,
    sanitize_bodyless_content_length, strip_hop_by_hop_headers, validate_upstream_base_path,
};
use crate::persist::{evaluate_and_apply, now_unix_ms};
use crate::proxy_headers::prepare_upstream_headers;
use crate::state::{HttpState, PeerInfo, RequestContext};
use crate::tarpit_stream::serve_tarpit_node;
use crate::vlm_traps::{handle_verify_get, handle_verify_post};

const UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(15);

enum InlineDecision {
    Forward,
    BadRequest(&'static str),
    Block,
    Tarpit { session_id: String, path: CanonicalPath, accept_json: bool },
}

/// Builds the fail-open streaming inline reverse-proxy router with bulkhead isolation.
pub(crate) fn build_inline_router(state: HttpState) -> Router {
    Router::new()
        .route("/_internal/verify", get(handle_verify_get).post(handle_verify_post))
        .fallback(handle_inline_proxy)
        .with_state(state)
}

async fn handle_inline_proxy(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    req: Request<Body>,
) -> Response {
    let peer = peer_ext.map(|e| e.0).unwrap_or(PeerInfo {
        tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        proxy_v2_ip: None,
    });
    let ctx = resolve_request_context(peer, req.method().as_str(), req.headers(), &state);
    let decision = match decide_inline(&state, &ctx, req.method(), req.uri(), req.headers()) {
        Ok(d) => d,
        Err(reason) => {
            metrics::counter!("haldir_inline_fail_open_total").increment(1);
            warn!(reason, path = %req.uri().path(), "inline decision failed open");
            InlineDecision::Forward
        }
    };

    match decision {
        InlineDecision::BadRequest(msg) => bad_request_close_response(msg),
        InlineDecision::Block => {
            count_decision("block");
            drop_close_response()
        }
        InlineDecision::Tarpit { session_id, path, accept_json } => {
            count_decision("tarpit");
            serve_tarpit_node(&state, &session_id, &path, accept_json)
        }
        InlineDecision::Forward => {
            let bait = crate::internal_api_bait::maybe_handle_wp_users_decoy(&state, &ctx, req.method().as_str(), req.uri(), req.headers())
                .or_else(|| crate::waf_bridge::maybe_handle_exploit_trap(&state, &ctx, req.uri(), req.headers()));
            if let Some(resp) = bait {
                count_decision("tarpit");
                return resp;
            }
            let req = match crate::zero_rule_waf::maybe_inspect_inline_request(&state, &ctx, req).await {
                Ok(req) => req,
                Err(resp) => return resp,
            };
            if state.policy().http.enable_websocket
                && crate::ws_proxy::is_websocket_upgrade(req.method(), req.headers())
            {
                count_decision("allow");
                crate::sentinel_hook::maybe_emit_inline(&state, &ctx, req.method(), req.uri(), req.headers());
                return crate::ws_proxy::handle_websocket_upgrade(&state, &ctx, req).await;
            }
            forward_upstream(&state, &ctx, req).await
        }
    }
}

fn decide_inline(
    state: &HttpState,
    ctx: &RequestContext,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<InlineDecision, &'static str> {
    if has_malicious_hop_by_hop_connection(headers) {
        return Ok(InlineDecision::BadRequest("invalid connection header"));
    }
    let now_ms = now_unix_ms();

    match state.ban_table.check_with_credentials_fn(
        &ctx.actor_key,
        || extract_all_credential_hashes(headers),
        now_ms,
    ) {
        BanVerdict::Drop => return Ok(InlineDecision::Block),
        BanVerdict::Tarpit => {
            let Ok(path) = normalize_path(uri.path()).or_else(|_| normalize_path("/")) else {
                return Ok(InlineDecision::Block);
            };
            return Ok(InlineDecision::Tarpit {
                session_id: resolve_fingerprint_hex(ctx, method.as_str(), headers),
                path,
                accept_json: accepts_json(headers),
            });
        }
        BanVerdict::Allow => {}
    }

    let (canonical, path_invalid) = match normalize_path_cow(uri.path()) {
        Ok(p) => (p, false),
        Err(CanonicalError::NullByte) => return Ok(InlineDecision::BadRequest("invalid path")),
        Err(_) => (Cow::Borrowed("/"), true),
    };
    let engine = state.canary_engine();
    let canary_match = engine
        .scan_http_headers_and_uri_iter(&canonical, uri.query(), scan_headers_iter(headers))
        .or_else(|| {
            path_invalid
                .then(|| engine.scan_raw_uri_segments(uri.path(), uri.query()))
                .flatten()
        });
    let Some(canary_match) = canary_match else {
        if path_invalid {
            return Err("invalid_path");
        }
        return Ok(InlineDecision::Forward);
    };

    let effects = evaluate_and_apply(
        state,
        ctx.actor_key.clone(),
        Observation::CanaryTripped(canary_match.clone()),
        Some(canary_match),
    );
    for effect in effects {
        match effect {
            CoreEffect::ServeTarpit => {
                let path = CanonicalPath::try_from(canonical.into_owned())
                    .or_else(|_| normalize_path("/"))
                    .map_err(|_| "invalid_path")?;
                return Ok(InlineDecision::Tarpit {
                    session_id: resolve_fingerprint_hex(ctx, method.as_str(), headers),
                    path,
                    accept_json: accepts_json(headers),
                });
            }
            CoreEffect::DenyBlocked => return Ok(InlineDecision::Block),
            _ => {}
        }
    }
    Ok(InlineDecision::Forward)
}

fn accepts_json(headers: &HeaderMap) -> bool {
    headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/json"))
}

async fn forward_upstream(
    state: &HttpState,
    ctx: &RequestContext,
    req: Request<Body>,
) -> Response {
    let Ok(permit) = state.inline_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_inline_shed_total").increment(1);
        return (StatusCode::SERVICE_UNAVAILABLE, "inline proxy busy").into_response();
    };
    match state.ban_table.check_with_credentials_fn(
        &ctx.actor_key,
        || extract_all_credential_hashes(req.headers()),
        now_unix_ms(),
    ) {
        BanVerdict::Drop => {
            drop(permit);
            count_decision("block");
            return drop_close_response();
        }
        BanVerdict::Tarpit => {
            drop(permit);
            count_decision("tarpit");
            let Ok(path) = normalize_path(req.uri().path()).or_else(|_| normalize_path("/")) else {
                return drop_close_response();
            };
            let session_id = resolve_fingerprint_hex(ctx, req.method().as_str(), req.headers());
            return serve_tarpit_node(state, &session_id, &path, accepts_json(req.headers()));
        }
        BanVerdict::Allow => count_decision("allow"),
    }
    let Some(base) = state.upstream_url.as_deref() else {
        return (StatusCode::BAD_GATEWAY, "upstream_url not configured").into_response();
    };

    let (mut parts, req_body) = req.into_parts();
    if let Err(resp) = sanitize_bodyless_content_length(&parts.method, &mut parts.headers) {
        return resp;
    }
    if matches!(parts.method, Method::GET | Method::HEAD) && !req_body.is_end_stream() {
        return bad_request_close_response("body not allowed on bodyless request");
    }
    let path_and_query = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
    let target = format!("{base}{path_and_query}");
    let Ok(url) = reqwest::Url::parse(&target) else {
        warn!(target, "upstream request failed");
        return (StatusCode::BAD_GATEWAY, "upstream unavailable").into_response();
    };
    if let Err(resp) = validate_upstream_base_path(
        &state.upstream_base_path,
        path_and_query,
        parts.uri.path(),
        url.path(),
    ) {
        return resp;
    }

    let client_ip = ctx.client_ip;
    let (inject_any_canaries, inspect_response_dlp, allowlisted) = {
        let policy = state.policy();
        (
            policy.http.inject_web_canaries || policy.http.inject_json_canaries,
            policy.waf.response_dlp_enabled,
            policy.is_allowlisted(client_ip),
        )
    };
    let sentinel_frame = crate::sentinel_hook::build_inline_frame(state, ctx, &parts.method, &parts.uri, &parts.headers);
    prepare_upstream_headers(
        &mut parts.headers,
        &parts.method,
        parts.uri.path(),
        client_ip,
        ctx.effective_peer_trusted,
        inject_any_canaries,
        inspect_response_dlp,
        allowlisted,
    );

    let mut upstream_req = reqwest::Request::new(parts.method.clone(), url);
    *upstream_req.headers_mut() = parts.headers;
    if !matches!(parts.method, Method::GET | Method::HEAD) {
        *upstream_req.body_mut() = Some(reqwest::Body::wrap_stream(req_body.into_data_stream()));
    }

    let mut upstream_resp = match tokio::time::timeout(
        UPSTREAM_HEADER_TIMEOUT,
        state.http_client.execute(upstream_req),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => {
            warn!(error = %err, target, "upstream request failed");
            return (StatusCode::BAD_GATEWAY, "upstream unavailable").into_response();
        }
        Err(_) => {
            warn!(target, "upstream response headers timed out");
            return (StatusCode::GATEWAY_TIMEOUT, "upstream timeout").into_response();
        }
    };

    crate::sentinel_hook::emit_inline_frame(state, sentinel_frame, Some(upstream_resp.status().as_u16()));
    let mut out_headers = std::mem::take(upstream_resp.headers_mut());
    strip_hop_by_hop_headers(&mut out_headers);

    finalize_inline_response(
        state,
        ctx,
        &parts.method,
        parts.uri.path(),
        upstream_resp,
        out_headers,
        permit,
    )
    .await
}
