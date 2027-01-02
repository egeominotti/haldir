use std::borrow::Cow;
use std::error::Error as _;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, HttpBody as _};
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::Response;
use haldir_core::{CanonicalError, CoreEffect, Observation, audit_safe_path, normalize_path_cow};
use haldir_enforce::BanVerdict;
use tracing::warn;

use crate::audit_log::AuditRequest;
use crate::context::{extract_all_credential_hashes, resolve_request_context};
use crate::decisions::{count_decision, permit_for};
use crate::discovery_bait::finalize_inline_response;
use crate::header_text::scan_request;
use crate::http_guards::{
    bad_request_close_response, drop_close_response, has_malicious_hop_by_hop_connection,
    refuse, sanitize_bodyless_content_length, strip_hop_by_hop_headers,
};
use crate::invented::Site;
use crate::note::note_banned_request;
use crate::persist::{evaluate_and_apply, now_unix_ms};
use crate::proxy_headers::{ReceivedOverTls, VisitedSite, prepare_upstream_headers, visited_host};
use crate::request_upload::is_empty;
use crate::state::{HttpState, PeerInfo, RequestContext};
use crate::story::Reader;
use crate::tarpit_sink::serve_tarpit_sink_from_inline;
use crate::trapped::decoy_for_trapped;
use crate::upload_progress::UploadProgress;
use crate::vlm_traps::check_route;

enum InlineDecision {
    Forward,
    BadRequest(&'static str),
    Block,
    Tarpit { read_body: bool },
}

/// Builds the fail-open streaming inline reverse-proxy router with bulkhead isolation.
pub(crate) fn build_inline_router(state: HttpState) -> Router {
    // The answers of the visual check do not come from the app either, and need its headers as well.
    let check = check_route().layer(axum::middleware::from_fn_with_state(state.clone(), |State(state): State<HttpState>, req: Request<Body>, next: Next| async move {
        let site = Site::of(&state, &req);
        state.stage.sites.pass(site, next.run(req).await, now_unix_ms())
    }));
    Router::new()
        .route(&state.stage.check_path, check)
        .fallback(handle_inline_proxy)
        .with_state(state)
}

async fn handle_inline_proxy(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    req: Request<Body>,
) -> Response {
    let site = Site::of(&state, &req);
    state.stage.sites.pass(site, answer_inline(&state, peer_ext, req).await, now_unix_ms())
}

async fn answer_inline(state: &HttpState, peer_ext: Option<Extension<PeerInfo>>, req: Request<Body>) -> Response {
    if let Some(resp) = state.acme_challenges.maybe_serve_path(req.uri().path()) { return resp; }
    let peer = peer_ext.map(|e| e.0).unwrap_or(PeerInfo::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), None));
    let ctx = resolve_request_context(peer, req.method().as_str(), req.headers(), state);
    let decision = match decide_inline(state, &ctx, req.uri(), req.headers()) {
        Ok(d) => d,
        Err(reason) => {
            metrics::counter!("haldir_inline_fail_open_total").increment(1);
            warn!(reason, path = %audit_safe_path(req.uri().path()), "inline decision failed open");
            InlineDecision::Forward
        }
    };

    match decision {
        InlineDecision::BadRequest(msg) => bad_request_close_response(msg),
        InlineDecision::Block => {
            count_decision(state, "block");
            note_banned_request(state, &ctx, req.uri(), req.headers());
            crate::behavior_hook::maybe_emit(
                state, &ctx, haldir_core::BehaviorSurface::Inline, req.method().as_str(),
                req.uri().path(), req.uri().query(), req.headers(), now_unix_ms(),
                haldir_core::SinkSubmissionKind::None, haldir_core::BehaviorReaction::Block,
                "banned_drop", false, None, Some(403),
            );
            drop_close_response()
        }
        InlineDecision::Tarpit { read_body } => {
            count_decision(state, "tarpit");
            // What led here just now is in the history already.
            if read_body { note_banned_request(state, &ctx, req.uri(), req.headers()); }
            if let Some(decoy) = decoy_for_trapped(state, &ctx, req.method().as_str(), req.uri(), req.headers()) { return decoy; }
            serve_tarpit_sink_from_inline(state, &ctx, req, read_body).await
        }
        InlineDecision::Forward => {
            if let Some(route) = crate::beacon::match_beacon_route(state, req.uri().path()) {
                let (parts, body) = req.into_parts();
                return crate::beacon::handle_beacon_request(state, &ctx, route, &parts.method, &parts.uri, &parts.headers, body, haldir_core::BehaviorSurface::Inline).await;
            }
            let bait = crate::internal_api_bait::maybe_handle_wp_users_decoy(state, &ctx, req.method().as_str(), req.uri(), req.headers())
                .or_else(|| crate::waf_bridge::maybe_handle_exploit_trap(state, &ctx, req.uri(), req.headers()));
            if let Some(resp) = bait {
                count_decision(state, "tarpit");
                return resp;
            }
            let req = match crate::zero_rule_waf::maybe_inspect_inline_request(state, &ctx, req).await {
                Ok(req) => req,
                Err(resp) => return resp,
            };
            if state.policy().http.enable_websocket
                && crate::ws_proxy::is_websocket_upgrade(req.version(), req.method(), req.headers())
            {
                crate::sentinel_hook::maybe_emit_inline(state, &ctx, req.method(), req.uri(), req.headers());
                return crate::ws_proxy::handle_websocket_upgrade(state, &ctx, req).await;
            }
            forward_upstream(state, &ctx, req).await
        }
    }
}

fn decide_inline(
    state: &HttpState,
    ctx: &RequestContext,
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
        BanVerdict::Tarpit => return Ok(InlineDecision::Tarpit { read_body: true }),
        BanVerdict::Allow => {}
    }

    let (canonical, path_invalid) = match normalize_path_cow(uri.path()) {
        Ok(p) => (p, false),
        Err(CanonicalError::NullByte) => return Ok(InlineDecision::BadRequest("invalid path")),
        Err(_) => (Cow::Borrowed("/"), true),
    };
    let snap = state.snapshot();
    let canary_match = scan_request(state, &snap, &canonical, uri.query(), headers).or_else(|| {
        path_invalid
            .then(|| snap.canary_engine.scan_raw_uri_segments(uri.path(), uri.query()))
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
        AuditRequest::new(ctx, uri.path()),
    );
    for effect in effects {
        match effect {
            CoreEffect::ServeTarpit => return Ok(InlineDecision::Tarpit { read_body: false }),
            CoreEffect::DenyBlocked => return Ok(InlineDecision::Block),
            _ => {}
        }
    }
    Ok(InlineDecision::Forward)
}

async fn forward_upstream(
    state: &HttpState,
    ctx: &RequestContext,
    req: Request<Body>,
) -> Response {
    let (req, mut permit) = match permit_for(state, ctx, req).await {
        Ok(permitted) => permitted,
        Err(answer) => return answer,
    };
    let (mut parts, mut req_body) = req.into_parts();
    let req_host = visited_host(&parts.uri, &parts.headers);
    let Some(selected) = crate::proxy_pool::select_inline_upstream(
        &state.route_table,
        state.upstream_url.as_deref(),
        &state.upstream_base_path,
        req_host.as_ref().and_then(|hv| hv.to_str().ok()),
    ) else {
        return refuse(StatusCode::BAD_GATEWAY, "no matching upstream route configured");
    };
    let accepts_gzip = crate::compress::client_accepts_gzip(&parts.headers);
    let empty = req_body.is_end_stream();
    if let Err(resp) = sanitize_bodyless_content_length(&parts.method, empty, &mut parts.headers) {
        return resp;
    }
    if matches!(parts.method, Method::GET | Method::HEAD) && !empty {
        permit.place.wait_for_client();
        match permit.unless_reclaimed(is_empty(&mut req_body, state.body_read_timeout)).await {
            Ok(true) => permit.place.client_is_done(),
            Ok(false) => return bad_request_close_response("body not allowed on bodyless request"),
            Err(busy) => return busy,
        }
    }
    let uri = match state.upstream.build_request_uri(&selected.base_url, &selected.base_path, &parts.uri) {
        Ok(uri) => uri,
        Err(resp) => return resp,
    };

    let client_ip = ctx.client_ip;
    let (inject_any_canaries, inspect_response_dlp, allowlisted, preserve_host, compress_resp, upstream_header_timeout) = {
        let policy = state.policy();
        (
            policy.http.inject_web_canaries || policy.http.inject_json_canaries,
            policy.waf.response_dlp_enabled,
            policy.is_allowlisted(client_ip),
            selected.preserve_host_override.unwrap_or(policy.http.preserve_host),
            policy.http.proxy.compress_responses,
            Duration::from_secs(policy.http.upstream_header_timeout_secs),
        )
    };
    let site = VisitedSite {
        host: req_host,
        https: parts.extensions.get::<ReceivedOverTls>().is_some(),
        preserve_host,
    };
    let inbound_sink_headers = crate::tarpit_sink::capture_inbound_sink_headers(state, ctx, &parts.uri, &parts.headers);
    let reader = Reader::of(state, ctx, &parts.uri, &parts.headers);
    let wants_page = crate::page_bait::may_want_page(&parts.method, &parts.headers);
    let sentinel_frame = crate::sentinel_hook::build_inline_frame(state, ctx, &parts.method, &parts.uri, &parts.headers);
    let behavior_event = parts.extensions.get::<crate::zero_rule_waf::WafBehaviorLogged>().is_none()
        .then(|| crate::behavior_hook::build_inline_allow_event(
            state, ctx, &parts.method, &parts.uri, &parts.headers, inject_any_canaries && !allowlisted,
        )).flatten();
    prepare_upstream_headers(
        &mut parts.headers, &parts.method, parts.uri.path(), client_ip, ctx.effective_peer_trusted,
        inject_any_canaries, inspect_response_dlp, allowlisted, site,
    );

    let mut upstream_req = Request::new(Body::empty());
    *upstream_req.method_mut() = parts.method.clone();
    *upstream_req.uri_mut() = uri;
    *upstream_req.headers_mut() = parts.headers;
    let upload = UploadProgress::default();
    if !empty && !matches!(parts.method, Method::GET | Method::HEAD) {
        *upstream_req.body_mut() = upload.track(permit.bind_upload(req_body));
    }

    let app = state.upstream.clone();
    let sent = async move { upload.timeout(upstream_header_timeout, app.send(upstream_req)).await };
    let answered = match permit.at_the_app(sent).await {
        Ok(answered) => answered,
        Err(busy) => return busy,
    };
    let mut upstream_resp = match answered {
        Ok(Ok(resp)) => { selected.record_success(); resp }
        Ok(Err(err)) => {
            selected.record_failure();
            permit.give_up();
            warn!(error = %err, cause = err.source().map(tracing::field::display), path = %audit_safe_path(parts.uri.path()), "upstream request failed");
            return refuse(StatusCode::BAD_GATEWAY, "upstream unavailable");
        }
        Err(_) => {
            selected.record_failure();
            permit.give_up();
            warn!(path = %audit_safe_path(parts.uri.path()), "upstream response headers timed out");
            return refuse(StatusCode::GATEWAY_TIMEOUT, "upstream timeout");
        }
    };

    crate::sentinel_hook::emit_inline_frame(state, sentinel_frame, Some(upstream_resp.status().as_u16()));
    crate::behavior_hook::emit_inline_allow_event(state, behavior_event, upstream_resp.status().as_u16());
    let mut out_headers = std::mem::take(upstream_resp.headers_mut());
    strip_hop_by_hop_headers(&mut out_headers);

    let resp = finalize_inline_response(
        state, ctx, &reader, &parts.method, parts.uri.path(), &inbound_sink_headers,
        wants_page, upstream_resp, out_headers, permit,
    ).await;
    crate::compress::maybe_compress_response(compress_resp, &parts.method, accepts_gzip, resp).await
}
