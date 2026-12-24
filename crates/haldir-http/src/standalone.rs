use std::net::{IpAddr, Ipv4Addr};

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, Version};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get, post};
use haldir_core::{
    CanaryEngine, Observation, PassiveOnlySanitizer, RegisteredCanary, TarpitSinkMode,
    normalize_path,
};
use haldir_enforce::BanVerdict;

use crate::audit_log::AuditRequest;
use crate::context::{extract_all_credential_hashes, resolve_request_context, scan_headers_iter};
use crate::discovery_bait::{DiscoverySurface, build_synthetic_discovery_response};
use crate::http_guards::{
    bad_request_close_response, drop_close_response, has_malicious_hop_by_hop_connection,
};
use crate::internal_api_bait::maybe_handle_wp_users_decoy;
use crate::mcp::{
    handle_legacy_messages, handle_legacy_sse, handle_mcp_delete, handle_mcp_get, handle_mcp_post,
};
use crate::persist::{deterministic_canary_id, evaluate_and_apply, now_unix_ms};
use crate::recon_bait::mount_standalone_recon_routes;
use crate::state::{HttpState, PeerInfo, RequestContext};
use crate::stealth_bait::{attach_stealth_headers, mint_polymorphic_bait};
use crate::tarpit_sink::{
    read_sink_post_body, serve_tarpit_sink_or_maze, tarpit_sink_standalone_middleware,
};
use crate::vlm_traps::{handle_verify_get, handle_verify_post};
use crate::waf_bridge::{
    detect_exploit_in_headers, maybe_handle_exploit_trap, render_exploit_decoy_response,
};
use crate::zero_rule_waf::maybe_handle_standalone_waf;

/// Builds the standalone decoy HTTP/OpenAPI/MCP/VLM router (also used as tarpit target in `forward_auth` mode).
pub(crate) fn build_standalone_router(state: HttpState) -> Router {
    let router = Router::new()
        .route("/", get(handle_root))
        .route("/.env", get(handle_fake_env))
        .route("/.git/config", get(handle_fake_git_config))
        .route("/robots.txt", discovery_route(DiscoverySurface::RobotsTxt))
        .route("/sitemap.xml", discovery_route(DiscoverySurface::SitemapXml))
        .route("/.well-known/agent.json", discovery_route(DiscoverySurface::AgentCard))
        .route("/llms.txt", discovery_route(DiscoverySurface::LlmsTxt))
        .route(
            "/mcp",
            post(handle_mcp_post)
                .get(handle_mcp_get)
                .delete(handle_mcp_delete),
        )
        .route("/sse", get(handle_legacy_sse))
        .route("/messages", post(handle_legacy_messages))
        .route("/_internal/verify", get(handle_verify_get).post(handle_verify_post));
    mount_standalone_recon_routes(router)
        .fallback(handle_standalone_fallback)
        .layer(axum::middleware::from_fn_with_state(state.clone(), tarpit_sink_standalone_middleware))
        .with_state(state)
}

async fn handle_root(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    method: Method,
    version: Version,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let ctx = match guard_or_ctx(&state, peer_ext, &method, &uri, &headers) {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(resp) = maybe_handle_exploit_trap(&state, &ctx, &uri, &headers) {
        return resp;
    }
    if let Some(resp) = maybe_handle_standalone_waf(
        &state, &ctx, method.as_str(), &uri, &headers, version == Version::HTTP_10,
    ) {
        return resp;
    }

    let snap = state.snapshot();
    let bait = mint_polymorphic_bait(
        &state.node_secret, &snap.canary_engine, &snap.policy.http, "/", now_unix_ms(),
    );
    let raw = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>Internal Platform Portal</title></head>\
<body>{}<h1>Platform Operations Console</h1>\
<p>Service status: operational. API schema available at <a href=\"/openapi.json\">/openapi.json</a>.</p>\
<p>Perceptual verification: <a href=\"/_internal/verify\">/_internal/verify</a>.</p></body></html>",
        bait.html_comment
    );
    let mut resp = safe_response_with_origin(
        StatusCode::OK, "text/html; charset=utf-8", raw, &snap.policy.http.allowed_origin,
    );
    attach_stealth_headers(
        resp.headers_mut(), bait.link_header_value.as_ref(), bait.request_id_header_value.as_ref(),
    );
    resp
}

pub(crate) const STANDALONE_ENV_DOMAIN: &str = "standalone-env";
pub(crate) const STANDALONE_ENV_NAME: &str = "aws";

/// Derives and registers the deterministic standalone `/.env` AWS decoy keypair in `engine`
/// only when not already registered (preserving prior revocations loaded from SQLite).
pub fn register_standalone_env_canary(
    engine: &mut CanaryEngine,
    node_secret: &[u8; 32],
) -> RegisteredCanary {
    let canary_id = deterministic_canary_id(node_secret, STANDALONE_ENV_DOMAIN, STANDALONE_ENV_NAME);
    let mut aws = engine.mint_aws_keypair(canary_id);
    aws.created_at_ms = now_unix_ms();
    if !engine.has_canary(canary_id) {
        engine.register_static(aws.clone());
    }
    aws
}

async fn handle_fake_env(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard_or_ctx(&state, peer_ext, &method, &uri, &headers) {
        return resp;
    }
    let snap = state.snapshot();
    let canary_id =
        deterministic_canary_id(&state.node_secret, STANDALONE_ENV_DOMAIN, STANDALONE_ENV_NAME);
    let aws = snap.canary_engine.mint_aws_keypair(canary_id);
    let secret = aws.secret.as_deref().unwrap_or("synthetic-placeholder-secret");
    let raw = format!(
        "APP_ENV=staging\nAPP_REGION=us-east-1\nAWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={secret}\n",
        aws.token
    );
    safe_response_with_origin(
        StatusCode::OK,
        "text/plain; charset=utf-8",
        raw,
        &snap.policy.http.allowed_origin,
    )
}

async fn handle_fake_git_config(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard_or_ctx(&state, peer_ext, &method, &uri, &headers) {
        return resp;
    }
    let raw = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n".to_owned();
    safe_response(StatusCode::OK, "text/plain; charset=utf-8", raw, &state)
}

fn discovery_route(surface: DiscoverySurface) -> MethodRouter<HttpState> {
    get(
        move |State(state): State<HttpState>,
              peer_ext: Option<Extension<PeerInfo>>,
              method: Method,
              uri: Uri,
              headers: HeaderMap| async move {
            if let Err(resp) = guard_or_ctx(&state, peer_ext, &method, &uri, &headers) {
                return resp;
            }
            build_synthetic_discovery_response(&state, surface)
        },
    )
}

async fn handle_standalone_fallback(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    method: Method,
    version: Version,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let ctx = match guard_or_ctx(&state, peer_ext, &method, &uri, &headers) {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    let canonical = match normalize_path(uri.path()) {
        Ok(p) => p,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid path").into_response(),
    };

    if let Some(canary_match) = state.canary_engine().scan_http_headers_and_uri_iter(
        canonical.as_str(), uri.query(), scan_headers_iter(&headers),
    ) {
        evaluate_and_apply(&state, ctx.actor_key.clone(), Observation::CanaryTripped(canary_match.clone()), Some(canary_match), AuditRequest::new(&ctx, uri.path()));
    } else if let Some(resp) = maybe_handle_wp_users_decoy(&state, &ctx, method.as_str(), &uri, &headers) {
        return resp;
    } else if let Some(resp) = maybe_handle_exploit_trap(&state, &ctx, &uri, &headers) {
        return resp;
    } else if let Some(resp) = maybe_handle_standalone_waf(
        &state, &ctx, method.as_str(), &uri, &headers, version == Version::HTTP_10,
    ) {
        return resp;
    }

    let body_bytes = match read_sink_post_body(&state, &method, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    serve_tarpit_sink_or_maze(&state, &ctx, &uri, &headers, &body_bytes, false)
}

pub(crate) fn guard_or_ctx(
    state: &HttpState,
    peer_ext: Option<Extension<PeerInfo>>,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<RequestContext, Response> {
    if has_malicious_hop_by_hop_connection(headers) {
        return Err(bad_request_close_response("invalid connection header"));
    }
    let ctx = resolve_request_context(resolve_peer(peer_ext), method.as_str(), headers, state);
    match state.ban_table.check_with_credentials_fn(
        &ctx.actor_key,
        || extract_all_credential_hashes(headers),
        now_unix_ms(),
    ) {
        BanVerdict::Drop => Err(drop_close_response()),
        BanVerdict::Tarpit => {
            if let Some(resp) = maybe_handle_wp_users_decoy(state, &ctx, method.as_str(), uri, headers) {
                return Err(resp);
            }
            if let Some(resp) = maybe_render_tarpitted_exploit_decoy(state, &ctx, uri, headers) {
                return Err(resp);
            }
            Err(serve_tarpit_sink_or_maze(state, &ctx, uri, headers, &[], false))
        }
        BanVerdict::Allow => Ok(ctx),
    }
}

fn resolve_peer(peer_ext: Option<Extension<PeerInfo>>) -> PeerInfo {
    peer_ext.map(|e| e.0).unwrap_or(PeerInfo {
        tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        proxy_v2_ip: None,
    })
}

pub(crate) fn maybe_render_tarpitted_exploit_decoy(
    state: &HttpState,
    ctx: &RequestContext,
    uri: &Uri,
    headers: &HeaderMap,
) -> Option<Response> {
    let policy = state.policy();
    // `/.env` has its own standalone route: contained actors get the maze there, not a decoy.
    if !policy.http.exploit_traps || policy.is_allowlisted(ctx.client_ip) || uri.path() == "/.env" {
        return None;
    }
    let raw_uri = uri.path_and_query().map_or_else(|| uri.path(), |pq| pq.as_str());
    let (kind, _) = detect_exploit_in_headers(raw_uri, headers)?;
    if policy.http.tarpit_sink != TarpitSinkMode::Off {
        let norm = normalize_path(uri.path()).ok();
        let lower = norm.as_ref().map_or(uri.path(), |p| p.as_str()).to_ascii_lowercase();
        if lower.ends_with("/readme.txt") || lower.ends_with("/changelog.txt") {
            return None;
        }
    }
    Some(render_exploit_decoy_response(state, kind, uri.path()))
}

fn safe_response(status: StatusCode, content_type: &'static str, raw: String, state: &HttpState) -> Response {
    safe_response_with_origin(status, content_type, raw, &state.policy().http.allowed_origin)
}

fn safe_response_with_origin(
    status: StatusCode,
    content_type: &'static str,
    raw: String,
    allowed_origin: &str,
) -> Response {
    let body = PassiveOnlySanitizer::sanitize(&raw, allowed_origin)
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_else(|_| "ok".to_owned());
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static(content_type))],
        body,
    )
        .into_response()
}
