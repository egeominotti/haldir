use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr};

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, Version};
use axum::response::Response;
use axum::routing::{MethodRouter, get, post};
use haldir_core::decoys::{Links, Page};
use haldir_core::{CanaryEngine, CoreEffect, ExploitTrapKind, Observation, RegisteredCanary, normalize_path_cow};
use haldir_enforce::BanVerdict;

use crate::audit_log::AuditRequest;
use crate::context::{extract_all_credential_hashes, resolve_request_context};
use crate::discovery_bait::{DiscoverySurface, build_synthetic_discovery_response};
use crate::header_text::scan_for_canary;
use crate::http_guards::{
    bad_request_close_response, drop_close_response, has_malicious_hop_by_hop_connection, refuse,
};
use crate::internal_api_bait::maybe_handle_wp_users_decoy;
use crate::mcp::{
    handle_legacy_messages, handle_legacy_sse, handle_mcp_delete, handle_mcp_get, handle_mcp_post,
};
use crate::note::{note_banned_request, note_decoy_read};
use crate::persist::{deterministic_canary_id, evaluate_and_apply, now_unix_ms};
use crate::recon_bait::mount_standalone_recon_routes;
use crate::state::{HttpState, PeerInfo, RequestContext};
use crate::stealth_bait::{attach_stealth_headers, mint_polymorphic_bait};
use crate::story::{Reader, page};
use crate::tarpit_sink::{
    read_sink_post_body, serve_tarpit_sink_or_maze, tarpit_sink_standalone_middleware,
};
use crate::trapped::{decoy_for_trapped, internal_api};
use crate::vlm_traps::check_route;
use crate::waf_bridge::{maybe_handle_exploit_trap, render_exploit_decoy_response};
use crate::zero_rule_waf::maybe_handle_standalone_waf;

/// Builds the standalone decoy HTTP/OpenAPI/MCP/VLM router (also used as tarpit target in `forward_auth` mode).
pub(crate) fn build_standalone_router(state: HttpState) -> Router {
    let router = Router::new()
        .route("/", get(handle_root))
        .route("/.env", secret_file_route())
        .route("/.git/config", secret_file_route())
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
        .route(&state.stage.check_path, check_route());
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
    let reader = Reader::of(&state, &ctx, &uri, &headers);
    let mut resp = page(&state, &snap, &reader, Page::Front, "/", &Links { comment: &bait.html_comment, ..Links::default() });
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

/// Files that nobody gives away. With `http.exploit_traps` off no trap has caught who asks for them, and they get them all the same.
fn secret_file_route() -> MethodRouter<HttpState> {
    get(
        move |State(state): State<HttpState>,
              peer_ext: Option<Extension<PeerInfo>>,
              method: Method,
              uri: Uri,
              headers: HeaderMap| async move {
            let ctx = match guard_or_ctx(&state, peer_ext, &method, &uri, &headers) {
                Ok(ctx) => ctx,
                Err(resp) => return resp,
            };
            if let Some(resp) = maybe_handle_exploit_trap(&state, &ctx, &uri, &headers) { return resp; }
            let reader = Reader::of(&state, &ctx, &uri, &headers);
            note_decoy_read(&state, &ctx, "secret_file", uri.path());
            render_exploit_decoy_response(&state, &state.snapshot(), ExploitTrapKind::SecretFileProbe, &reader, uri.path())
        },
    )
}

fn discovery_route(surface: DiscoverySurface) -> MethodRouter<HttpState> {
    get(
        move |State(state): State<HttpState>,
              peer_ext: Option<Extension<PeerInfo>>,
              method: Method,
              uri: Uri,
              headers: HeaderMap| async move {
            let ctx = match guard_or_ctx(&state, peer_ext, &method, &uri, &headers) {
                Ok(ctx) => ctx,
                Err(resp) => return resp,
            };
            let reader = Reader::of(&state, &ctx, &uri, &headers);
            build_synthetic_discovery_response(&state, &state.snapshot(), &reader, surface)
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

    if normalize_path_cow(uri.path()).is_err() { return refuse(StatusCode::BAD_REQUEST, "invalid path"); }

    if let Some(resp) = maybe_handle_wp_users_decoy(&state, &ctx, method.as_str(), &uri, &headers) {
        return resp;
    } else if let Some(resp) = maybe_handle_exploit_trap(&state, &ctx, &uri, &headers) {
        return resp;
    } else if let Some(resp) = maybe_handle_standalone_waf(
        &state, &ctx, method.as_str(), &uri, &headers, version == Version::HTTP_10,
    ) {
        return resp;
    }
    // Nothing here is real, so the addresses that a decoy speaks of answer everybody.
    if let Some(resp) = internal_api(&state, &ctx, &uri, &headers) { return resp; }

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
        BanVerdict::Drop => {
            note_banned_request(state, &ctx, uri, headers);
            Err(drop_close_response())
        }
        BanVerdict::Tarpit => {
            note_banned_request(state, &ctx, uri, headers);
            Err(decoy_for_trapped(state, &ctx, method.as_str(), uri, headers)
                .unwrap_or_else(|| serve_tarpit_sink_or_maze(state, &ctx, uri, headers, &[], false)))
        }
        BanVerdict::Allow => match answer_to_canary(state, &ctx, method, uri, headers) {
            Some(resp) => Err(resp),
            None => Ok(ctx),
        },
    }
}

/// Whoever brings a planted key or follows a trap link gets the answer for that, whatever the address.
fn answer_to_canary(state: &HttpState, ctx: &RequestContext, method: &Method, uri: &Uri, headers: &HeaderMap) -> Option<Response> {
    let path = normalize_path_cow(uri.path()).unwrap_or(Cow::Borrowed("/"));
    let found = scan_for_canary(&state.canary_engine(), &path, uri.query(), headers)?;
    let effects = evaluate_and_apply(state, ctx.actor_key.clone(), Observation::CanaryTripped(found.clone()), Some(found), AuditRequest::new(ctx, uri.path()));
    effects.into_iter().find_map(|effect| match effect {
        CoreEffect::DenyBlocked => Some(drop_close_response()),
        CoreEffect::ServeTarpit => Some(decoy_for_trapped(state, ctx, method.as_str(), uri, headers).unwrap_or_else(|| serve_tarpit_sink_or_maze(state, ctx, uri, headers, &[], false))),
        _ => None,
    })
}

fn resolve_peer(peer_ext: Option<Extension<PeerInfo>>) -> PeerInfo {
    peer_ext.map(|e| e.0).unwrap_or(PeerInfo {
        tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        proxy_v2_ip: None,
    })
}
