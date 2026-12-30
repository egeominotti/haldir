//! Files that scanners read to learn an API. They are made up where the app has none.

use axum::Router;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Method, Uri};
use axum::response::Response;
use axum::routing::{MethodRouter, get};
use haldir_core::CanaryEngine;
use haldir_core::decoys::{Links, Page};

use crate::http_guards::not_found;
use crate::internal_api_bait::{is_internal_api_decoy_path, mount_standalone_internal_api_routes};
use crate::note::note_decoy_read;
use crate::persist::{deterministic_canary_id, now_unix_ms};
use crate::standalone::guard_or_ctx;
use crate::state::{HttpConfigSnapshot, HttpState, PeerInfo, RequestContext};
use crate::story::{Reader, page, trap_link};

/// Common frontend SourceMap recon paths served as passive credentialed decoys on standalone
/// listeners or inline upstream `404` fallback (never overriding real upstream `200 OK` files).
pub(crate) const SOURCEMAP_PATHS: [&str; 3] = [
    "/_next/static/chunks/app.js.map",
    "/static/js/main.chunk.js.map",
    "/assets/app.js.map",
];

pub(crate) const MCP_STATEFUL_DOMAIN: &str = "mcp-stateful";
pub(crate) const AWS_CANARY_NAME: &str = "aws";

pub(crate) fn is_graphql_introspection_path(path: &str) -> bool {
    path == "/graphql"
}

/// What is made up at `path`, and its name in the metrics and the history.
fn recon_page(path: &str) -> Option<(&'static str, Page)> {
    match path {
        "/openapi.json" | "/swagger.json" => Some(("openapi", Page::OpenApi)),
        "/graphql" => Some(("graphql", Page::Graphql)),
        _ if SOURCEMAP_PATHS.contains(&path) => Some(("sourcemap", Page::SourceMap)),
        _ => None,
    }
}

pub(crate) fn is_recon_bait_path(path: &str) -> bool {
    recon_page(path).is_some() || is_internal_api_decoy_path(path)
}

/// Registers the AWS key of the MCP decoys when it is not already present (preserving SQLite revocations).
pub(crate) fn register_mcp_canaries(engine: &mut CanaryEngine, node_secret: &[u8; 32]) {
    let canary_id = deterministic_canary_id(node_secret, MCP_STATEFUL_DOMAIN, AWS_CANARY_NAME);
    if !engine.has_canary(canary_id) {
        let mut aws = engine.mint_aws_keypair(canary_id);
        aws.created_at_ms = now_unix_ms();
        engine.register_static(aws);
    }
}

/// A source map, an OpenAPI file or a GraphQL schema about the invented company, with the keys of the one who reads it.
pub(crate) fn render_recon_bait_response(
    state: &HttpState, snap: &HttpConfigSnapshot, ctx: &RequestContext, reader: &Reader, path: &str,
) -> Option<Response> {
    let (surface, what) = recon_page(path)?;
    let trap = trap_link(state, snap, surface);
    metrics::counter!("haldir_discovery_bait_served_total", "surface" => surface).increment(1);
    note_decoy_read(state, ctx, surface, path);
    Some(page(state, snap, reader, what, path, &Links { trap: &trap, ..Links::default() }))
}

/// Builds a standalone guarded route handler for a recon decoy path (`GET`, plus `POST` on `/graphql`).
fn handle_recon_bait_route(path: &'static str) -> MethodRouter<HttpState> {
    let handler = move |State(state): State<HttpState>,
                        peer_ext: Option<Extension<PeerInfo>>,
                        method: Method,
                        uri: Uri,
                        headers: HeaderMap| async move {
        let ctx = match guard_or_ctx(&state, peer_ext, &method, &uri, &headers) {
            Ok(ctx) => ctx,
            Err(resp) => return resp,
        };
        let reader = Reader::of(&state, &ctx, &uri, &headers);
        render_recon_bait_response(&state, &state.snapshot(), &ctx, &reader, path).unwrap_or_else(not_found)
    };
    if is_graphql_introspection_path(path) { get(handler).post(handler) } else { get(handler) }
}

/// Mounts all standalone SourceMap, OpenAPI/Swagger, GraphQL, and fake internal API bait routes.
pub(crate) fn mount_standalone_recon_routes(mut router: Router<HttpState>) -> Router<HttpState> {
    for path in SOURCEMAP_PATHS.into_iter().chain(["/openapi.json", "/swagger.json", "/graphql"]) {
        router = router.route(path, handle_recon_bait_route(path));
    }
    mount_standalone_internal_api_routes(router)
}
