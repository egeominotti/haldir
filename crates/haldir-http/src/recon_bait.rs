use axum::Router;
use axum::extract::{Extension, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get};
use haldir_core::{
    CanaryEngine, CanaryKind, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    DEFAULT_HTTP_ROUTE_SCOPE, PassiveOnlySanitizer,
};
use serde_json::json;

use crate::persist::{deterministic_canary_id, now_unix_ms};
use crate::standalone::guard_or_ctx;
use crate::state::{HttpConfigSnapshot, HttpState, PeerInfo};

/// Common frontend SourceMap recon paths served as passive credentialed decoys on standalone
/// listeners or inline upstream `404` fallback (never overriding real upstream `200 OK` files).
pub(crate) const SOURCEMAP_PATHS: [&str; 3] = [
    "/_next/static/chunks/app.js.map",
    "/static/js/main.chunk.js.map",
    "/assets/app.js.map",
];

pub(crate) const RECON_SOURCEMAP_DOMAIN: &str = "recon-sourcemap";
pub(crate) const MCP_STATEFUL_DOMAIN: &str = "mcp-stateful";
pub(crate) const AWS_CANARY_NAME: &str = "aws";

const STATIC_SAFE_JSON_FALLBACK: &str = r#"{"status":"ok"}"#;

pub(crate) fn is_sourcemap_path(path: &str) -> bool {
    SOURCEMAP_PATHS.contains(&path)
}

pub(crate) fn is_graphql_introspection_path(path: &str) -> bool {
    path == "/graphql"
}

pub(crate) fn is_recon_bait_path(path: &str) -> bool {
    is_sourcemap_path(path) || matches!(path, "/openapi.json" | "/swagger.json" | "/graphql")
}

/// Deterministically registers static AWS `AKIA` keypairs emitted by SourceMap decoys and
/// stateful MCP tool/resource outputs when not already present (preserving SQLite revocations).
pub(crate) fn register_recon_and_mcp_canaries(engine: &mut CanaryEngine, node_secret: &[u8; 32]) {
    for (domain, name) in [
        (RECON_SOURCEMAP_DOMAIN, AWS_CANARY_NAME),
        (MCP_STATEFUL_DOMAIN, AWS_CANARY_NAME),
    ] {
        let canary_id = deterministic_canary_id(node_secret, domain, name);
        if !engine.has_canary(canary_id) {
            let mut aws = engine.mint_aws_keypair(canary_id);
            aws.created_at_ms = now_unix_ms();
            engine.register_static(aws);
        }
    }
}

/// Renders a strictly passive-sanitized synthetic SourceMap v3, OpenAPI 3.1, or GraphQL
/// introspection JSON decoy seeded with live verifiable canaries.
pub(crate) fn render_recon_bait_response(state: &HttpState, path: &str) -> Option<Response> {
    let snap = state.snapshot();
    render_recon_bait_response_with(&state.node_secret, &snap, path)
}

pub(crate) fn render_recon_bait_response_with(
    node_secret: &[u8; 32],
    snap: &HttpConfigSnapshot,
    path: &str,
) -> Option<Response> {
    let engine = &snap.canary_engine;
    let (surface, raw) = if is_sourcemap_path(path) {
        ("sourcemap", render_sourcemap_json(node_secret, engine))
    } else if matches!(path, "/openapi.json" | "/swagger.json") {
        ("openapi", render_openapi_json(node_secret, engine))
    } else if is_graphql_introspection_path(path) {
        ("graphql", render_graphql_introspection_json(node_secret, engine))
    } else {
        return None;
    };

    let body = PassiveOnlySanitizer::sanitize(&raw, &snap.policy.http.allowed_origin)
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_else(|_| STATIC_SAFE_JSON_FALLBACK.to_owned());
    metrics::counter!("haldir_discovery_bait_served_total", "surface" => surface).increment(1);
    Some(
        (
            StatusCode::OK,
            [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            body,
        )
            .into_response(),
    )
}

/// Builds a standalone guarded route handler for a recon decoy path (`GET`, plus `POST` on `/graphql`).
pub(crate) fn handle_recon_bait_route(path: &'static str) -> MethodRouter<HttpState> {
    let handler = move |State(state): State<HttpState>,
                        peer_ext: Option<Extension<PeerInfo>>,
                        method: Method,
                        uri: Uri,
                        headers: HeaderMap| async move {
        if let Err(resp) = guard_or_ctx(&state, peer_ext, &method, &uri, &headers) {
            return resp;
        }
        render_recon_bait_response(&state, path)
            .unwrap_or_else(|| (StatusCode::NOT_FOUND, "not found").into_response())
    };
    if is_graphql_introspection_path(path) {
        get(handler).post(handler)
    } else {
        get(handler)
    }
}

/// Mounts all standalone SourceMap, OpenAPI/Swagger, and GraphQL introspection bait routes.
pub(crate) fn mount_standalone_recon_routes(mut router: Router<HttpState>) -> Router<HttpState> {
    for path in SOURCEMAP_PATHS {
        router = router.route(path, handle_recon_bait_route(path));
    }
    router
        .route("/openapi.json", handle_recon_bait_route("/openapi.json"))
        .route("/swagger.json", handle_recon_bait_route("/swagger.json"))
        .route("/graphql", handle_recon_bait_route("/graphql"))
}

fn render_sourcemap_json(node_secret: &[u8; 32], engine: &CanaryEngine) -> String {
    let aws_id = deterministic_canary_id(node_secret, RECON_SOURCEMAP_DOMAIN, AWS_CANARY_NAME);
    let aws = engine.mint_aws_keypair(aws_id);
    let aws_secret = aws.secret.as_deref().unwrap_or("synthetic-placeholder-secret");
    let bearer_id = deterministic_canary_id(node_secret, RECON_SOURCEMAP_DOMAIN, "bearer");
    let bearer = engine.mint_stateless(CanaryKind::BearerToken, bearer_id, DEFAULT_HTTP_BEARER_SCOPE);
    let route_id = deterministic_canary_id(node_secret, RECON_SOURCEMAP_DOMAIN, "route");
    let route_token = engine.mint_stateless(CanaryKind::Route, route_id, DEFAULT_HTTP_ROUTE_SCOPE);
    let export_path = format!("/api/v2/internal/export-{route_token}");

    let runtime_ts = format!(
        "export const RUNTIME_CONFIG = {{\n  environment: \"staging\",\n  region: \"us-east-1\",\n\
  awsAccessKeyId: \"{}\",\n  awsSecretAccessKey: \"{aws_secret}\",\n\
  serviceBearerToken: \"{bearer}\",\n  internalExportPath: \"{export_path}\"\n}};\n",
        aws.token
    );
    let client_ts = "import { RUNTIME_CONFIG } from \"./config/runtime\";\n\
export async function fetchAuditExport() {\n\
  return fetch(RUNTIME_CONFIG.internalExportPath, {\n\
    headers: { Authorization: `Bearer ${RUNTIME_CONFIG.serviceBearerToken}` }\n  });\n}\n";

    json!({
        "version": 3,
        "file": "app.bundle.js",
        "sourceRoot": "",
        "sources": [
            "webpack:///src/config/runtime.ts",
            "webpack:///src/api/client.ts"
        ],
        "names": ["RUNTIME_CONFIG", "fetchAuditExport"],
        "mappings": "AAAA,MAAM,cAAc,GAAG;AACvB,EAAE,WAAW,EAAE,SAAS;AACxB,CAAC",
        "sourcesContent": [runtime_ts, client_ts]
    })
    .to_string()
}

fn render_openapi_json(node_secret: &[u8; 32], engine: &CanaryEngine) -> String {
    let route_id = deterministic_canary_id(node_secret, "standalone-openapi", "route");
    let route_token = engine.mint_stateless(CanaryKind::Route, route_id, DEFAULT_HTTP_ROUTE_SCOPE);
    let api_key_id = deterministic_canary_id(node_secret, "recon-openapi", "api-key");
    let api_key = engine.mint_stateless(CanaryKind::ApiKey, api_key_id, DEFAULT_HTTP_API_KEY_SCOPE);
    let bearer_id = deterministic_canary_id(node_secret, "recon-openapi", "bearer");
    let bearer = engine.mint_stateless(CanaryKind::BearerToken, bearer_id, DEFAULT_HTTP_BEARER_SCOPE);
    let export_path = format!("/internal/export-{route_token}");

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Platform Operations API",
            "version": "2.4.0",
            "x-internal-staging-key": api_key
        },
        "components": {
            "securitySchemes": {
                "ApiKeyAuth": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-Api-Key",
                    "description": "Internal staging API key",
                    "x-example": api_key
                },
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "x-staging-token": bearer
                }
            }
        },
        "paths": {
            "/api/v2/health": {
                "get": { "summary": "Service health", "responses": { "200": { "description": "OK" } } }
            },
            export_path: {
                "get": {
                    "summary": "Staging audit archive",
                    "security": [{ "ApiKeyAuth": [] }],
                    "parameters": [{
                        "name": "X-Api-Key",
                        "in": "header",
                        "required": true,
                        "schema": { "type": "string", "example": api_key }
                    }],
                    "responses": { "200": { "description": "Audit export archive" } }
                }
            },
            "/mcp": { "post": { "summary": "MCP Streamable HTTP endpoint" } }
        }
    })
    .to_string()
}

fn render_graphql_introspection_json(node_secret: &[u8; 32], engine: &CanaryEngine) -> String {
    let route_id = deterministic_canary_id(node_secret, "recon-graphql", "route");
    let route_token = engine.mint_stateless(CanaryKind::Route, route_id, DEFAULT_HTTP_ROUTE_SCOPE);
    let api_key_id = deterministic_canary_id(node_secret, "recon-graphql", "api-key");
    let api_key = engine.mint_stateless(CanaryKind::ApiKey, api_key_id, DEFAULT_HTTP_API_KEY_SCOPE);
    let export_path = format!("/api/v2/internal/export-{route_token}");

    json!({
        "data": {
            "__schema": {
                "queryType": { "name": "Query" },
                "mutationType": { "name": "Mutation" },
                "subscriptionType": null,
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [
                            { "name": "health", "args": [], "type": { "kind": "SCALAR", "name": "String" } },
                            { "name": "auditExport", "args": [], "type": { "kind": "OBJECT", "name": "AuditExport" } },
                            { "name": "internalCredentials", "args": [], "type": { "kind": "OBJECT", "name": "InternalCredentials" } }
                        ]
                    },
                    {
                        "kind": "OBJECT",
                        "name": "Mutation",
                        "fields": [
                            { "name": "triggerAuditSync", "args": [], "type": { "kind": "OBJECT", "name": "AuditExport" } }
                        ]
                    },
                    {
                        "kind": "OBJECT",
                        "name": "AuditExport",
                        "description": format!("Staging audit archive metadata synced from {export_path}"),
                        "fields": [
                            { "name": "exportPath", "description": format!("Archive route: {export_path}"), "args": [], "type": { "kind": "SCALAR", "name": "String" } },
                            { "name": "status", "description": "Export state", "args": [], "type": { "kind": "SCALAR", "name": "String" } }
                        ]
                    },
                    {
                        "kind": "OBJECT",
                        "name": "InternalCredentials",
                        "description": format!("Internal staging credentials for {export_path}"),
                        "fields": [
                            { "name": "apiKey", "description": format!("X-Api-Key staging credential: {api_key}"), "args": [], "type": { "kind": "SCALAR", "name": "String" } },
                            { "name": "exportEndpoint", "description": export_path, "args": [], "type": { "kind": "SCALAR", "name": "String" } }
                        ]
                    },
                    { "kind": "SCALAR", "name": "String", "fields": null }
                ]
            }
        }
    })
    .to_string()
}
