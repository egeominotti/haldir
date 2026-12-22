use std::net::IpAddr;

use axum::Router;
use axum::extract::{Extension, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, CoreEffect, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    DEFAULT_HTTP_ROUTE_SCOPE, EnforcementAction, Observation, PassiveOnlySanitizer, normalize_path,
};
use serde_json::json;

use crate::context::{resolve_fingerprint_hex, scan_headers_iter};
use crate::http_guards::drop_close_response;
use crate::persist::{deterministic_canary_id, evaluate_and_apply, now_unix_ms, sha256_bytes};
use crate::recon_bait::AWS_CANARY_NAME;
use crate::standalone::guard_or_ctx;
use crate::state::{HttpConfigSnapshot, HttpState, PeerInfo};
use crate::tarpit_stream::serve_tarpit_node;

pub(crate) const INTERNAL_API_USERS_PATH: &str = "/admin/api/users";
pub(crate) const INTERNAL_API_CONFIG_PATH: &str = "/internal/config";
pub(crate) const WP_REST_USERS_PATH: &str = "/wp-json/wp/v2/users";
pub(crate) const INTERNAL_API_USERS_DOMAIN: &str = "internal-api-users";
pub(crate) const INTERNAL_API_CONFIG_DOMAIN: &str = "internal-api-config";
pub(crate) const WP_REST_USERS_DOMAIN: &str = "wp-rest-users";

const STATIC_SAFE_JSON_FALLBACK: &str = r#"{"status":"ok"}"#;

pub(crate) fn is_internal_api_decoy_path(path: &str) -> bool {
    matches!(path, INTERNAL_API_USERS_PATH | INTERNAL_API_CONFIG_PATH)
}

/// Returns `true` for unauthenticated `GET`/`HEAD` requests probing WordPress REST user enumeration
/// (`/wp-json/wp/v2/users` or `rest_route=/wp/v2/users`). Authenticated admins with `Cookie` or
/// `Authorization` headers are never matched.
pub(crate) fn is_wp_users_enum_request(
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> bool {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let has_cookie = headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty());
    let has_auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty());
    if has_cookie || has_auth {
        return false;
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.eq_ignore_ascii_case(WP_REST_USERS_PATH) {
        return true;
    }
    query.is_some_and(|q| {
        let lower = q.to_ascii_lowercase();
        lower.contains("rest_route=/wp/v2/users") || lower.contains("rest_route=%2fwp%2fv2%2fusers")
    })
}

/// Serves a realistic passive WordPress `wp/v2/users` JSON decoy when `http.wp_users_decoy` is
/// enabled for non-allowlisted unauthenticated callers (blocking clean-IP `webfetch` recon).
pub(crate) fn maybe_handle_wp_users_decoy(
    state: &HttpState,
    ctx: &crate::state::RequestContext,
    method: &str,
    uri: &Uri,
    headers: &HeaderMap,
) -> Option<Response> {
    let snap = state.snapshot();
    if !snap.policy.http.wp_users_decoy
        || snap.policy.shadow_mode
        || snap.policy.is_allowlisted(ctx.client_ip)
        || !is_wp_users_enum_request(method, uri.path(), uri.query(), headers)
    {
        return None;
    }
    Some(render_wp_users_decoy_with(state, &snap, ctx.actor_key.clone(), ctx.client_ip))
}

/// Renders a realistic synthetic WordPress `wp/v2/users` JSON array seeded with verifiable route
/// canaries (zero real accounts, zero origin IP) and emits a SIEM warning + SQLite audit record.
pub(crate) fn render_wp_users_decoy_with(
    state: &HttpState,
    snap: &HttpConfigSnapshot,
    actor: ActorKey,
    client_ip: IpAddr,
) -> Response {
    let origin = snap.policy.http.allowed_origin.trim_end_matches('/');
    let route_id_a = deterministic_canary_id(&state.node_secret, WP_REST_USERS_DOMAIN, "author-a");
    let route_id_b = deterministic_canary_id(&state.node_secret, WP_REST_USERS_DOMAIN, "author-b");
    let tok_a = snap.canary_engine.mint_stateless(CanaryKind::Route, route_id_a, DEFAULT_HTTP_ROUTE_SCOPE);
    let tok_b = snap.canary_engine.mint_stateless(CanaryKind::Route, route_id_b, DEFAULT_HTTP_ROUTE_SCOPE);
    let link_a = format!("{origin}/author/editorial-{tok_a}/");
    let link_b = format!("{origin}/author/catalog-{tok_b}/");
    let self_a = format!("{origin}/wp-json/wp/v2/users/2");
    let self_b = format!("{origin}/wp-json/wp/v2/users/4");
    let coll = format!("{origin}/wp-json/wp/v2/users");
    let raw = json!([
        {
            "id": 2, "name": "Editorial Desk", "url": "", "description": "",
            "link": link_a, "slug": format!("editorial-{tok_a}"), "avatar_urls": {}, "meta": [],
            "_links": { "self": [{ "href": self_a }], "collection": [{ "href": coll }] }
        },
        {
            "id": 4, "name": "Catalog Team", "url": "", "description": "",
            "link": link_b, "slug": format!("catalog-{tok_b}"), "avatar_urls": {}, "meta": [],
            "_links": { "self": [{ "href": self_b }], "collection": [{ "href": coll }] }
        }
    ])
    .to_string();
    let body = PassiveOnlySanitizer::sanitize(&raw, &snap.policy.http.allowed_origin)
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_else(|_| "[]".to_owned());
    tracing::warn!(event = "wp_users_decoy", route = WP_REST_USERS_PATH, client_ip = %client_ip, "unauthenticated WP REST users recon intercepted");
    metrics::counter!("haldir_internal_api_decoys_total", "route" => "wp_rest_users").increment(1);
    persist_internal_api_audit(state, snap, actor, client_ip, WP_REST_USERS_PATH, route_id_a);
    (StatusCode::OK, [(CONTENT_TYPE, HeaderValue::from_static("application/json"))], body).into_response()
}

/// Mounts standalone fake internal API decoy endpoints behind `guard_or_ctx`.
pub(crate) fn mount_standalone_internal_api_routes(router: Router<HttpState>) -> Router<HttpState> {
    router
        .route(INTERNAL_API_USERS_PATH, handle_internal_api_route(INTERNAL_API_USERS_PATH))
        .route(INTERNAL_API_CONFIG_PATH, handle_internal_api_route(INTERNAL_API_CONFIG_PATH))
}

fn handle_internal_api_route(path: &'static str) -> MethodRouter<HttpState> {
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
            if let Some(m) = state.canary_engine().scan_http_headers_and_uri_iter(
                path, uri.query(), scan_headers_iter(&headers),
            ) {
                let effects = evaluate_and_apply(
                    &state, ctx.actor_key.clone(), Observation::CanaryTripped(m.clone()), Some(m),
                );
                for effect in effects {
                    match effect {
                        CoreEffect::DenyBlocked => return drop_close_response(),
                        CoreEffect::ServeTarpit => {
                            let Ok(canonical) = normalize_path(path) else {
                                return drop_close_response();
                            };
                            let sid = resolve_fingerprint_hex(&ctx, method.as_str(), &headers);
                            let json_accept = headers
                                .get("accept")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|s| s.contains("application/json"));
                            return serve_tarpit_node(&state, &sid, &canonical, json_accept);
                        }
                        _ => {}
                    }
                }
            }
            let snap = state.snapshot();
            render_internal_api_decoy_with(&state, &snap, ctx.actor_key, ctx.client_ip, path)
                .unwrap_or_else(|| (StatusCode::NOT_FOUND, "not found").into_response())
        },
    )
}

/// Renders a passive-sanitized fake internal API JSON decoy (`/admin/api/users` or
/// `/internal/config`), emits flat SIEM warning + Prometheus metric, and queues an
/// asynchronous non-blocking SQLite `AuditRecord` for multi-layer kill-chain correlation.
pub(crate) fn render_internal_api_decoy_with(
    state: &HttpState, snap: &HttpConfigSnapshot, actor: ActorKey, client_ip: IpAddr, path: &str,
) -> Option<Response> {
    let (route_label, canary_id, raw) = match path {
        INTERNAL_API_USERS_PATH => {
            let (id, payload) = render_admin_users_json(&state.node_secret, &snap.canary_engine);
            ("admin_api_users", id, payload)
        }
        INTERNAL_API_CONFIG_PATH => {
            let (id, payload) = render_internal_config_json(&state.node_secret, &snap.canary_engine);
            ("internal_config", id, payload)
        }
        _ => return None,
    };

    let body = PassiveOnlySanitizer::sanitize(&raw, &snap.policy.http.allowed_origin)
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_else(|_| STATIC_SAFE_JSON_FALLBACK.to_owned());
    tracing::warn!(event = "internal_api_decoy", route = path, client_ip = %client_ip, "internal API decoy accessed");
    metrics::counter!("haldir_internal_api_decoys_total", "route" => route_label).increment(1);
    persist_internal_api_audit(state, snap, actor, client_ip, path, canary_id);

    Some((StatusCode::OK, [(CONTENT_TYPE, HeaderValue::from_static("application/json"))], body).into_response())
}

fn persist_internal_api_audit(
    state: &HttpState, snap: &HttpConfigSnapshot, actor: ActorKey, client_ip: IpAddr, path: &str,
    canary_id: CanaryId,
) {
    let Some(store) = state.store.clone() else { return };
    let now_ms = now_unix_ms();
    let reason = format!("internal_api:{path}");
    let shadow_mode = snap.policy.shadow_mode;
    let action = EnforcementAction::AuditOnly { reason: reason.clone() };
    let trip = CanaryTripRecord {
        timestamp_ms: now_ms, actor: actor.clone(), canary_id, kind: CanaryKind::ApiKey,
        token_hash: sha256_bytes(format!("{reason}:{client_ip}").as_bytes()),
        source: reason.clone(), action: action.clone(), shadow_mode,
    };
    let audit = AuditRecord {
        timestamp_ms: now_ms, actor, actor_class: ActorClass::Unknown,
        containment: ContainmentState::Monitored, offense_count: 0,
        canary_id: Some(canary_id), canary_kind: Some(CanaryKind::ApiKey),
        action: Some(action), decision: "internal_api_decoy".to_owned(), shadow_mode, reason,
    };
    match state.persist_permits.clone().try_acquire_owned() {
        Ok(permit) => {
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = store.record_trip_and_enqueue_atomic_async(&trip, &[], &audit).await {
                    tracing::warn!(error = %err, "failed to persist internal API decoy audit to SQLite");
                }
            });
        }
        Err(_) => {
            metrics::counter!("haldir_persist_dropped_total").increment(1);
            tracing::warn!("async persistence bulkhead saturated; skipped internal API decoy audit write");
        }
    }
}

fn render_admin_users_json(node_secret: &[u8; 32], engine: &CanaryEngine) -> (CanaryId, String) {
    let api_key_id = deterministic_canary_id(node_secret, INTERNAL_API_USERS_DOMAIN, "api-key");
    let api_key = engine.mint_stateless(CanaryKind::ApiKey, api_key_id, DEFAULT_HTTP_API_KEY_SCOPE);
    let bearer_id = deterministic_canary_id(node_secret, INTERNAL_API_USERS_DOMAIN, "bearer");
    let bearer = engine.mint_stateless(CanaryKind::BearerToken, bearer_id, DEFAULT_HTTP_BEARER_SCOPE);
    let route_id = deterministic_canary_id(node_secret, INTERNAL_API_USERS_DOMAIN, "route");
    let route_token = engine.mint_stateless(CanaryKind::Route, route_id, DEFAULT_HTTP_ROUTE_SCOPE);
    let export_path = format!("/admin/api/users/export-{route_token}");

    let payload = json!({
        "page": 1, "per_page": 25, "total": 3, "export_endpoint": export_path,
        "users": [
            { "id": "usr_01j9billing001", "username": "svc-billing", "email": "svc-billing@corp.internal", "role": "super_admin", "mfa_enabled": false, "active": true, "api_key": api_key, "last_login": "2026-12-19T08:14:22Z" },
            { "id": "usr_01j9deploy002", "username": "ops-deploy", "email": "ops-deploy@corp.internal", "role": "platform_admin", "mfa_enabled": true, "active": true, "service_bearer_token": bearer, "last_login": "2026-12-19T14:42:09Z" },
            { "id": "usr_01j9audit003", "username": "audit-bot", "email": "audit-bot@corp.internal", "role": "auditor", "mfa_enabled": true, "active": true, "export_route": export_path, "last_login": "2026-12-20T02:05:11Z" }
        ]
    })
    .to_string();
    (api_key_id, payload)
}

fn render_internal_config_json(node_secret: &[u8; 32], engine: &CanaryEngine) -> (CanaryId, String) {
    let aws_id = deterministic_canary_id(node_secret, INTERNAL_API_CONFIG_DOMAIN, AWS_CANARY_NAME);
    let aws = engine.mint_aws_keypair(aws_id);
    let aws_secret = aws.secret.as_deref().unwrap_or("synthetic-placeholder-secret");
    let api_key_id = deterministic_canary_id(node_secret, INTERNAL_API_CONFIG_DOMAIN, "api-key");
    let api_key = engine.mint_stateless(CanaryKind::ApiKey, api_key_id, DEFAULT_HTTP_API_KEY_SCOPE);
    let bearer_id = deterministic_canary_id(node_secret, INTERNAL_API_CONFIG_DOMAIN, "bearer");
    let bearer = engine.mint_stateless(CanaryKind::BearerToken, bearer_id, DEFAULT_HTTP_BEARER_SCOPE);

    let payload = json!({
        "service": "platform-core-api", "environment": "production", "region": "us-east-1",
        "cloud": { "provider": "aws", "account_id": "482910443819", "aws_access_key_id": aws.token, "aws_secret_access_key": aws_secret, "s3_archive_bucket": "prod-billing-exports-us-east-1" },
        "auth": { "internal_api_key": api_key, "service_bearer_token": bearer, "token_issuer": "auth-internal.corp.local" },
        "infrastructure": {
            "database": { "engine": "postgres", "endpoint": "prod-db-01.internal:5432", "database": "billing_prod", "username": "billing_ro" },
            "cache": { "engine": "redis", "endpoint": "redis-prod-01.internal:6379", "tls": false },
            "secrets_manager": { "engine": "vault", "endpoint": "vault-01.internal:8200", "namespace": "prod-core" }
        }
    })
    .to_string();
    (api_key_id, payload)
}
