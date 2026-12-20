use std::net::IpAddr;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use haldir_core::canonical_ip;
use haldir_enforce::{HEADER_SIGNATURE_256, verify_hmac_sha256_header};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;

use crate::discovery_bait::mint_web_bait_parts;
use crate::ingest::handle_ingest_canary_trip;
use crate::persist::now_unix_ms;
use crate::state::{HttpState, PeerInfo};
use crate::waf_bridge::handle_waf_alert;

const MAX_ADMIN_BODY_BYTES: usize = 16 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnbanRequest {
    ip: IpAddr,
}

/// Attaches control-plane ingest, admin ops, and `/metrics` routes onto `router`.
pub(crate) fn mount_control_admin_routes(router: Router<HttpState>) -> Router<HttpState> {
    router
        .route("/_haldir/ingest/canary-trip", post(handle_ingest_canary_trip))
        .route("/_haldir/ingest/waf-alert", post(handle_waf_alert))
        .route("/_haldir/admin/bans", get(handle_admin_bans))
        .route("/_haldir/admin/unban", post(handle_admin_unban))
        .route("/_haldir/admin/bait-snippet", get(handle_admin_bait_snippet))
        .route("/metrics", get(handle_metrics))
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

/// Liveness probe served on both data-plane check and control-plane admin listeners.
pub(crate) async fn handle_healthz() -> Response {
    (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
}

/// Readiness probe served on both data-plane check and control-plane admin listeners.
pub(crate) async fn handle_readyz() -> Response {
    (StatusCode::OK, Json(json!({ "status": "ready" }))).into_response()
}

/// Lists all currently active in-memory bans (`GET /_haldir/admin/bans`, control-plane only).
pub(crate) async fn handle_admin_bans(State(state): State<HttpState>) -> Response {
    let active = state.ban_table.list_active(now_unix_ms());
    let bans: Vec<Value> = active
        .into_iter()
        .map(|info| {
            json!({
                "kind": info.kind,
                "target": info.target,
                "verdict": info.verdict,
                "expires_at_ms": info.expires_at_ms,
            })
        })
        .collect();
    (
        StatusCode::OK,
        Json(json!({
            "count": bans.len(),
            "bans": bans,
        })),
    )
        .into_response()
}

/// Immediately unbans an IP (and all its session bans) across memory and SQLite
/// (`POST /_haldir/admin/unban`, control-plane only).
pub(crate) async fn handle_admin_unban(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_ADMIN_BODY_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "admin request body too large").into_response();
    }

    {
        let secret_guard = state.ingest_secret();
        if let Some(secret) = secret_guard.as_deref() {
            let sig = headers
                .get(HEADER_SIGNATURE_256)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !verify_hmac_sha256_header(secret, &body, sig) {
                metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
                return (StatusCode::UNAUTHORIZED, "invalid webhook signature").into_response();
            }
        } else {
            let is_loopback = peer_ext.is_some_and(|ext| ext.0.tcp_peer.is_loopback());
            if !is_loopback {
                return (
                    StatusCode::UNAUTHORIZED,
                    "unban requires loopback peer or configured ingest secret",
                )
                    .into_response();
            }
        }
    }

    let payload: UnbanRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            warn!(error = %err, "invalid admin unban payload");
            return (StatusCode::BAD_REQUEST, "invalid JSON payload").into_response();
        }
    };
    let ip = canonical_ip(payload.ip);

    let storage_removed = match &state.store {
        Some(store) => match store.unban_ip_async(ip).await {
            Ok(removed) => removed,
            Err(err) => {
                warn!(error = %err, %ip, "failed to unban IP in SQLite");
                return (StatusCode::INTERNAL_SERVER_ERROR, "failed to persist unban")
                    .into_response();
            }
        },
        None => 0,
    };

    let memory_removed = state.ban_table.unban_ip(ip);
    {
        let mut guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|key, _| key.ip() != Some(ip));
    }

    warn!(
        target: "haldir::audit",
        %ip,
        memory_removed,
        storage_removed,
        "haldir admin unban applied"
    );

    (
        StatusCode::OK,
        Json(json!({
            "status": "unbanned",
            "ip": ip.to_string(),
            "memory_removed": memory_removed,
            "storage_removed": storage_removed,
        })),
    )
        .into_response()
}

/// Returns the live deterministic web-bait snippet (`GET /_haldir/admin/bait-snippet`,
/// control-plane only) for reverse-proxy header injection or HTML template embedding.
pub(crate) async fn handle_admin_bait_snippet(State(state): State<HttpState>) -> Response {
    let (_token, audit_path, html_comment) = mint_web_bait_parts(&state);
    (
        StatusCode::OK,
        Json(json!({
            "audit_path": audit_path.as_str(),
            "html_comment": html_comment.as_str(),
            "header_name": "X-Api-Schema-Ref",
            "header_value": audit_path.as_str(),
        })),
    )
        .into_response()
}
