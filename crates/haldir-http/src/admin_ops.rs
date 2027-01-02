use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use haldir_core::canonical_ip;
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;

use crate::admin_guard::{has_json_content_type, verify_admin_read_auth, verify_signed_post_hmac};
use crate::blocklist_feed::handle_blocklist_feed;
use crate::stix_feed::handle_stix_bundle_feed;
use crate::http_guards::{body_read_error_response, read_bounded_body};
use crate::ingest::handle_ingest_canary_trip;
use crate::peer_guard::is_peer_address_allowed;
use crate::peer_sync::handle_ingest_peer_sync;
use crate::persist::now_unix_ms;
use crate::state::{HttpState, PeerInfo};
use crate::unban::{lift_bans, remaining_bans};
use crate::waf_bridge::handle_waf_alert;

const MAX_ADMIN_BODY_BYTES: usize = 16 * 1024;
/// How long an operator waits for the drivers. `haldir unban` gives the daemon a few seconds more.
const DRIVER_PATIENCE: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnbanRequest {
    #[serde(default)]
    ip: Option<IpAddr>,
    #[serde(default)]
    cidr: Option<IpNet>,
}

/// Attaches control-plane ingest, admin ops, and `/metrics` routes onto `router`.
///
/// Omits `POST /_haldir/ingest/peer-sync` whenever dedicated `http.peer_listen_addr` is configured
/// so peer traffic cannot bypass PQ-mTLS, `peer_allowed_cidrs`, or serial revocation via plaintext admin.
pub(crate) fn mount_control_admin_routes(
    router: Router<HttpState>,
    state: &HttpState,
) -> Router<HttpState> {
    let router = router
        .route("/_haldir/ingest/canary-trip", post(handle_ingest_canary_trip))
        .route("/_haldir/ingest/waf-alert", post(handle_waf_alert))
        .route("/_haldir/admin/bans", get(handle_admin_bans))
        .route(
            "/_haldir/admin/blocklist.txt",
            get(handle_blocklist_feed).head(handle_blocklist_feed),
        )
        .route(
            "/_haldir/admin/stix-bundle.json",
            get(handle_stix_bundle_feed).head(handle_stix_bundle_feed),
        )
        .route("/_haldir/admin/unban", post(handle_admin_unban))
        .route("/_haldir/admin/bait-snippet", get(handle_admin_bait_snippet))
        .route("/metrics", get(handle_metrics));
    if state.snapshot().policy.http.peer_listen_addr.is_none() {
        router.route("/_haldir/ingest/peer-sync", post(handle_admin_peer_sync))
    } else {
        router
    }
}

async fn handle_admin_peer_sync(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let peer = peer_ext.map(|ext| canonical_ip(ext.0.tcp_peer));
    if peer.is_some_and(|ip| !is_peer_address_allowed(&state.policy().http, ip)) {
        metrics::counter!("haldir_peer_sync_revoked_rejected_total", "layer" => "connection")
            .increment(1);
        return (StatusCode::FORBIDDEN, "peer is revoked").into_response();
    }
    handle_ingest_peer_sync(State(state), headers, body).await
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
pub(crate) async fn handle_admin_bans(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) =
        verify_admin_read_auth(&state, peer_ext.as_ref(), &headers, "/_haldir/admin/bans")
    {
        return resp;
    }
    let active = state.ban_table.list_active(now_unix_ms());
    let bans: Vec<Value> = active
        .into_iter()
        .map(|info| {
            json!({
                "kind": info.kind,
                "target": info.target,
                "verdict": info.verdict,
                "expires_at_ms": info.expires_at_ms,
                "allowlisted": info.allowlisted,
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

/// Immediately unbans an IP (and all its session bans) or a prefix across memory, SQLite and the
/// enforcement drivers (`POST /_haldir/admin/unban`, control-plane only).
pub(crate) async fn handle_admin_unban(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if !has_json_content_type(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "content-type must be application/json",
        )
            .into_response();
    }
    let body = match read_bounded_body(body, MAX_ADMIN_BODY_BYTES, state.body_read_timeout).await {
        Ok(bytes) => bytes,
        Err(status) => return body_read_error_response(status),
    };

    {
        let secret_guard = state.ingest_secret();
        if let Some(secret) = secret_guard.as_deref() {
            if let Err(resp) = verify_signed_post_hmac(
                secret,
                &headers,
                "POST",
                "/_haldir/admin/unban",
                &body,
            ) {
                return resp;
            }
        } else {
            let is_loopback =
                peer_ext.is_some_and(|ext| canonical_ip(ext.0.tcp_peer).is_loopback());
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
    let (target_label, unbanned_ip, target) = match (payload.ip.map(canonical_ip), payload.cidr) {
        (Some(ip), None) => (ip.to_string(), Some(ip), IpNet::from(ip)),
        (None, Some(cidr)) => (cidr.trunc().to_string(), None, cidr),
        _ => {
            return (StatusCode::BAD_REQUEST, "specify exactly one of `ip` or `cidr`").into_response();
        }
    };
    let unbanned = match lift_bans(&state, target, DRIVER_PATIENCE).await {
        Ok(unbanned) => unbanned,
        Err(err) => {
            warn!(error = %err, target = %target_label, "failed to persist unban in SQLite");
            return (StatusCode::INTERNAL_SERVER_ERROR, "failed to persist unban").into_response();
        }
    };
    let remaining = remaining_bans(&state, target).await;

    warn!(
        target: "haldir::audit",
        event_kind = "admin_unban",
        client_ip = unbanned_ip.map(tracing::field::display),
        enforcement_target = %target_label,
        memory_removed = unbanned.memory_removed,
        storage_removed = unbanned.storage_removed,
        not_lifted = %unbanned.drivers_not_lifted(),
        "haldir admin unban applied"
    );

    (
        StatusCode::OK,
        Json(json!({
            "status": "unbanned",
            "ip": target_label,
            "memory_removed": unbanned.memory_removed,
            "storage_removed": unbanned.storage_removed,
            "still_covered_by": remaining.covering.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "bans_inside": remaining.inside,
            "not_lifted": unbanned.not_lifted,
        })),
    )
        .into_response()
}

/// Returns the live deterministic web-bait snippet (`GET /_haldir/admin/bait-snippet`,
/// control-plane only) for reverse-proxy header injection or HTML template embedding.
pub(crate) async fn handle_admin_bait_snippet(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = verify_admin_read_auth(
        &state,
        peer_ext.as_ref(),
        &headers,
        "/_haldir/admin/bait-snippet",
    ) {
        return resp;
    }
    let bait = state.cached_web_bait();
    (
        StatusCode::OK,
        Json(json!({
            "audit_path": bait.audit_path.as_str(),
            "html_comment": bait.html_comment.as_str(),
            "json_ld_api_key": bait.json_ld_api_key.as_str(),
            "header_name": "Link",
            "header_value": bait.link_header.as_str(),
            "request_id_header": "X-Request-Id",
            "check_path": state.stage.check_path.as_str(),
        })),
    )
        .into_response()
}
