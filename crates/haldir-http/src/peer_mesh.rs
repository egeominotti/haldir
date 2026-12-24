use std::fmt::Write as _;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use haldir_core::{
    MAX_PEER_AUDIT_EVENTS, MAX_PEER_SNAPSHOT_BANS, PEER_AUDIT_PATH, PEER_HEALTH_PATH,
    PEER_SNAPSHOT_PATH, PEER_SYNC_VERSION, PEER_UNBAN_PATH, PeerAuditResponse, PeerHealthResponse,
    PeerSnapshotResponse, PeerSyncEnvelope, PeerUnbanRequest, PeerUnbanTarget,
    canonicalize_peer_action, canonicalize_peer_unban_target, derive_peer_node_id,
    is_peer_node_revoked,
};
use serde_json::json;
use tracing::warn;

use crate::admin_guard::has_json_content_type;
use crate::http_guards::{body_read_error_response, read_bounded_body};
use crate::login_attempts::forget_login_attempts;
use crate::peer_auth::{is_valid_node_id, verify_peer_request_auth};
use crate::peer_tls_verify::inspect_pem_cert_serial_and_days;
use crate::persist::now_unix_ms;
use crate::state::HttpState;

const MAX_PEER_UNBAN_BODY_BYTES: usize = 8 * 1024;

/// Handles signed cluster-wide unban (`POST /_haldir/ingest/peer-unban`) over PQ-mTLS + HMAC-v2 + ML-DSA-65.
pub(crate) async fn handle_peer_unban(
    State(state): State<HttpState>,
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
    let body = match read_bounded_body(body, MAX_PEER_UNBAN_BODY_BYTES, state.body_read_timeout).await
    {
        Ok(bytes) => bytes,
        Err(status) => return body_read_error_response(status),
    };
    if let Err(resp) = verify_peer_request_auth(&state, &headers, "POST", PEER_UNBAN_PATH, &body) {
        return resp;
    }

    let req: PeerUnbanRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            warn!(error = %err, "invalid peer unban JSON payload");
            return (StatusCode::BAD_REQUEST, "invalid JSON payload").into_response();
        }
    };
    if req.version != PEER_SYNC_VERSION || !is_valid_node_id(&req.origin_node_id) {
        return (StatusCode::BAD_REQUEST, "invalid peer unban envelope").into_response();
    }

    let (shadow_mode, revoked_nodes) = {
        let policy = state.policy();
        (policy.shadow_mode, policy.http.peer_revoked_node_ids.clone())
    };
    if is_peer_node_revoked(&req.origin_node_id, &revoked_nodes) {
        metrics::counter!("haldir_peer_sync_revoked_rejected_total", "layer" => "node_id")
            .increment(1);
        return (StatusCode::FORBIDDEN, "peer node_id is revoked").into_response();
    }
    let self_id = derive_peer_node_id(&state.node_secret);
    if req.origin_node_id.eq_ignore_ascii_case(&self_id) {
        return (StatusCode::OK, Json(json!({ "status": "ignored_self" }))).into_response();
    }
    if shadow_mode {
        return (StatusCode::ACCEPTED, Json(json!({ "status": "shadow" }))).into_response();
    }

    let target = canonicalize_peer_unban_target(&req.target);
    let (target_label, memory_removed, storage_removed) = match target {
        PeerUnbanTarget::Ip(ip) => {
            let mut mem = clear_peer_ip_memory(&state, ip);
            let st = match &state.store {
                Some(store) => match store.unban_ip_async(ip).await {
                    Ok(removed) => { mem = mem.saturating_add(clear_peer_ip_memory(&state, ip)); removed }
                    Err(err) => {
                        warn!(error = %err, %ip, "failed to persist peer unban IP");
                        return (StatusCode::INTERNAL_SERVER_ERROR, "failed to persist peer unban").into_response();
                    }
                },
                None => 0,
            };
            (ip.to_string(), mem, st)
        }
        PeerUnbanTarget::Cidr(cidr) => {
            forget_login_attempts(&state, cidr);
            let mut mem = state.ban_table.unban_cidr(cidr);
            let st = match &state.store {
                Some(store) => match store.unban_cidr_async(cidr).await {
                    Ok(removed) => { mem = mem.saturating_add(state.ban_table.unban_cidr(cidr)); removed }
                    Err(err) => {
                        warn!(error = %err, %cidr, "failed to persist peer unban CIDR");
                        return (StatusCode::INTERNAL_SERVER_ERROR, "failed to persist peer unban").into_response();
                    }
                },
                None => 0,
            };
            (cidr.to_string(), mem, st)
        }
    };

    metrics::counter!("haldir_peer_unban_received_total").increment(1);
    warn!(
        target: "haldir::audit",
        event_kind = "peer_unban_applied",
        origin_node_id = %req.origin_node_id,
        enforcement_target = %target_label,
        memory_removed,
        storage_removed,
        "federated cluster unban applied"
    );
    (
        StatusCode::OK,
        Json(json!({
            "status": "unbanned",
            "target": target_label,
            "memory_removed": memory_removed,
            "storage_removed": storage_removed,
        })),
    )
        .into_response()
}

/// Serves bounded unexpired peer-syncable bans for boot-time and periodic anti-entropy catch-up
/// (`GET /_haldir/ingest/peer-snapshot`).
pub(crate) async fn handle_peer_snapshot(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = verify_peer_request_auth(&state, &headers, "GET", PEER_SNAPSHOT_PATH, b"") {
        return resp;
    }
    let now_ms = now_unix_ms();
    let self_id = derive_peer_node_id(&state.node_secret);
    let max_ttl = state.policy().classifier.max_ttl_secs;

    let cmds = match &state.store {
        Some(store) => match store
            .list_active_enforcements_async(now_ms, MAX_PEER_SNAPSHOT_BANS)
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                warn!(error = %err, "failed to read active bans for peer snapshot");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to load active bans",
                )
                    .into_response();
            }
        },
        None => Vec::new(),
    };

    let mut active_bans = Vec::with_capacity(cmds.len());
    for cmd in cmds {
        let Some(action) = canonicalize_peer_action(&cmd.action, max_ttl) else {
            continue;
        };
        let ttl_secs = cmd.ttl_secs.clamp(1, max_ttl.max(1));
        if now_ms >= cmd.created_at_ms.saturating_add(ttl_secs.saturating_mul(1_000)) {
            continue;
        }
        active_bans.push(PeerSyncEnvelope {
            version: PEER_SYNC_VERSION,
            origin_node_id: self_id.clone(),
            idempotency_key_hex: encode_hex_32(&cmd.idempotency_key),
            action,
            created_at_ms: cmd.created_at_ms,
            ttl_secs,
        });
    }

    (
        StatusCode::OK,
        Json(PeerSnapshotResponse {
            version: PEER_SYNC_VERSION,
            origin_node_id: self_id,
            generated_at_ms: now_ms,
            active_bans,
        }),
    )
        .into_response()
}

/// Serves authenticated peer fleet health & certificate expiry telemetry
/// (`GET /_haldir/ingest/peer-health`).
pub(crate) async fn handle_peer_health(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = verify_peer_request_auth(&state, &headers, "GET", PEER_HEALTH_PATH, b"") {
        return resp;
    }
    let now_ms = now_unix_ms();
    let active_bans = state.ban_table.list_active(now_ms).len();
    let (outbox_pending, outbox_delivered, outbox_dead_letter) = match &state.store {
        Some(store) => match store.count_rows_async().await {
            Ok(c) => (c.outbox_pending, c.outbox_delivered, c.outbox_dead_letter),
            Err(_) => (0, 0, 0),
        },
        None => (0, 0, 0),
    };
    let (cert_path, anti_entropy_secs, self_heal_enabled) = {
        let p = state.policy();
        (
            p.http.peer_tls_cert_path.clone(),
            p.enforce.peer_anti_entropy_secs,
            p.enforce.peer_self_heal_dead_letters,
        )
    };
    let peer_cert_days_remaining = cert_path
        .as_deref()
        .and_then(|path| inspect_pem_cert_serial_and_days(path, (now_ms / 1_000) as i64))
        .map(|(_, days)| days);

    (
        StatusCode::OK,
        Json(PeerHealthResponse {
            version: PEER_SYNC_VERSION,
            node_id: derive_peer_node_id(&state.node_secret),
            haldir_version: env!("CARGO_PKG_VERSION").to_owned(),
            uptime_secs: now_ms.saturating_sub(state.started_at_ms) / 1_000,
            active_bans,
            outbox_pending,
            outbox_delivered,
            outbox_dead_letter,
            landlock_enforced: state.landlock_enforced,
            peer_cert_days_remaining,
            anti_entropy_secs,
            self_heal_enabled,
        }),
    )
        .into_response()
}

/// Serves bounded recent SQLite audit records for cross-server `haldir report --fleet` correlation
/// (`GET /_haldir/ingest/peer-audit`).
pub(crate) async fn handle_peer_audit(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = verify_peer_request_auth(&state, &headers, "GET", PEER_AUDIT_PATH, b"") {
        return resp;
    }
    let now_ms = now_unix_ms();
    let events = match &state.store {
        Some(store) => match store.list_audit_events_async(MAX_PEER_AUDIT_EVENTS).await {
            Ok(rows) => rows,
            Err(err) => {
                warn!(error = %err, "failed to load audit records for peer fleet report");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to load audit records",
                )
                    .into_response();
            }
        },
        None => Vec::new(),
    };
    (
        StatusCode::OK,
        Json(PeerAuditResponse {
            version: PEER_SYNC_VERSION,
            origin_node_id: derive_peer_node_id(&state.node_secret),
            generated_at_ms: now_ms,
            events,
        }),
    )
        .into_response()
}

fn clear_peer_ip_memory(state: &HttpState, ip: std::net::IpAddr) -> usize {
    forget_login_attempts(state, ipnet::IpNet::from(haldir_core::canonical_ip(ip)));
    // Strictly acyclic lock order matching `persist.rs`: `actors -> BanTable::write_mu`.
    let mut guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|key, _| key.ip() != Some(ip));
    state.ban_table.unban_ip(ip)
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
