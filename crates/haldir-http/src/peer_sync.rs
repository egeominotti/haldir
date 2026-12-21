use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, ContainmentState, EnforcementAction, EnforcementCommand,
    canonicalize_peer_action, derive_peer_node_id, is_peer_sync_action_permitted,
};
use haldir_enforce::{
    HEADER_SIGNATURE_ML_DSA_65, HEADER_TIMESTAMP, PEER_SYNC_PATH, PEER_SYNC_VERSION,
    PeerSyncEnvelope, build_peer_v2_signing_payload, load_ml_dsa_65_verify_keys,
    verify_peer_ml_dsa_65_header,
};
use serde_json::json;
use tracing::warn;

use crate::admin_guard::{admin_security_guard, has_json_content_type, verify_strict_v2_hmac};
use crate::admin_ops::handle_healthz;
use crate::http_guards::{body_read_error_response, read_bounded_body};
use crate::persist::now_unix_ms;
use crate::state::{HttpError, HttpState};

const MAX_PEER_SYNC_BODY_BYTES: usize = 16 * 1024;

pub(crate) fn load_peer_verify_keys(paths: &[String]) -> Result<Vec<Vec<u8>>, HttpError> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    load_ml_dsa_65_verify_keys(paths).map_err(|err| HttpError::InvalidConfig(err.to_string()))
}

/// Builds the isolated peer-federation listener router (`POST /_haldir/ingest/peer-sync`
/// and `GET /healthz`), protected by `admin_security_guard` and strict `v2` HMAC auth.
pub(crate) fn build_peer_router(state: HttpState) -> Router {
    Router::new()
        .route(PEER_SYNC_PATH, post(handle_ingest_peer_sync))
        .route("/healthz", get(handle_healthz))
        .layer(axum::middleware::from_fn(admin_security_guard))
        .with_state(state)
}

/// Handles HMAC-v2-authenticated peer-to-peer threat federation (`POST /_haldir/ingest/peer-sync`).
///
/// Guarantees:
/// - Strict `application/json`, `<= 16 KiB`, mandatory `X-Haldir-Timestamp` (+/- 300s) + `v2` HMAC.
/// - Rejects self-originated `origin_node_id` and disallowed node-local actions.
/// - Enforces receiver-local `allowlist_cidrs` (`InvAllowlistProtected`) and `shadow_mode`.
/// - Persists durably as `status = 'delivered'` so this node's `OutboxWorker` NEVER re-broadcasts
///   received bans back to peers (100% loop-free) while surviving restarts and `haldir unban`.
pub(crate) async fn handle_ingest_peer_sync(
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
    let body = match read_bounded_body(body, MAX_PEER_SYNC_BODY_BYTES, state.body_read_timeout).await
    {
        Ok(bytes) => bytes,
        Err(status) => return body_read_error_response(status),
    };
    {
        let secret_guard = state.peer_secret();
        let Some(secret) = secret_guard.as_deref() else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "peer sync secret not configured",
            )
                .into_response();
        };
        if let Err(resp) = verify_strict_v2_hmac(secret, &headers, "POST", PEER_SYNC_PATH, &body) {
            return resp;
        }
    }
    {
        let pq_keys = state.peer_ml_dsa_verify_keys();
        if !pq_keys.is_empty() {
            let Some(ts_secs) = headers
                .get(HEADER_TIMESTAMP)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
            else {
                return (StatusCode::UNAUTHORIZED, "missing timestamp for ML-DSA-65 verification").into_response();
            };
            let Some(pq_hdr) = headers.get(HEADER_SIGNATURE_ML_DSA_65).and_then(|v| v.to_str().ok()) else {
                metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
                return (StatusCode::UNAUTHORIZED, "missing X-Haldir-Signature-ML-DSA-65 header").into_response();
            };
            let signing_payload = build_peer_v2_signing_payload(ts_secs, "POST", PEER_SYNC_PATH, &body);
            if !verify_peer_ml_dsa_65_header(&pq_keys, &signing_payload, pq_hdr) {
                metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
                return (StatusCode::UNAUTHORIZED, "invalid NIST FIPS 204 ML-DSA-65 peer signature").into_response();
            }
            metrics::counter!("haldir_peer_sync_pq_verified_total").increment(1);
        }
    }

    let env: PeerSyncEnvelope = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            warn!(error = %err, "invalid peer sync JSON payload");
            return (StatusCode::BAD_REQUEST, "invalid JSON payload").into_response();
        }
    };
    if env.version != PEER_SYNC_VERSION {
        return (StatusCode::BAD_REQUEST, "unsupported peer sync version").into_response();
    }
    if !is_valid_node_id(&env.origin_node_id) {
        return (StatusCode::BAD_REQUEST, "invalid origin_node_id").into_response();
    }
    let Some(idempotency_key) = parse_hex_32(&env.idempotency_key_hex) else {
        return (StatusCode::BAD_REQUEST, "invalid idempotency_key_hex").into_response();
    };

    let self_id = derive_peer_node_id(&state.node_secret);
    if env.origin_node_id.eq_ignore_ascii_case(&self_id) {
        metrics::counter!("haldir_peer_sync_received_total", "status" => "ignored_self")
            .increment(1);
        return (StatusCode::OK, Json(json!({ "status": "ignored_self" }))).into_response();
    }

    let (max_ttl_secs, shadow_mode, allowlist) = {
        let policy = state.policy();
        (
            policy.classifier.max_ttl_secs,
            policy.shadow_mode,
            policy.allowlist_cidrs.clone(),
        )
    };
    let Some(action) = canonicalize_peer_action(&env.action, max_ttl_secs) else {
        return (StatusCode::BAD_REQUEST, "unsupported peer sync action").into_response();
    };
    let ttl_secs = env.ttl_secs.clamp(1, max_ttl_secs.max(1));
    let now_ms = now_unix_ms();
    let expires_at_ms = env.created_at_ms.saturating_add(ttl_secs.saturating_mul(1_000));
    if now_ms >= expires_at_ms {
        metrics::counter!("haldir_peer_sync_received_total", "status" => "ignored_expired")
            .increment(1);
        return (StatusCode::OK, Json(json!({ "status": "ignored_expired" }))).into_response();
    }

    if !is_peer_sync_action_permitted(&action, &allowlist) {
        metrics::counter!("haldir_peer_sync_received_total", "status" => "skipped_allowlisted")
            .increment(1);
        return (
            StatusCode::OK,
            Json(json!({ "status": "skipped_allowlisted" })),
        )
            .into_response();
    }

    let (actor, containment) = actor_and_containment_for_action(&action, &env.origin_node_id);
    let reason = format!("peer_sync:{}:{}", env.origin_node_id, action.action_kind());

    if shadow_mode {
        metrics::counter!("haldir_peer_sync_received_total", "status" => "shadow").increment(1);
        warn!(
            target: "haldir::audit",
            event_kind = "peer_sync_shadow",
            origin_node_id = %env.origin_node_id,
            action_kind = action.action_kind(),
            reason = %reason,
            "peer-synced ban observed in shadow_mode (not enforced)"
        );
        return (StatusCode::ACCEPTED, Json(json!({ "status": "shadow" }))).into_response();
    }

    let cmd = EnforcementCommand {
        idempotency_key,
        action: action.clone(),
        created_at_ms: env.created_at_ms,
        ttl_secs,
    };
    let audit = AuditRecord {
        timestamp_ms: now_ms,
        actor,
        actor_class: ActorClass::Unknown,
        containment,
        offense_count: 1,
        canary_id: None,
        canary_kind: None,
        action: Some(action.clone()),
        decision: "peer_synced".to_owned(),
        shadow_mode: false,
        reason: reason.clone(),
    };

    state.ban_table.apply(&cmd, now_ms);
    if let Some(store) = state.store.clone()
        && let Err(err) = store.record_peer_sync_durable_async(&cmd, &audit).await
    {
        warn!(error = %err, "failed to persist peer-synced enforcement to SQLite");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to persist peer sync command",
        )
            .into_response();
    }

    metrics::counter!("haldir_peer_sync_received_total", "status" => "applied").increment(1);
    warn!(
        target: "haldir::audit",
        event_kind = "peer_sync_applied",
        origin_node_id = %env.origin_node_id,
        action_kind = action.action_kind(),
        ttl_secs,
        reason = %reason,
        "peer-federated enforcement applied"
    );
    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "applied",
            "origin_node_id": env.origin_node_id,
            "action": action.action_kind(),
            "ttl_secs": ttl_secs,
        })),
    )
        .into_response()
}

fn actor_and_containment_for_action(
    action: &EnforcementAction,
    origin_node_id: &str,
) -> (ActorKey, ContainmentState) {
    match action {
        EnforcementAction::DropIp { ip, .. } => (ActorKey::Ip(*ip), ContainmentState::Blocked),
        EnforcementAction::TarpitIp { actor, .. } => (actor.clone(), ContainmentState::Tarpitted),
        EnforcementAction::DropCidr { cidr, .. } => (
            ActorKey::Workload {
                cluster: "peer".to_owned(),
                namespace: origin_node_id.to_owned(),
                pod: cidr.to_string(),
                pod_ip: Some(cidr.network()),
            },
            ContainmentState::Blocked,
        ),
        EnforcementAction::TarpitCidr { cidr, .. } => (
            ActorKey::Workload {
                cluster: "peer".to_owned(),
                namespace: origin_node_id.to_owned(),
                pod: cidr.to_string(),
                pod_ip: Some(cidr.network()),
            },
            ContainmentState::Tarpitted,
        ),
        _ => (
            ActorKey::Workload {
                cluster: "peer".to_owned(),
                namespace: origin_node_id.to_owned(),
                pod: "unknown".to_owned(),
                pod_ip: None,
            },
            ContainmentState::Tarpitted,
        ),
    }
}

fn is_valid_node_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn parse_hex_32(input: &str) -> Option<[u8; 32]> {
    let trimmed = input.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(*bytes.get(idx * 2)?)?;
        let lo = hex_nibble(*bytes.get(idx * 2 + 1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
