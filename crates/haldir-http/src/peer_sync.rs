use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, ContainmentState, EnforcementAction, EnforcementCommand,
    PEER_AUDIT_PATH, PEER_HEALTH_PATH, PEER_SNAPSHOT_PATH, PEER_UNBAN_PATH,
    bound_peer_ban_lifetime, canonicalize_peer_action, derive_peer_node_id, is_peer_node_revoked,
    is_peer_sync_action_permitted,
};
use haldir_enforce::{
    ApplyOutcome, PEER_SYNC_PATH, PEER_SYNC_VERSION, PeerSyncEnvelope, load_ml_dsa_65_verify_keys,
};
use serde_json::json;
use tracing::warn;

use crate::admin_guard::has_json_content_type;
use crate::admin_ops::handle_healthz;
use crate::http_guards::{body_read_error_response, read_bounded_body};
use crate::peer_auth::{is_valid_node_id, parse_hex_32, verify_peer_request_auth};
use crate::peer_guard::peer_security_guard;
use crate::peer_mesh::{
    handle_peer_audit, handle_peer_health, handle_peer_snapshot, handle_peer_unban,
};
use crate::persist::now_unix_ms;
use crate::state::{HttpError, HttpState};

const MAX_PEER_SYNC_BODY_BYTES: usize = 16 * 1024;

pub(crate) fn load_peer_verify_keys(paths: &[String]) -> Result<Vec<Vec<u8>>, HttpError> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    load_ml_dsa_65_verify_keys(paths).map_err(|err| HttpError::InvalidConfig(err.to_string()))
}

/// Builds the isolated peer-federation listener router (`/peer-sync`, `/peer-unban`,
/// `/peer-snapshot`, `/peer-health`, `/peer-audit`, and `/healthz`), protected by
/// `peer_security_guard`, mandatory `v2` HMAC, optional PQ-mTLS, and optional `ML-DSA-65`.
pub(crate) fn build_peer_router(state: HttpState) -> Router {
    Router::new()
        .route(PEER_SYNC_PATH, post(handle_ingest_peer_sync))
        .route(PEER_UNBAN_PATH, post(handle_peer_unban))
        .route(PEER_SNAPSHOT_PATH, get(handle_peer_snapshot))
        .route(PEER_HEALTH_PATH, get(handle_peer_health))
        .route(PEER_AUDIT_PATH, get(handle_peer_audit))
        .route("/healthz", get(handle_healthz))
        .layer(axum::middleware::from_fn_with_state(state.clone(), peer_security_guard))
        .with_state(state)
}

/// Handles HMAC-v2-authenticated peer-to-peer threat federation (`POST /_haldir/ingest/peer-sync`).
///
/// Guarantees:
/// - Strict `application/json`, `<= 16 KiB`, mandatory `X-Haldir-Timestamp` (+/- 300s) + `v2` HMAC.
/// - Rejects self-originated `origin_node_id` and disallowed node-local actions.
/// - Enforces receiver-local `allowlist_cidrs` (`InvAllowlistProtected`) and `shadow_mode`.
/// - Never lets a ban outlast `max_ttl_secs` counted from now, whatever `created_at_ms` says.
/// - Neither applies nor saves a ban that was lifted here after the peer created it.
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
    if let Err(resp) = verify_peer_request_auth(&state, &headers, "POST", PEER_SYNC_PATH, &body) {
        return resp;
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

    let (max_ttl_secs, shadow_mode, allowlist, revoked_nodes) = {
        let policy = state.policy();
        (
            policy.classifier.max_ttl_secs,
            policy.shadow_mode,
            policy.allowlist_cidrs.clone(),
            policy.http.peer_revoked_node_ids.clone(),
        )
    };
    if is_peer_node_revoked(&env.origin_node_id, &revoked_nodes) {
        metrics::counter!("haldir_peer_sync_revoked_rejected_total", "layer" => "node_id")
            .increment(1);
        return (StatusCode::FORBIDDEN, "peer node_id is revoked").into_response();
    }
    let Some(action) = canonicalize_peer_action(&env.action, max_ttl_secs) else {
        return (StatusCode::BAD_REQUEST, "unsupported peer sync action").into_response();
    };
    let now_ms = now_unix_ms();
    let Some((created_at_ms, ttl_secs)) =
        bound_peer_ban_lifetime(env.created_at_ms, env.ttl_secs, max_ttl_secs, now_ms)
    else {
        metrics::counter!("haldir_peer_sync_received_total", "status" => "ignored_future")
            .increment(1);
        warn!(origin_node_id = %env.origin_node_id, created_at_ms = env.created_at_ms, "ignored a peer ban dated in the future");
        return (StatusCode::OK, Json(json!({ "status": "ignored_future" }))).into_response();
    };
    let expires_at_ms = created_at_ms.saturating_add(ttl_secs.saturating_mul(1_000));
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
        created_at_ms,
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

    // A ban that memory already holds is saved again: the first save may have failed.
    if state.ban_table.apply(&cmd, now_ms) == ApplyOutcome::LiftedByUnban {
        metrics::counter!("haldir_peer_sync_received_total", "status" => "ignored_unbanned")
            .increment(1);
        return (StatusCode::OK, Json(json!({ "status": "ignored_unbanned" }))).into_response();
    }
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
