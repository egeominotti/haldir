use std::net::IpAddr;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, ContainmentState, EnforcementAction,
    EnforcementCommand, canonical_ip,
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::admin_guard::verify_required_ingest_hmac;
use crate::http_guards::{body_read_error_response, read_bounded_body};
use crate::persist::{now_unix_ms, record_direct_enforcement_durable, sha256_bytes};
use crate::state::HttpState;

const MAX_INGEST_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_INGEST_TTL_SECS: u64 = 3600;

#[derive(Debug, Deserialize)]
struct IngestCanaryTripRequest {
    #[serde(default)]
    canary_id_hex: Option<String>,
    kind: CanaryKind,
    token: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    actor_ip: Option<IpAddr>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
struct IngestAcceptedResponse {
    status: &'static str,
    canary_id: String,
    token_hash: String,
}

/// Handles HMAC-SHA256 authenticated out-of-band canary trip webhooks (`POST /_haldir/ingest/canary-trip`).
pub(crate) async fn handle_ingest_canary_trip(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let body = match read_bounded_body(body, MAX_INGEST_BODY_BYTES, state.body_read_timeout).await {
        Ok(bytes) => bytes,
        Err(status) => return body_read_error_response(status),
    };
    if let Err(resp) = verify_required_ingest_hmac(
        &state,
        &headers,
        "POST",
        "/_haldir/ingest/canary-trip",
        &body,
        "external canary ingest secret not configured",
    ) {
        return resp;
    }

    let payload: IngestCanaryTripRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            warn!(error = %err, "invalid external canary trip payload");
            return (StatusCode::BAD_REQUEST, "invalid JSON payload").into_response();
        }
    };
    if payload.token.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "token must not be empty").into_response();
    }

    let token_hash = sha256_bytes(payload.token.trim().as_bytes());
    let canary_id = match payload.canary_id_hex.as_deref() {
        Some(hex) => match parse_canary_id_hex(hex) {
            Some(id) => id,
            None => return (StatusCode::BAD_REQUEST, "invalid canary_id_hex").into_response(),
        },
        None => {
            let mut id = [0u8; 8];
            id.copy_from_slice(&token_hash[..8]);
            CanaryId(id)
        }
    };

    let (max_ttl_secs, shadow_mode, ip_allowlisted) = {
        let policy = state.policy();
        let allowlisted = payload
            .actor_ip
            .map(canonical_ip)
            .is_some_and(|ip| policy.is_allowlisted(ip));
        (policy.classifier.max_ttl_secs, policy.shadow_mode, allowlisted)
    };
    let now_ms = now_unix_ms();
    let ttl_secs = payload
        .ttl_secs
        .unwrap_or(DEFAULT_INGEST_TTL_SECS)
        .max(1)
        .min(max_ttl_secs);
    let epoch_window = now_ms / (ttl_secs.saturating_mul(1_000).max(1));
    let source = payload
        .source
        .unwrap_or_else(|| "external_ingest".to_owned());

    let (status, containment, decision, reason) = if shadow_mode {
        let reason = format!("shadow_external_canary_ingest:{source}");
        ("shadow_audit_only", ContainmentState::Monitored, "audit_only", reason)
    } else {
        let reason = format!("external_canary_ingest:{source}");
        ("accepted", ContainmentState::Blocked, "revoke_and_block", reason)
    };

    let mut cmds = Vec::with_capacity(2);
    if shadow_mode {
        let action = EnforcementAction::AuditOnly { reason: reason.clone() };
        cmds.push(EnforcementCommand::new(action, Some(canary_id), now_ms / 60_000, now_ms, 0));
    } else {
        cmds.push(EnforcementCommand::new(
            EnforcementAction::RevokeCredential { canary_id, token_hash },
            Some(canary_id),
            epoch_window,
            now_ms,
            ttl_secs,
        ));
    }

    let actor_key = match payload.actor_ip.map(canonical_ip) {
        Some(ip) => {
            if !ip_allowlisted && !shadow_mode {
                cmds.push(EnforcementCommand::new(
                    EnforcementAction::DropIp { ip, ttl_secs },
                    Some(canary_id),
                    epoch_window,
                    now_ms,
                    ttl_secs,
                ));
            }
            ActorKey::Ip(ip)
        }
        None => ActorKey::Workload {
            cluster: "external".to_owned(),
            namespace: "ingest".to_owned(),
            pod: source.clone(),
            pod_ip: None,
        },
    };

    let audit = AuditRecord {
        timestamp_ms: now_ms,
        actor: actor_key.clone(),
        actor_class: ActorClass::Unknown,
        containment,
        offense_count: 1,
        canary_id: Some(canary_id),
        canary_kind: Some(payload.kind),
        action: cmds.first().map(|c| c.action.clone()),
        decision: decision.to_owned(),
        shadow_mode,
        reason,
    };

    if let Err(err) = record_direct_enforcement_durable(
        &state,
        actor_key,
        canary_id,
        payload.kind,
        token_hash,
        &source,
        cmds,
        audit,
        None,
        None,
    )
    .await
    {
        warn!(error = %err, "failed to persist ingested canary trip");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to persist canary trip",
        )
            .into_response();
    }
    metrics::counter!("haldir_ingest_canary_trips_total").increment(1);

    (
        StatusCode::ACCEPTED,
        Json(IngestAcceptedResponse {
            status,
            canary_id: encode_hex(&canary_id.0),
            token_hash: encode_hex(&token_hash),
        }),
    )
        .into_response()
}

fn parse_canary_id_hex(input: &str) -> Option<CanaryId> {
    let trimmed = input.trim();
    if trimmed.len() != 16 {
        return None;
    }
    let mut out = [0u8; 8];
    let (chunks, _) = trimmed.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(CanaryId(out))
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
