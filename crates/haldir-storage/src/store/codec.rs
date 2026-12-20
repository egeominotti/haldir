use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{ActorClass, ActorKey, CanaryKind, ContainmentState, canonical_ip};
use rusqlite::Row;
use rusqlite::types::ValueRef;
use serde::de::DeserializeOwned;

use super::{OutboxStatus, StorageError};

pub(super) fn canonical_actor_key(key: &ActorKey) -> ActorKey {
    match key {
        ActorKey::Ip(ip) => ActorKey::Ip(canonical_ip(*ip)),
        ActorKey::Session { ip, fingerprint } => ActorKey::Session {
            ip: canonical_ip(*ip),
            fingerprint: *fingerprint,
        },
        ActorKey::Workload {
            cluster,
            namespace,
            pod,
            pod_ip,
        } => ActorKey::Workload {
            cluster: cluster.clone(),
            namespace: namespace.clone(),
            pod: pod.clone(),
            pod_ip: pod_ip.map(canonical_ip),
        },
    }
}

pub(super) fn serialize_actor_key(key: &ActorKey) -> Result<String, StorageError> {
    Ok(serde_json::to_string(key)?)
}

pub(super) fn u64_to_i64(field: &'static str, value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| StorageError::IntegerOverflow { field, value })
}

pub(super) fn i64_to_u64(
    table: &'static str,
    column: &'static str,
    value: i64,
) -> Result<u64, StorageError> {
    u64::try_from(value).map_err(|_| StorageError::CorruptData {
        table,
        column,
        reason: format!("negative integer '{value}'"),
    })
}

pub(super) fn unix_now_ms_i64() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    i64::try_from(millis).unwrap_or(i64::MAX)
}

pub(super) const fn actor_class_str(class: ActorClass) -> &'static str {
    match class {
        ActorClass::Unknown => "unknown",
        ActorClass::Benign => "benign",
        ActorClass::Scanner => "scanner",
        ActorClass::HumanAttacker => "human_attacker",
        ActorClass::AiAgent => "ai_agent",
    }
}

pub(super) const fn containment_str(state: ContainmentState) -> &'static str {
    match state {
        ContainmentState::PassThrough => "pass_through",
        ContainmentState::Monitored => "monitored",
        ContainmentState::DecoyStateful => "decoy_stateful",
        ContainmentState::Tarpitted => "tarpitted",
        ContainmentState::Blocked => "blocked",
    }
}

pub(super) const fn canary_kind_str(kind: CanaryKind) -> &'static str {
    match kind {
        CanaryKind::Route => "route",
        CanaryKind::BearerToken => "bearer_token",
        CanaryKind::ApiKey => "api_key",
        CanaryKind::AwsAccessKey => "aws_access_key",
        CanaryKind::SshPubKey => "ssh_pub_key",
        CanaryKind::SemanticNonce => "semantic_nonce",
        CanaryKind::McpBaitTool => "mcp_bait_tool",
    }
}

pub(super) fn read_fixed_blob<const N: usize>(
    row: &Row<'_>,
    col: usize,
    table: &'static str,
    column: &'static str,
) -> Result<[u8; N], StorageError> {
    if let ValueRef::Blob(bytes) = row.get_ref(col)? {
        return <[u8; N]>::try_from(bytes).map_err(|_| StorageError::CorruptData {
            table,
            column,
            reason: format!("expected {N} bytes, got {}", bytes.len()),
        });
    }
    let raw: Vec<u8> = row.get(col)?;
    <[u8; N]>::try_from(raw.as_slice()).map_err(|_| StorageError::CorruptData {
        table,
        column,
        reason: format!("expected {N} bytes, got {}", raw.len()),
    })
}

pub(super) fn read_json_col<T: DeserializeOwned>(
    row: &Row<'_>,
    col: usize,
) -> Result<T, StorageError> {
    if let ValueRef::Text(bytes) = row.get_ref(col)?
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        return Ok(serde_json::from_str(text)?);
    }
    let raw: String = row.get(col)?;
    Ok(serde_json::from_str(&raw)?)
}

pub(super) fn read_outbox_status(row: &Row<'_>, col: usize) -> Result<OutboxStatus, StorageError> {
    if let ValueRef::Text(bytes) = row.get_ref(col)?
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        return OutboxStatus::parse(text);
    }
    let raw: String = row.get(col)?;
    OutboxStatus::parse(&raw)
}

pub(super) fn read_canary_kind(row: &Row<'_>, col: usize) -> Result<CanaryKind, StorageError> {
    if let ValueRef::Text(bytes) = row.get_ref(col)?
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        return parse_canary_kind(text);
    }
    let raw: String = row.get(col)?;
    parse_canary_kind(&raw)
}

fn parse_canary_kind(raw: &str) -> Result<CanaryKind, StorageError> {
    match raw {
        "route" => Ok(CanaryKind::Route),
        "bearer_token" => Ok(CanaryKind::BearerToken),
        "api_key" => Ok(CanaryKind::ApiKey),
        "aws_access_key" => Ok(CanaryKind::AwsAccessKey),
        "ssh_pub_key" => Ok(CanaryKind::SshPubKey),
        "semantic_nonce" => Ok(CanaryKind::SemanticNonce),
        "mcp_bait_tool" => Ok(CanaryKind::McpBaitTool),
        other => Err(StorageError::CorruptData {
            table: "canaries",
            column: "kind",
            reason: format!("unknown canary kind '{other}'"),
        }),
    }
}
