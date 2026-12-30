#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Cilium Tetragon signal ingestor (JSONL file/stream & `tonic` gRPC `FineGuidanceSensors/GetEvents`)
//! correlating kernel canary and `Sigkill` events into `haldir-core`, `BanTable`, and `SqliteStore`.

mod coalesce;
pub mod grpc_stream;
pub mod json_stream;
pub mod mapper;
mod sink;

/// Generated protobuf/gRPC types for the minimal Cilium Tetragon wire schema.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::all)]
pub mod pb {
    tonic::include_proto!("tetragon");
}

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use haldir_core::{
    ActorState, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, CoreEffect,
    EnforcementCommand, HaldirConfig, Observation, VirtualTimestamp, evaluate,
};
use haldir_enforce::{BanTable, save_trip_later};
use haldir_storage::{SqliteStore, StorageError, TripToSave};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use grpc_stream::{GrpcBackoffConfig, GrpcStreamIngestor};
pub use json_stream::JsonStreamIngestor;
pub use mapper::{
    MappedTetragonEvent, ProcessForensics, TetragonFilterConfig, map_json_event,
    map_json_event_with_forensics, map_proto_event, map_proto_event_with_forensics,
};
pub use sink::{CorePipelineSink, TetragonReloadHandle};

use coalesce::StoredTrip;

const KERNEL_RULE_DOMAIN: &[u8] = b"haldir-kernel-rule-v1\0";

/// Errors returned by Tetragon mappers, stream ingestors, and the correlation pipeline.
#[derive(Debug, Error)]
pub enum TetragonError {
    #[error("failed to parse Tetragon JSON event: {0}")]
    Json(#[from] serde_json::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid gRPC endpoint `{endpoint}`: {reason}")]
    InvalidEndpoint { endpoint: String, reason: String },
    #[error("gRPC transport error: {0}")]
    GrpcTransport(#[from] tonic::transport::Error),
    #[error("gRPC stream status error: {0}")]
    GrpcStatus(#[from] tonic::Status),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("sink error: {0}")]
    Sink(String),
    #[error("unsupported observation type for Tetragon pipeline")]
    UnsupportedObservation,
}

/// Counters emitted when a JSONL or gRPC ingestor stops or reaches EOF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IngestStats {
    pub events_seen: u64,
    /// Events found in the log that were too old to act upon.
    pub events_skipped: u64,
    pub observations_emitted: u64,
    pub parse_errors: u64,
    pub sink_errors: u64,
    pub reconnects: u64,
}

/// Object-safe async sink receiving mapped [`Observation`]s from Tetragon ingestors.
pub trait ObservationSink: Send + Sync {
    fn handle<'a>(
        &'a self,
        obs: Observation,
    ) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>>;

    /// Handles a mapped event alongside process forensic metadata (`binary`, `pid`, `uid`).
    fn handle_mapped<'a>(
        &'a self,
        event: MappedTetragonEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
        self.handle(event.observation)
    }
}

impl<T: ObservationSink + ?Sized> ObservationSink for Arc<T> {
    fn handle<'a>(
        &'a self,
        obs: Observation,
    ) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
        (**self).handle(obs)
    }

    fn handle_mapped<'a>(
        &'a self,
        event: MappedTetragonEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
        (**self).handle_mapped(event)
    }
}

/// Clock callback returning current unix epoch milliseconds.
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Evaluates a Tetragon [`Observation::KernelCanaryTripped`] (or the
/// [`Observation::KernelPolicyReported`] of a detect-only policy) through `haldir-core::evaluate`,
/// persists updated actor state + trip + idempotent outbox command + audit record atomically
/// into [`SqliteStore`], and then applies emitted commands into [`BanTable`].
pub async fn process_observation(
    obs: Observation,
    policy: &HaldirConfig,
    ban_table: &Arc<BanTable>,
    store: &SqliteStore,
    now_ms: u64,
) -> Result<Vec<CoreEffect>, TetragonError> {
    process_mapped_event(
        MappedTetragonEvent {
            observation: obs,
            forensics: ProcessForensics::default(),
        },
        policy,
        ban_table,
        store,
        now_ms,
    )
    .await
}

/// Evaluates a [`MappedTetragonEvent`], enriches emitted audit reasons with forensic process
/// metadata (`binary`, `pid`, `uid`), persists atomically to [`SqliteStore`], and updates
/// [`BanTable`].
pub async fn process_mapped_event(
    event: MappedTetragonEvent,
    policy: &HaldirConfig,
    ban_table: &Arc<BanTable>,
    store: &SqliteStore,
    now_ms: u64,
) -> Result<Vec<CoreEffect>, TetragonError> {
    let (effects, _) = process_and_store(event, policy, ban_table, store, now_ms).await?;
    Ok(effects)
}

/// [`process_mapped_event`], also returning the rows written so that repeats can refer to them.
pub(crate) async fn process_and_store(
    event: MappedTetragonEvent,
    policy: &HaldirConfig,
    ban_table: &Arc<BanTable>,
    store: &SqliteStore,
    now_ms: u64,
) -> Result<(Vec<CoreEffect>, Option<StoredTrip>), TetragonError> {
    let MappedTetragonEvent {
        observation: obs,
        forensics,
    } = event;

    let (actor_key, rule) = match &obs {
        Observation::KernelCanaryTripped { workload, rule, .. }
        | Observation::KernelPolicyReported { workload, rule } => (workload.clone(), rule.clone()),
        _ => return Err(TetragonError::UnsupportedObservation),
    };

    let state = unless_passing(store.get_actor_async(&actor_key).await, "state of the actor not read")?
        .flatten()
        .unwrap_or_else(|| ActorState::new(actor_key.clone()));

    let (next_state, mut effects) = evaluate(state, obs, VirtualTimestamp(now_ms), policy);

    let mut cmds: Vec<EnforcementCommand> = Vec::new();
    let mut audit: Option<AuditRecord> = None;
    for effect in &mut effects {
        match effect {
            CoreEffect::EnqueueEnforcement(cmd) => cmds.push(cmd.clone()),
            CoreEffect::EmitAudit(record) => {
                record.reason = format!("{} ({})", record.reason, forensics.describe(&rule));
                audit = Some(record.clone());
            }
            CoreEffect::ForwardUpstream
            | CoreEffect::ServeDecoy { .. }
            | CoreEffect::ServeTarpit
            | CoreEffect::DenyBlocked => {}
        }
    }

    // The ban must not wait for the database: it may be locked for minutes, or the disk full.
    ban_table.apply_batch(&cmds, now_ms);
    unless_passing(store.upsert_actor_async(&next_state).await, "state of the actor not saved")?;

    let mut stored = None;
    if let Some(audit_record) = audit
        && !cmds.is_empty()
        && let Some(primary_action) = audit_record
            .action
            .clone()
            .or_else(|| cmds.first().map(|cmd| cmd.action.clone()))
    {
        let trip = CanaryTripRecord {
            timestamp_ms: now_ms,
            actor: actor_key,
            canary_id: canary_id_from_rule(&rule),
            kind: CanaryKind::Route,
            token_hash: sha256_bytes(rule.as_bytes()),
            source: "tetragon".to_owned(),
            action: primary_action,
            shadow_mode: policy.shadow_mode,
        };
        let saved = store.record_trip_and_enqueue_atomic_async(&trip, &cmds, &audit_record).await;
        if unless_passing(saved, "kernel trip not saved yet; its ban is in force, trying again")?.is_none() {
            let trip = TripToSave { trip: trip.clone(), cmds, audit: audit_record.clone(), offense: None, request: None, given_keys: Vec::new() };
            save_trip_later(ban_table, store, trip);
        }
        stored = Some(StoredTrip { trip, audit: audit_record });
    }

    count_trip(&rule);
    Ok((effects, stored))
}

/// `None`, and a warning, after an error that may be over soon.
fn unless_passing<T>(result: Result<T, StorageError>, trouble: &str) -> Result<Option<T>, StorageError> {
    match result {
        Err(err) if err.is_passing() => {
            tracing::warn!(error = %err, "{trouble}");
            Ok(None)
        }
        done => done.map(Some),
    }
}

/// Counts one event, whether or not it gets a row of its own.
pub(crate) fn count_trip(rule: &str) {
    metrics::counter!("haldir_tetragon_trips_total").increment(1);
    let policy_kind = classify_policy_kind(rule);
    metrics::counter!("haldir_tetragon_policy_trips_total", "kind" => policy_kind).increment(1);
}

fn classify_policy_kind(rule: &str) -> &'static str {
    // Word by word: "enforce" contains "rce" too.
    let mut words = rule.split(|c: char| !c.is_ascii_alphanumeric());
    if words.any(|word| word.eq_ignore_ascii_case("rce")) || rule.contains("webshell") {
        "anti_rce"
    } else if rule.contains("privesc") || rule.contains("setuid") || rule.contains("ptrace") {
        "anti_privesc"
    } else if rule.contains("canary") || rule.contains("deception") {
        "canary"
    } else {
        "other"
    }
}

fn canary_id_from_rule(rule: &str) -> CanaryId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KERNEL_RULE_DOMAIN);
    hasher.update(rule.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn policy_kinds_are_told_apart_by_whole_words() {
        for (rule, kind) in [
            ("haldir-anti-privesc-enforce", "anti_privesc"),
            ("canary-enforce", "canary"),
            ("haldir-anti-rce", "anti_rce"),
            ("haldir-anti-rce-enforce", "anti_rce"),
            ("custom_rce_block", "anti_rce"),
            ("resource-limits", "other"),
        ] {
            assert_eq!(super::classify_policy_kind(rule), kind, "{rule}");
        }
    }
}
