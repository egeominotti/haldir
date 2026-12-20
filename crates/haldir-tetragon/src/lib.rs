#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Cilium Tetragon signal ingestor (JSONL file/stream & `tonic` gRPC `FineGuidanceSensors/GetEvents`)
//! correlating kernel canary and `Sigkill` events into `haldir-core`, `BanTable`, and `SqliteStore`.

pub mod grpc_stream;
pub mod json_stream;
pub mod mapper;

/// Generated protobuf/gRPC types for the minimal Cilium Tetragon wire schema.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::all)]
pub mod pb {
    tonic::include_proto!("tetragon");
}

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorState, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, CoreEffect,
    EnforcementCommand, HaldirConfig, Observation, VirtualTimestamp, evaluate,
};
use haldir_enforce::BanTable;
use haldir_storage::{SqliteStore, StorageError};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use grpc_stream::{GrpcBackoffConfig, GrpcStreamIngestor};
pub use json_stream::JsonStreamIngestor;
pub use mapper::{
    MappedTetragonEvent, ProcessForensics, TetragonFilterConfig, map_json_event,
    map_json_event_with_forensics, map_proto_event, map_proto_event_with_forensics,
};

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

/// Evaluates a Tetragon [`Observation::KernelCanaryTripped`] through `haldir-core::evaluate`,
/// persists updated actor state + trip + idempotent outbox command + audit record atomically
/// into [`SqliteStore`], and then applies emitted commands into [`BanTable`].
pub async fn process_observation(
    obs: Observation,
    policy: &HaldirConfig,
    ban_table: &BanTable,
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
    ban_table: &BanTable,
    store: &SqliteStore,
    now_ms: u64,
) -> Result<Vec<CoreEffect>, TetragonError> {
    let MappedTetragonEvent {
        observation: obs,
        forensics,
    } = event;

    let (actor_key, rule) = match &obs {
        Observation::KernelCanaryTripped { workload, rule, .. } => {
            (workload.clone(), rule.clone())
        }
        _ => return Err(TetragonError::UnsupportedObservation),
    };

    let state = store
        .get_actor_async(&actor_key)
        .await?
        .unwrap_or_else(|| ActorState::new(actor_key.clone()));

    let (next_state, mut effects) = evaluate(state, obs, VirtualTimestamp(now_ms), policy);
    let forensic_tag = forensics.format_summary();

    let mut cmds: Vec<EnforcementCommand> = Vec::new();
    let mut audit: Option<AuditRecord> = None;
    for effect in &mut effects {
        match effect {
            CoreEffect::EnqueueEnforcement(cmd) => cmds.push(cmd.clone()),
            CoreEffect::EmitAudit(record) => {
                if let Some(tag) = &forensic_tag {
                    record.reason = format!("{} ({tag})", record.reason);
                }
                audit = Some(record.clone());
            }
            CoreEffect::ForwardUpstream
            | CoreEffect::ServeDecoy { .. }
            | CoreEffect::ServeTarpit
            | CoreEffect::DenyBlocked => {}
        }
    }

    store.upsert_actor_async(&next_state).await?;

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
        store
            .record_trip_and_enqueue_atomic_async(&trip, &cmds, &audit_record)
            .await?;
    }

    // Apply in-memory fast-path rules only after durable SQLite persistence succeeds.
    ban_table.apply_batch(&cmds, now_ms);

    metrics::counter!("haldir_tetragon_trips_total").increment(1);
    Ok(effects)
}

/// Ready-to-wire [`ObservationSink`] connecting Tetragon ingestors to `haldir-core`,
/// [`BanTable`], and [`SqliteStore`].
#[derive(Clone)]
pub struct CorePipelineSink {
    policy: HaldirConfig,
    ban_table: Arc<BanTable>,
    store: SqliteStore,
    clock: ClockFn,
    serialize_mu: Arc<tokio::sync::Mutex<()>>,
}

impl CorePipelineSink {
    /// Creates a [`CorePipelineSink`] stamped with wall-clock unix epoch milliseconds.
    pub fn new(policy: HaldirConfig, ban_table: Arc<BanTable>, store: SqliteStore) -> Self {
        Self::with_clock(policy, ban_table, store, Arc::new(current_unix_ms))
    }

    /// Creates a [`CorePipelineSink`] using a caller-supplied clock (useful for deterministic tests).
    pub fn with_clock(
        policy: HaldirConfig,
        ban_table: Arc<BanTable>,
        store: SqliteStore,
        clock: ClockFn,
    ) -> Self {
        Self {
            policy,
            ban_table,
            store,
            clock,
            serialize_mu: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

impl ObservationSink for CorePipelineSink {
    fn handle<'a>(
        &'a self,
        obs: Observation,
    ) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
        Box::pin(async move {
            let _guard = self.serialize_mu.lock().await;
            let now_ms = (self.clock)();
            let _ = process_observation(obs, &self.policy, &self.ban_table, &self.store, now_ms)
                .await?;
            Ok(())
        })
    }

    fn handle_mapped<'a>(
        &'a self,
        event: MappedTetragonEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
        Box::pin(async move {
            let _guard = self.serialize_mu.lock().await;
            let now_ms = (self.clock)();
            let _ = process_mapped_event(event, &self.policy, &self.ban_table, &self.store, now_ms)
                .await?;
            Ok(())
        })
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

fn current_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}
