#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Multi-layer enforcement bus, lock-free `BanTable`, HMAC + post-quantum `ML-DSA-65`
//! webhook delivery, `nftables`/`pf` driver, Linux Aya XDP driver, and transactional
//! SQLite outbox worker.

mod attempt;
pub mod ban_table;
mod clock;
mod entries;
mod event_share;
pub mod firewall;
mod firewall_nft;
pub mod pq_sign;
mod release;
mod restore;
mod round;
mod save;
mod signing_secrets;
pub mod sinks;
pub mod threat_intel_sync;
mod time_left;
mod together;
pub mod webhook;
pub mod worker;
pub mod xdp;

use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use haldir_storage::StorageError;
use ipnet::IpNet;
use thiserror::Error;
use tracing::info;

pub use haldir_ebpf_common::XdpStats;
pub use ban_table::{
    ActiveBanInfo, ApplyOutcome, BanTable, BanVerdict, LocalBanEnforcer, RemainingBans,
};
pub use entries::{Answers, EntryKeeper, Release, StillBanned};
pub use firewall::FirewallCommandEnforcer;
pub use firewall_nft::render_nft_bootstrap;
pub use pq_sign::{
    ML_DSA_65_CONTEXT, ML_DSA_65_PEER_CONTEXT, ML_DSA_65_PK_LEN, PqSigningKeyPair,
    build_peer_v2_signing_payload, compute_peer_ml_dsa_65_header, load_ml_dsa_65_verify_keys,
    verify_ml_dsa_65, verify_ml_dsa_65_with_context, verify_peer_ml_dsa_65_header,
};
pub use release::{NotLifted, ReleaseDesk};
pub use restore::KernelSwitch;
pub use save::{save_trip, save_trip_later};
pub use signing_secrets::OutboundSecrets;
pub use sinks::{
    AlertFormat, AlertSinkEnforcer, CloudflareListEnforcer, CrowdSecLapiEnforcer,
    DEFAULT_CLOUDFLARE_API_BASE_URL, HEADER_TIMESTAMP, PEER_SYNC_PATH, PEER_SYNC_VERSION,
    PeerCallOutcome, PeerMeshClient, PeerSyncEnforcer, PeerSyncEnvelope, PeerTlsClientConfig,
    compute_v2_hmac_header,
};
pub use threat_intel_sync::{ThreatIntelSyncStats, ThreatIntelSyncWorker};
pub use webhook::{
    HEADER_IDEMPOTENCY_KEY, HEADER_SIGNATURE_256, HEADER_SIGNATURE_ML_DSA_65, WebhookEnforcer,
    WebhookEnforcerConfig, compute_hmac_sha256_header, verify_hmac_sha256_header,
};
pub use worker::{BackoffConfig, OutboxStats, OutboxWorker};
pub use xdp::{XdpMapKey, XdpMapUpdate, XdpMapWrite, plan_xdp_update};

#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub use xdp::EbpfXdpEnforcer;

/// Errors returned by enforcement drivers and outbox coordination.
#[derive(Debug, Error)]
pub enum EnforceError {
    #[error("invalid enforcement configuration: {0}")]
    InvalidConfig(String),
    #[error("post-quantum signature error: {0}")]
    PqSignature(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("webhook transport error: {0}")]
    Transport(String),
    #[error("webhook returned HTTP {status}: {body_preview}")]
    WebhookStatus { status: u16, body_preview: String },
    #[error("firewall command `{program}` failed: {reason}")]
    FirewallCommand { program: &'static str, reason: String },
    #[error("ebpf map error: {0}")]
    Ebpf(String),
    /// The target is busy, for example with a change that somebody else has asked for. Neither it nor the
    /// command is to blame, so [`OutboxWorker`] does not count the attempt.
    #[error("not possible yet: {0}")]
    TryLater(String),
    #[error("timed out after {0}ms")]
    TimedOut(u128),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
}

/// Object-safe enforcement driver interface executed by [`OutboxWorker`].
pub trait Enforcer: Send + Sync {
    /// Stable driver name emitted in structured logs and error reports.
    fn name(&self) -> &'static str;

    /// Executes a durable [`EnforcementCommand`] idempotently.
    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>>;

    /// Atomically updates defense-in-depth allowlist CIDRs on hot-reload (`SIGHUP`).
    fn replace_allowlist(&self, _allowlist: &[IpNet]) {}

    /// Replaces the keys that sign this driver's outgoing requests on hot-reload (`SIGHUP`).
    fn replace_secrets(&self, _secrets: OutboundSecrets<'_>) {}

    /// Whether the target counts the time of a ban from the moment it is told, like a kernel set.
    /// [`OutboxWorker`] then passes the command as if issued at delivery, for the time it has left,
    /// and does so before it asks the enforcers that are not on this host.
    fn anchors_ttl_at_delivery(&self) -> bool {
        false
    }

    /// Whether a retry runs this driver again although it already accepted the command. Only for
    /// drivers that change nothing outside this process, where a repetition cannot be seen.
    fn repeats_on_retry(&self) -> bool {
        false
    }

    /// This driver as one whose target keeps entries, which an unban has to take back.
    fn entries(&self) -> Option<&dyn EntryKeeper> {
        None
    }

    /// Removes entries that are over from a target that does not do so by itself. Called about once
    /// a minute, off the async runtime.
    fn purge_expired(&self) {}

    /// Reads aggregated kernel XDP packet telemetry when this driver is an active XDP enforcer.
    fn xdp_stats(&self) -> Option<XdpStats> {
        None
    }
}

/// Non-mutating enforcement driver that emits structured audit logs only.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuditOnlyEnforcer;

impl Enforcer for AuditOnlyEnforcer {
    fn name(&self) -> &'static str {
        "audit_only"
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(async move {
            let (client_ip, session_fp, target_summary) = match &cmd.action {
                EnforcementAction::DropIp { ip, .. } => {
                    let ip = canonical_ip(*ip);
                    (Some(ip), None, ip.to_string())
                }
                EnforcementAction::DropCidr { cidr, .. }
                | EnforcementAction::TarpitCidr { cidr, .. } => {
                    let canon = ban_table::canonicalize_net(*cidr).trunc();
                    (None, None, canon.to_string())
                }
                EnforcementAction::TarpitIp { actor, .. } => match actor {
                    ActorKey::Ip(ip) => {
                        let ip = canonical_ip(*ip);
                        (Some(ip), None, ip.to_string())
                    }
                    ActorKey::Session { ip, fingerprint } => {
                        let ip = canonical_ip(*ip);
                        let fp = encode_hex_lower(fingerprint);
                        let summary = format!("session:{ip}:{}", encode_hex_lower(&fingerprint[..4]));
                        (Some(ip), Some(fp), summary)
                    }
                    ActorKey::Workload {
                        cluster,
                        namespace,
                        pod,
                        pod_ip,
                    } => (
                        pod_ip.map(canonical_ip),
                        None,
                        format!("{cluster}/{namespace}/{pod}"),
                    ),
                },
                EnforcementAction::RevokeCredential {
                    canary_id,
                    token_hash,
                } => (
                    None,
                    None,
                    format!(
                        "canary:{}:{}",
                        encode_hex_lower(&canary_id.0),
                        encode_hex_lower(&token_hash[..8])
                    ),
                ),
                EnforcementAction::IsolateWorkload {
                    cluster,
                    namespace,
                    pod,
                    pod_ip,
                } => (
                    pod_ip.map(canonical_ip),
                    None,
                    format!("{cluster}/{namespace}/{pod}"),
                ),
                EnforcementAction::AuditOnly { reason } => (None, None, reason.clone()),
            };

            info!(
                event_kind = "enforcement_audit_only",
                enforcer = self.name(),
                idempotency_key = %encode_hex_lower(&cmd.idempotency_key),
                action_kind = cmd.action.action_kind(),
                action_tag = cmd.action.discriminant(),
                client_ip = client_ip.map(tracing::field::display),
                session_fp = session_fp.as_deref(),
                enforcement_target = %target_summary,
                created_at_ms = cmd.created_at_ms,
                ttl_secs = cmd.ttl_secs,
                "audit-only enforcement directive recorded"
            );
            Ok(())
        })
    }
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
