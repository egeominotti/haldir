#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Deterministic Simulation Testing (DST) engine and Honeyval-style adversarial benchmark
//! exercising real `haldir-core` state machines, `haldir-enforce::BanTable`, and
//! `haldir-storage::SqliteStore` WAL persistence inside a single-threaded virtual clock loop.

pub mod actors;
mod actors_stimulus;
pub mod chaos;
pub mod clock;
pub mod config;
pub mod honeyval;
pub mod oracle;
pub mod world;
mod world_bans;
mod world_ops;
mod world_recovery;
mod world_surface;

use haldir_core::DeploymentMode;
use haldir_storage::StorageError;
use thiserror::Error;

pub use actors::{ActorRole, ActorStimulus, SimActor};
pub use chaos::ChaosEngine;
pub use clock::{EventQueue, SimClock, SimEvent};
pub use config::{ChaosConfig, MultiSeedSummary, SimConfig, SimReport};
pub use honeyval::{HoneyvalReport, run_honeyval_benchmark};
pub use oracle::{InvariantOracle, InvariantViolation, OracleSnapshot};
pub use world::SimWorld;

/// Top-level error type returned by benchmark and simulation helper entrypoints.
#[derive(Debug, Error)]
pub enum SimError {
    #[error(transparent)]
    Invariant(#[from] InvariantViolation),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("simulation configuration error: {0}")]
    Config(String),
}

/// Executes one 100% deterministic simulation run for `cfg`.
pub fn run_simulation(cfg: SimConfig) -> Result<SimReport, InvariantViolation> {
    SimWorld::new(cfg)?.run()
}

/// Executes `count` deterministic seeds starting at `start_seed`, alternating `Inline` and
/// `Standalone` deployment modes so even counts split cleanly 50/50.
pub fn run_multi_seed(
    start_seed: u64,
    count: u64,
    ticks: u64,
) -> Result<MultiSeedSummary, InvariantViolation> {
    let mut summary = MultiSeedSummary {
        start_seed,
        seeds_run: 0,
        inline_seeds: 0,
        standalone_seeds: 0,
        ticks_per_seed: ticks,
        total_events: 0,
        total_restarts: 0,
        total_outbox_delivered: 0,
        total_backend_faults_injected: 0,
        total_llm_faults_injected: 0,
        total_enforcer_outages: 0,
        total_packet_drops: 0,
        total_reordered_events: 0,
        total_delivered_revocations_rehydrated: 0,
        total_tarpit_shed: 0,
        total_inline_during_tarpit_saturation: 0,
        max_tarpit_in_use_observed: 0,
        max_inline_in_use_observed: 0,
        benign_false_positives: 0,
        allowlist_violations: 0,
        lost_bans: 0,
        budget_violations: 0,
        bulkhead_violations: 0,
        passive_violations: 0,
        tarpit_coherence_violations: 0,
        fail_open_violations: 0,
        undelivered_outbox_after_recovery: 0,
        aggregate_digest: [0u8; 32],
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(&start_seed.to_le_bytes());
    hasher.update(&count.to_le_bytes());
    hasher.update(&ticks.to_le_bytes());

    for offset in 0..count {
        let seed = start_seed.saturating_add(offset);
        let mode = if offset.is_multiple_of(2) {
            DeploymentMode::Inline
        } else {
            DeploymentMode::Standalone
        };
        let report = run_simulation(SimConfig {
            seed,
            ticks,
            mode,
            chaos: ChaosConfig::default(),
        })?;
        summary.seeds_run = summary.seeds_run.saturating_add(1);
        match mode {
            DeploymentMode::Inline => summary.inline_seeds = summary.inline_seeds.saturating_add(1),
            DeploymentMode::Standalone | DeploymentMode::ForwardAuth => {
                summary.standalone_seeds = summary.standalone_seeds.saturating_add(1);
            }
        }
        summary.total_events = summary.total_events.saturating_add(report.events_processed);
        summary.total_restarts = summary.total_restarts.saturating_add(report.restarts);
        summary.total_outbox_delivered = summary
            .total_outbox_delivered
            .saturating_add(report.outbox_delivered);
        summary.total_backend_faults_injected = summary
            .total_backend_faults_injected
            .saturating_add(report.backend_faults_injected);
        summary.total_llm_faults_injected = summary
            .total_llm_faults_injected
            .saturating_add(report.llm_faults_injected);
        summary.total_enforcer_outages = summary
            .total_enforcer_outages
            .saturating_add(report.enforcer_outages);
        summary.total_packet_drops = summary
            .total_packet_drops
            .saturating_add(report.packet_drops);
        summary.total_reordered_events = summary
            .total_reordered_events
            .saturating_add(report.reordered_events);
        summary.total_delivered_revocations_rehydrated = summary
            .total_delivered_revocations_rehydrated
            .saturating_add(report.delivered_revocations_rehydrated);
        summary.total_tarpit_shed = summary
            .total_tarpit_shed
            .saturating_add(report.tarpit_shed_count);
        summary.total_inline_during_tarpit_saturation = summary
            .total_inline_during_tarpit_saturation
            .saturating_add(report.inline_during_tarpit_saturation);
        summary.max_tarpit_in_use_observed = summary
            .max_tarpit_in_use_observed
            .max(report.max_tarpit_in_use_observed);
        summary.max_inline_in_use_observed = summary
            .max_inline_in_use_observed
            .max(report.max_inline_in_use_observed);
        summary.benign_false_positives = summary
            .benign_false_positives
            .saturating_add(report.benign_false_positives);
        summary.allowlist_violations = summary
            .allowlist_violations
            .saturating_add(report.allowlist_violations);
        summary.lost_bans = summary.lost_bans.saturating_add(report.lost_bans);
        summary.budget_violations = summary
            .budget_violations
            .saturating_add(report.budget_violations);
        summary.bulkhead_violations = summary
            .bulkhead_violations
            .saturating_add(report.bulkhead_violations);
        summary.passive_violations = summary
            .passive_violations
            .saturating_add(report.passive_violations);
        summary.tarpit_coherence_violations = summary
            .tarpit_coherence_violations
            .saturating_add(report.tarpit_coherence_violations);
        summary.fail_open_violations = summary
            .fail_open_violations
            .saturating_add(report.fail_open_violations);
        summary.undelivered_outbox_after_recovery = summary
            .undelivered_outbox_after_recovery
            .saturating_add(report.undelivered_outbox_after_recovery);
        hasher.update(&report.state_digest);
    }

    summary.aggregate_digest = *hasher.finalize().as_bytes();
    Ok(summary)
}
