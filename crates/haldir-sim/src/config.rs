use std::net::{Ipv4Addr, Ipv6Addr};

use haldir_core::{DeploymentMode, HaldirConfig};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

/// Chaos fault-injection probabilities and timing bounds for a DST run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChaosConfig {
    pub max_jitter_ms: u64,
    pub packet_drop_pct: u8,
    pub reorder_pct: u8,
    pub backend_fault_pct: u8,
    pub llm_fault_pct: u8,
    pub enforcer_outage_pct: u8,
    pub restart_at_fraction_pct: Option<u8>,
}

impl Default for ChaosConfig {
    fn default() -> Self {
        Self {
            max_jitter_ms: 15,
            packet_drop_pct: 3,
            reorder_pct: 12,
            backend_fault_pct: 4,
            llm_fault_pct: 20,
            enforcer_outage_pct: 10,
            restart_at_fraction_pct: Some(50),
        }
    }
}

/// Deterministic simulation configuration consumed by [`crate::run_simulation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimConfig {
    pub seed: u64,
    pub ticks: u64,
    pub mode: DeploymentMode,
    pub chaos: ChaosConfig,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            seed: 1,
            ticks: 1_000,
            mode: DeploymentMode::Inline,
            chaos: ChaosConfig::default(),
        }
    }
}

/// Full deterministic outcome and invariant counters for one simulation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimReport {
    pub seed: u64,
    pub mode: DeploymentMode,
    pub ticks: u64,
    pub events_processed: u64,
    pub restarts: u64,
    pub outbox_enqueued: u64,
    pub outbox_delivered: u64,
    pub outbox_retries: u64,
    pub backend_faults_injected: u64,
    pub llm_faults_injected: u64,
    pub enforcer_outages: u64,
    pub packet_drops: u64,
    pub reordered_events: u64,
    pub tier0_calls: u64,
    pub tier1_calls: u64,
    pub tier2_calls: u64,
    pub ai_steps_drained: u64,
    pub tarpit_responses_checked: u64,
    pub vfs_overlays_recovered: u64,
    pub actors_recovered: u64,
    pub delivered_revocations_rehydrated: u64,
    pub tarpit_shed_count: u64,
    pub inline_during_tarpit_saturation: u64,
    pub max_tarpit_in_use_observed: usize,
    pub max_inline_in_use_observed: usize,
    pub canary_trips: u64,
    pub benign_false_positives: u64,
    pub allowlist_violations: u64,
    pub lost_bans: u64,
    pub budget_violations: u64,
    /// Of the permit model of the simulator, not of `haldir-http`.
    pub bulkhead_violations: u64,
    pub passive_violations: u64,
    pub tarpit_coherence_violations: u64,
    pub fail_open_violations: u64,
    pub undelivered_outbox_after_recovery: u64,
    pub state_digest: [u8; 32],
}

impl SimReport {
    pub(crate) fn new(cfg: SimConfig) -> Self {
        Self {
            seed: cfg.seed,
            mode: cfg.mode,
            ticks: cfg.ticks,
            events_processed: 0,
            restarts: 0,
            outbox_enqueued: 0,
            outbox_delivered: 0,
            outbox_retries: 0,
            backend_faults_injected: 0,
            llm_faults_injected: 0,
            enforcer_outages: 0,
            packet_drops: 0,
            reordered_events: 0,
            tier0_calls: 0,
            tier1_calls: 0,
            tier2_calls: 0,
            ai_steps_drained: 0,
            tarpit_responses_checked: 0,
            vfs_overlays_recovered: 0,
            actors_recovered: 0,
            delivered_revocations_rehydrated: 0,
            tarpit_shed_count: 0,
            inline_during_tarpit_saturation: 0,
            max_tarpit_in_use_observed: 0,
            max_inline_in_use_observed: 0,
            canary_trips: 0,
            benign_false_positives: 0,
            allowlist_violations: 0,
            lost_bans: 0,
            budget_violations: 0,
            bulkhead_violations: 0,
            passive_violations: 0,
            tarpit_coherence_violations: 0,
            fail_open_violations: 0,
            undelivered_outbox_after_recovery: 0,
            state_digest: [0u8; 32],
        }
    }
}

/// Aggregated summary across a multi-seed DST campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiSeedSummary {
    pub start_seed: u64,
    pub seeds_run: u64,
    pub inline_seeds: u64,
    pub standalone_seeds: u64,
    pub ticks_per_seed: u64,
    pub total_events: u64,
    pub total_restarts: u64,
    pub total_outbox_delivered: u64,
    pub total_backend_faults_injected: u64,
    pub total_llm_faults_injected: u64,
    pub total_enforcer_outages: u64,
    pub total_packet_drops: u64,
    pub total_reordered_events: u64,
    pub total_delivered_revocations_rehydrated: u64,
    pub total_tarpit_shed: u64,
    pub total_inline_during_tarpit_saturation: u64,
    pub max_tarpit_in_use_observed: usize,
    pub max_inline_in_use_observed: usize,
    pub benign_false_positives: u64,
    pub allowlist_violations: u64,
    pub lost_bans: u64,
    pub budget_violations: u64,
    /// Of the permit model of the simulator, not of `haldir-http`.
    pub bulkhead_violations: u64,
    pub passive_violations: u64,
    pub tarpit_coherence_violations: u64,
    pub fail_open_violations: u64,
    pub undelivered_outbox_after_recovery: u64,
    pub aggregate_digest: [u8; 32],
}

/// Builds the default allowlist containing IPv4 `10.0.0.0/8` and IPv4-mapped `::ffff:10.0.0.0/104`.
pub(crate) fn sim_allowlist() -> Result<Vec<IpNet>, String> {
    let v4 = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8)
        .map_err(|err| format!("invalid v4 allowlist net: {err}"))?;
    let v6_base = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0);
    let v6 = Ipv6Net::new(v6_base, 104)
        .map_err(|err| format!("invalid v6 mapped allowlist net: {err}"))?;
    Ok(vec![IpNet::V4(v4), IpNet::V6(v6)])
}

/// Constructs a validated [`HaldirConfig`] exercising real enforcement in `mode`.
pub(crate) fn build_sim_policy(seed: u64, mode: DeploymentMode) -> Result<HaldirConfig, String> {
    let mut policy = HaldirConfig {
        mode,
        shadow_mode: false,
        allowlist_cidrs: sim_allowlist()?,
        nat_safe_inline_blocking: mode == DeploymentMode::Inline && seed.is_multiple_of(3),
        ..HaldirConfig::default()
    };
    policy.enforce.outbox_max_attempts = 20;
    policy.enforce.outbox_initial_backoff_ms = 50;
    policy.enforce.outbox_max_backoff_ms = 200;
    policy.router.max_concurrent_llm_tier1 = 4;
    policy.router.max_concurrent_llm_tier2 = 1;
    policy.router.max_session_tokens_tier1 = 4_096;
    policy.router.max_session_tokens_tier2 = 8_192;
    policy.router.tier2_min_turn_depth = 4;
    policy
        .validate()
        .map_err(|err| format!("policy validation failed: {err}"))?;
    Ok(policy)
}
