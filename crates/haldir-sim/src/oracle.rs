use haldir_storage::StoreCounts;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Reproducible safety, budget, bulkhead, passive-only, or persistence invariant failure.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[error("invariant `{invariant}` violated at seed={seed}, tick={tick}: {detail}")]
pub struct InvariantViolation {
    pub seed: u64,
    pub tick: u64,
    pub invariant: String,
    pub detail: String,
}

impl InvariantViolation {
    pub fn new(seed: u64, tick: u64, invariant: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            seed,
            tick,
            invariant: invariant.into(),
            detail: detail.into(),
        }
    }
}

/// Point-in-time state snapshot inspected by [`InvariantOracle::check_tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OracleSnapshot {
    pub seed: u64,
    pub tick: u64,
    pub allowlisted_blocked: bool,
    pub benign_blocked: bool,
    pub active_t1: usize,
    pub max_t1: usize,
    pub active_t2: usize,
    pub max_t2: usize,
    pub scanner_llm_spend: u64,
    pub tarpit_in_use: usize,
    pub max_tarpit: usize,
    pub inline_available: usize,
    pub max_inline: usize,
    pub passive_violation: bool,
}

/// Continuous oracle asserted after every simulation tick and final recovery drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InvariantOracle {
    pub benign_false_positives: u64,
    pub allowlist_violations: u64,
    pub budget_violations: u64,
    pub bulkhead_violations: u64,
    pub passive_violations: u64,
    pub undelivered_outbox_after_recovery: u64,
}

impl InvariantOracle {
    /// Creates an oracle with zero recorded violations.
    pub const fn new() -> Self {
        Self {
            benign_false_positives: 0,
            allowlist_violations: 0,
            budget_violations: 0,
            bulkhead_violations: 0,
            passive_violations: 0,
            undelivered_outbox_after_recovery: 0,
        }
    }

    /// Asserts all continuous safety, budget, bulkhead, and passive-only invariants.
    pub fn check_tick(&mut self, snap: OracleSnapshot) -> Result<(), InvariantViolation> {
        if snap.benign_blocked {
            self.benign_false_positives = self.benign_false_positives.saturating_add(1);
            return Err(InvariantViolation::new(
                snap.seed,
                snap.tick,
                "zero_false_positive_benign",
                "benign actor entered containment or received drop/tarpit verdict",
            ));
        }
        if snap.allowlisted_blocked {
            self.allowlist_violations = self.allowlist_violations.saturating_add(1);
            return Err(InvariantViolation::new(
                snap.seed,
                snap.tick,
                "allowlist_protected",
                "allowlisted actor entered containment or received drop/tarpit verdict",
            ));
        }
        if snap.active_t1 > snap.max_t1
            || snap.active_t2 > snap.max_t2
            || snap.scanner_llm_spend > 0
        {
            self.budget_violations = self.budget_violations.saturating_add(1);
            return Err(InvariantViolation::new(
                snap.seed,
                snap.tick,
                "budget_bounds",
                format!(
                    "t1={}/{} t2={}/{} scanner_llm_spend={}",
                    snap.active_t1,
                    snap.max_t1,
                    snap.active_t2,
                    snap.max_t2,
                    snap.scanner_llm_spend
                ),
            ));
        }
        if snap.inline_available < snap.max_inline || snap.tarpit_in_use > snap.max_tarpit {
            self.bulkhead_violations = self.bulkhead_violations.saturating_add(1);
            return Err(InvariantViolation::new(
                snap.seed,
                snap.tick,
                "bulkhead_isolation",
                format!(
                    "inline_available={}/{} tarpit_in_use={}/{}",
                    snap.inline_available, snap.max_inline, snap.tarpit_in_use, snap.max_tarpit
                ),
            ));
        }
        if snap.passive_violation {
            self.passive_violations = self.passive_violations.saturating_add(1);
            return Err(InvariantViolation::new(
                snap.seed,
                snap.tick,
                "passive_only_deception",
                "trap response failed PassiveOnlySanitizer validation",
            ));
        }
        Ok(())
    }

    /// Asserts zero pending or dead-lettered enforcement commands remain after recovery drain.
    pub fn check_recovery(
        &mut self,
        seed: u64,
        tick: u64,
        counts: &StoreCounts,
    ) -> Result<(), InvariantViolation> {
        let undelivered = counts
            .outbox_pending
            .saturating_add(counts.outbox_dead_letter);
        if undelivered > 0 {
            self.undelivered_outbox_after_recovery = undelivered;
            return Err(InvariantViolation::new(
                seed,
                tick,
                "outbox_recovery_drain",
                format!(
                    "pending={} dead_letter={} after final recovery drain",
                    counts.outbox_pending, counts.outbox_dead_letter
                ),
            ));
        }
        Ok(())
    }
}
