use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::classifier::ActorClass;
use crate::policy::RouterConfig;

/// Execution tier selected by [`RouterState::route_and_reserve`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LlmTier {
    #[default]
    Tier0Deterministic,
    Tier1Local,
    Tier2Deep,
}

/// Opaque identifier for an in-flight LLM concurrency and token reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReservationId(pub u64);

/// Concurrency and per-session token caps aligned with `formal/tla/HaldirRouter.tla`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterLimits {
    pub max_concurrent_t1: usize,
    pub max_concurrent_t2: usize,
    pub max_session_tokens_t1: u32,
    pub max_session_tokens_t2: u32,
    pub tier2_min_turn_depth: u32,
}

impl Default for RouterLimits {
    fn default() -> Self {
        Self::from(RouterConfig::default())
    }
}

impl From<RouterConfig> for RouterLimits {
    fn from(cfg: RouterConfig) -> Self {
        Self::from(&cfg)
    }
}

impl From<&RouterConfig> for RouterLimits {
    fn from(cfg: &RouterConfig) -> Self {
        Self {
            max_concurrent_t1: cfg.max_concurrent_llm_tier1,
            max_concurrent_t2: cfg.max_concurrent_llm_tier2,
            max_session_tokens_t1: cfg.max_session_tokens_tier1,
            max_session_tokens_t2: cfg.max_session_tokens_tier2,
            tier2_min_turn_depth: cfg.tier2_min_turn_depth,
        }
    }
}

/// Checked concurrency and session-budget allocation step.
///
/// Returns `Some((next_active, next_tokens))` only when incrementing `active` and adding
/// `estimated_tokens` to `current_tokens` stay within bounds without integer overflow.
pub const fn try_allocate_budget(
    active: usize,
    max_concurrent: usize,
    current_tokens: u32,
    max_session_tokens: u32,
    estimated_tokens: u32,
) -> Option<(usize, u32)> {
    if active >= max_concurrent || current_tokens >= max_session_tokens {
        return None;
    }
    let Some(next_active) = active.checked_add(1) else {
        return None;
    };
    let Some(next_tokens) = current_tokens.checked_add(estimated_tokens) else {
        return None;
    };
    if next_tokens > max_session_tokens {
        return None;
    }
    Some((next_active, next_tokens))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TierBudget {
    settled_tokens: u64,
    reserved_tokens: u64,
}

impl TierBudget {
    const fn effective_used(self) -> u64 {
        self.settled_tokens.saturating_add(self.reserved_tokens)
    }

    fn capped_used(self, cap: u32) -> u32 {
        let used = self.effective_used().min(u64::from(cap));
        match u32::try_from(used) {
            Ok(v) => v,
            Err(_) => cap,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SessionBudget {
    t1: TierBudget,
    t2: TierBudget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveReservation {
    session_id: String,
    tier: LlmTier,
    reserved_tokens: u32,
}

/// Pure Sans-IO phase-adaptive LLM cost router implementing `HaldirRouter.tla`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterState {
    limits: RouterLimits,
    active_t1: usize,
    active_t2: usize,
    next_reservation_id: u64,
    sessions: BTreeMap<String, SessionBudget>,
    reservations: BTreeMap<ReservationId, ActiveReservation>,
}

impl RouterState {
    /// Creates a new router initialized with zero active slots and zero spent tokens.
    pub fn new(limits: RouterLimits) -> Self {
        Self {
            limits,
            active_t1: 0,
            active_t2: 0,
            next_reservation_id: 1,
            sessions: BTreeMap::new(),
            reservations: BTreeMap::new(),
        }
    }

    pub const fn limits(&self) -> RouterLimits {
        self.limits
    }

    pub const fn active_t1(&self) -> usize {
        self.active_t1
    }

    pub const fn active_t2(&self) -> usize {
        self.active_t2
    }

    pub fn active_reservations(&self) -> usize {
        self.reservations.len()
    }

    pub fn session_tokens_t1(&self, session_id: &str) -> u32 {
        self.sessions
            .get(session_id)
            .map_or(0, |b| b.t1.capped_used(self.limits.max_session_tokens_t1))
    }

    pub fn session_tokens_t2(&self, session_id: &str) -> u32 {
        self.sessions
            .get(session_id)
            .map_or(0, |b| b.t2.capped_used(self.limits.max_session_tokens_t2))
    }

    pub fn session_tokens_total(&self, session_id: &str) -> u32 {
        self.sessions.get(session_id).map_or(0, |b| {
            b.t1.capped_used(self.limits.max_session_tokens_t1)
                .saturating_add(b.t2.capped_used(self.limits.max_session_tokens_t2))
        })
    }

    /// Selects an execution tier and reserves concurrency and token budget when routing to an LLM.
    ///
    /// Guarantees:
    /// - `ActorClass::Scanner`, `ActorClass::Unknown`, and `ActorClass::Benign` always receive
    ///   [`LlmTier::Tier0Deterministic`] with `None`.
    /// - Requests covered deterministically always receive [`LlmTier::Tier0Deterministic`].
    /// - Budget or concurrency exhaustion cleanly degrades to [`LlmTier::Tier0Deterministic`].
    pub fn route_and_reserve(
        &mut self,
        session_id: &str,
        class: ActorClass,
        turn_depth: u32,
        deterministic_covered: bool,
        estimated_tokens: u32,
    ) -> (LlmTier, Option<ReservationId>) {
        if deterministic_covered
            || !matches!(class, ActorClass::HumanAttacker | ActorClass::AiAgent)
        {
            return (LlmTier::Tier0Deterministic, None);
        }

        if turn_depth >= self.limits.tier2_min_turn_depth
            && let Some(id) = self.try_reserve_tier(session_id, LlmTier::Tier2Deep, estimated_tokens)
        {
            return (LlmTier::Tier2Deep, Some(id));
        }

        if let Some(id) = self.try_reserve_tier(session_id, LlmTier::Tier1Local, estimated_tokens) {
            return (LlmTier::Tier1Local, Some(id));
        }

        (LlmTier::Tier0Deterministic, None)
    }

    /// Releases a previously issued reservation and reconciles actual tokens spent.
    ///
    /// Calling `release` with an unknown or already-released [`ReservationId`] is a safe no-op.
    /// Settled and reserved token counters are tracked separately in saturating `u64` math so
    /// an overrun on one reservation is never masked when a concurrent reservation releases.
    /// Readouts remain capped at each tier's per-session maximum.
    pub fn release(&mut self, id: ReservationId, actual_tokens: u32) {
        let Some(reservation) = self.reservations.remove(&id) else {
            return;
        };

        match reservation.tier {
            LlmTier::Tier1Local => {
                self.active_t1 = self.active_t1.saturating_sub(1);
            }
            LlmTier::Tier2Deep => {
                self.active_t2 = self.active_t2.saturating_sub(1);
            }
            LlmTier::Tier0Deterministic => return,
        }

        let budget = self.sessions.entry(reservation.session_id).or_default();
        match reservation.tier {
            LlmTier::Tier1Local => {
                budget.t1.reserved_tokens = budget
                    .t1
                    .reserved_tokens
                    .saturating_sub(u64::from(reservation.reserved_tokens));
                budget.t1.settled_tokens = budget
                    .t1
                    .settled_tokens
                    .saturating_add(u64::from(actual_tokens));
            }
            LlmTier::Tier2Deep => {
                budget.t2.reserved_tokens = budget
                    .t2
                    .reserved_tokens
                    .saturating_sub(u64::from(reservation.reserved_tokens));
                budget.t2.settled_tokens = budget
                    .t2
                    .settled_tokens
                    .saturating_add(u64::from(actual_tokens));
            }
            LlmTier::Tier0Deterministic => {}
        }
    }

    fn try_reserve_tier(
        &mut self,
        session_id: &str,
        tier: LlmTier,
        estimated_tokens: u32,
    ) -> Option<ReservationId> {
        let next_id_val = self.next_reservation_id.checked_add(1)?;
        let current = self.sessions.get(session_id).copied().unwrap_or_default();

        let next_active = match tier {
            LlmTier::Tier1Local => try_allocate_budget(
                self.active_t1,
                self.limits.max_concurrent_t1,
                current.t1.capped_used(self.limits.max_session_tokens_t1),
                self.limits.max_session_tokens_t1,
                estimated_tokens,
            )?
            .0,
            LlmTier::Tier2Deep => try_allocate_budget(
                self.active_t2,
                self.limits.max_concurrent_t2,
                current.t2.capped_used(self.limits.max_session_tokens_t2),
                self.limits.max_session_tokens_t2,
                estimated_tokens,
            )?
            .0,
            LlmTier::Tier0Deterministic => return None,
        };

        let id = ReservationId(self.next_reservation_id);
        self.next_reservation_id = next_id_val;

        let budget = self.sessions.entry(session_id.to_owned()).or_default();
        match tier {
            LlmTier::Tier1Local => {
                self.active_t1 = next_active;
                budget.t1.reserved_tokens = budget
                    .t1
                    .reserved_tokens
                    .saturating_add(u64::from(estimated_tokens));
            }
            LlmTier::Tier2Deep => {
                self.active_t2 = next_active;
                budget.t2.reserved_tokens = budget
                    .t2
                    .reserved_tokens
                    .saturating_add(u64::from(estimated_tokens));
            }
            LlmTier::Tier0Deterministic => return None,
        }

        self.reservations.insert(
            id,
            ActiveReservation {
                session_id: session_id.to_owned(),
                tier,
                reserved_tokens: estimated_tokens,
            },
        );
        Some(id)
    }
}

#[cfg(kani)]
pub mod kani_proofs {
    use super::*;

    #[kani::proof]
    pub fn verify_router_budget_never_overflows_or_exceeds() {
        let active: usize = kani::any();
        let max_concurrent: usize = kani::any();
        let current_tokens: u32 = kani::any();
        let max_session_tokens: u32 = kani::any();
        let estimated_tokens: u32 = kani::any();

        if let Some((next_active, next_tokens)) = try_allocate_budget(
            active,
            max_concurrent,
            current_tokens,
            max_session_tokens,
            estimated_tokens,
        ) {
            assert!(next_active <= max_concurrent);
            assert!(next_active == active + 1);
            assert!(next_tokens <= max_session_tokens);
            assert!(next_tokens >= current_tokens);
            assert!(next_tokens - current_tokens == estimated_tokens);
        } else {
            assert!(
                active >= max_concurrent
                    || current_tokens >= max_session_tokens
                    || current_tokens
                        .checked_add(estimated_tokens)
                        .is_none_or(|n| n > max_session_tokens)
            );
        }
    }
}
