use super::LlmTier;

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
pub(super) struct TierBudget {
    pub(super) settled_tokens: u64,
    pub(super) reserved_tokens: u64,
}

impl TierBudget {
    const fn effective_used(self) -> u64 {
        self.settled_tokens.saturating_add(self.reserved_tokens)
    }

    pub(super) fn capped_used(self, cap: u32) -> u32 {
        let used = self.effective_used().min(u64::from(cap));
        match u32::try_from(used) {
            Ok(v) => v,
            Err(_) => cap,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct SessionBudget {
    pub(super) t1: TierBudget,
    pub(super) t2: TierBudget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ActiveReservation {
    pub(super) session_id: String,
    pub(super) tier: LlmTier,
    pub(super) reserved_tokens: u32,
}
