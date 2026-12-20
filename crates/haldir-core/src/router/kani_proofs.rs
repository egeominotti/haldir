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
