//! Puts one refresh on screen.

use std::sync::Arc;

use super::health::Database;
use super::poller::PollResult;
use super::state::TuiState;

/// Returns whether there are new events, so that an open story has to be read again.
pub(crate) fn apply_poll(state: &mut TuiState, result: PollResult) -> bool {
    let mut new_events = false;
    state.connecting = false;
    state.online = result.online;
    state.error_note = result.error_note;
    state.last_updated_ms = result.sampled_at_ms;
    if result.online {
        state.last_answer_ms = Some(result.sampled_at_ms);
        state.metrics = result.metrics;
        // The daemon knows best: the file may have changed since it was loaded, or be the one of another
        // daemon. Versions up to 0.3.17 do not say it, and then nobody claims that they block.
        state.watching_only = state.metrics.shadow_mode.or(state.watching_only.filter(|watching| *watching));
        state.trend.record(state.total_decisions(), result.sampled_at_ms);
    } else {
        state.trend.gap();
    }

    let mut saved_bans = None;
    match result.saved {
        Some(Ok(saved)) => {
            state.database = Database::Open;
            state.listed_ms = Some(result.sampled_at_ms);
            (state.counts, state.last_failure) = (Some(saved.counts), saved.last_failure);
            (state.window_starts_ms, state.unreadable) = (saved.window.starts_ms, saved.window.unreadable);
            let attackers = saved.window.attackers;
            if !state.attackers.as_ref().is_some_and(|shown| Arc::ptr_eq(shown, &attackers)) {
                state.apply_attackers(attackers);
                new_events = true;
            }
            saved_bans = saved.bans;
        }
        // The last rows read stay on screen.
        Some(Err(err)) => state.database = Database::Failed(err.to_string()),
        None => {}
    }

    match result.live_bans {
        Ok((bans, index)) => {
            state.bans_note = None;
            state.apply_indexed_bans(bans, index, true);
        }
        Err(reason) => {
            let shown = match saved_bans {
                Some(_) => "These are the saved ones",
                None if state.bans.is_empty() => "There are none to show",
                None => "These are the last ones read",
            };
            state.bans_note = Some(format!("Haldir did not say which bans are in force ({reason}). {shown}."));
            if let Some((bans, index)) = saved_bans {
                state.apply_indexed_bans(bans, index, false);
            }
        }
    }
    new_events
}
