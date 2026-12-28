use std::collections::VecDeque;

use crate::policy::ClassifierConfig;

use super::{ActorClass, ActorState, VirtualTimestamp};

const INTERACTIVE_MIN_INTERVALS: usize = 3;

pub(super) fn record_arrival(state: &mut ActorState, now: VirtualTimestamp, max_window: usize) {
    if max_window == 0 {
        state.last_seen_ms = Some(now.0);
        return;
    }

    match state.last_seen_ms {
        Some(prev) if now.0 >= prev => {
            state.inter_arrival_ms.push_back(now.0 - prev);
            while state.inter_arrival_ms.len() > max_window {
                state.inter_arrival_ms.pop_front();
            }
            state.last_seen_ms = Some(now.0);
        }
        Some(_) => {
            // Ignore non-monotonic timestamps so inter-arrival intervals stay unbiased.
        }
        None => {
            state.last_seen_ms = Some(now.0);
        }
    }
}

pub(super) fn update_class_from_cadence(
    state: &mut ActorState,
    cfg: &ClassifierConfig,
    is_shell: bool,
    has_typos: bool,
) {
    // Confirmed or classified AI agents are never downgraded by heuristic signals.
    if state.class == ActorClass::AiAgent {
        return;
    }

    if is_shell && has_typos {
        state.class = ActorClass::HumanAttacker;
        return;
    }

    if is_sawtooth_cadence(&state.inter_arrival_ms, cfg) {
        if state.class != ActorClass::HumanAttacker {
            state.class = ActorClass::AiAgent;
        }
        return;
    }

    if state.class == ActorClass::HumanAttacker {
        return;
    }

    if is_scanner_cadence(&state.inter_arrival_ms, cfg) {
        state.class = ActorClass::Scanner;
        return;
    }

    if is_interactive_human_jitter(&state.inter_arrival_ms, cfg) {
        state.class = ActorClass::HumanAttacker;
    }
}

fn is_sawtooth_cadence(intervals: &VecDeque<u64>, cfg: &ClassifierConfig) -> bool {
    let mut seen_pause = false;
    let mut burst_run = 0usize;

    for &dt in intervals {
        if dt >= cfg.ai_pause_min_ms {
            seen_pause = true;
            burst_run = 0;
        } else if seen_pause && dt <= cfg.ai_burst_max_ms {
            burst_run = burst_run.saturating_add(1);
            if burst_run >= 2 {
                return true;
            }
        } else {
            seen_pause = false;
            burst_run = 0;
        }
    }

    false
}

fn is_scanner_cadence(intervals: &VecDeque<u64>, cfg: &ClassifierConfig) -> bool {
    if intervals.len() < cfg.effective_scanner_min_events() {
        return false;
    }

    let mut sorted: Vec<u64> = intervals.iter().copied().collect();
    sorted.sort_unstable();

    let (Some(&min), Some(&max)) = (sorted.first(), sorted.last()) else {
        return false;
    };
    let Some(median) = sorted_median(&sorted) else {
        return false;
    };

    median < cfg.scanner_median_interval_ms
        && max.saturating_sub(min) <= cfg.scanner_median_interval_ms
}

fn is_interactive_human_jitter(intervals: &VecDeque<u64>, cfg: &ClassifierConfig) -> bool {
    if intervals.len() < INTERACTIVE_MIN_INTERVALS {
        return false;
    }

    let mut sorted: Vec<u64> = intervals.iter().copied().collect();
    sorted.sort_unstable();

    let (Some(&min), Some(&max)) = (sorted.first(), sorted.last()) else {
        return false;
    };
    let Some(median) = sorted_median(&sorted) else {
        return false;
    };

    median >= cfg.scanner_median_interval_ms && max > min
}

fn sorted_median(sorted: &[u64]) -> Option<u64> {
    let len = sorted.len();
    if len == 0 {
        return None;
    }
    let mid = len / 2;
    if len % 2 == 1 {
        sorted.get(mid).copied()
    } else {
        let a = *sorted.get(mid.saturating_sub(1))?;
        let b = *sorted.get(mid)?;
        Some((a / 2).saturating_add(b / 2).saturating_add((a % 2 + b % 2) / 2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_median_is_the_middle_or_halfway_between_the_middle_two() {
        assert_eq!(sorted_median(&[]), None);
        assert_eq!(sorted_median(&[7]), Some(7));
        assert_eq!(sorted_median(&[1, 4, 100]), Some(4));
        assert_eq!(sorted_median(&[10, 20, 31, 400]), Some(25));
        assert_eq!(sorted_median(&[11, 13]), Some(12));
        assert_eq!(sorted_median(&[u64::MAX, u64::MAX]), Some(u64::MAX));
    }

    /// A person who clicks fast once is no scanner, and a slow cron job is no person.
    #[test]
    fn only_fast_and_even_is_a_scanner_and_only_slow_and_uneven_a_person() {
        let cfg = ClassifierConfig::default();
        let limit = cfg.scanner_median_interval_ms;
        let verdicts = |intervals: &[u64]| {
            let intervals = intervals.iter().copied().collect();
            (is_scanner_cadence(&intervals, &cfg), is_interactive_human_jitter(&intervals, &cfg))
        };
        let events = cfg.effective_scanner_min_events();
        assert_eq!(verdicts(&vec![limit - 1; events]), (true, false), "fast and even");
        assert_eq!(verdicts(&vec![limit - 1; events - 1]), (false, false), "too few to tell");
        let mut one_pause = vec![1; events];
        one_pause.push(limit * 10);
        assert_eq!(verdicts(&one_pause), (false, false), "fast with a pause");
        assert_eq!(verdicts(&vec![limit * 2; events]), (false, false), "slow and even");
        assert_eq!(verdicts(&[limit, limit * 2, limit * 3]), (false, true), "slow and uneven");
        assert_eq!(verdicts(&[limit, limit * 3]), (false, false), "too few to tell");
    }
}
