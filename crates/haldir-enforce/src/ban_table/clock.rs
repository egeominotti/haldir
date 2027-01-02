use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, PoisonError};

use super::{BanTable, RuleEntry};

impl BanTable {
    /// Rules made after `latest_ms` were made while the clock was ahead, and would last until it is
    /// there again. Lets them last for their own time from `now_ms` on, and returns how many. Unbans
    /// from that time are dated to `now_ms`: they would keep new bans out.
    pub fn correct_future_dates(&self, now_ms: u64, latest_ms: u64) -> usize {
        let mut total_bans = 0usize;
        {
            let _write_guard = self.global_mu.lock().unwrap_or_else(PoisonError::into_inner);
            let mut next = (**self.global.load()).clone();
            let bans = correct_rules(&mut next.cidr_rules, now_ms, latest_ms)
                + correct_rules(&mut next.workload_rules, now_ms, latest_ms);
            let unbans = correct_unbans(&mut next.unbanned_cidrs, now_ms, latest_ms);
            if bans + unbans > 0 {
                self.global.store(Arc::new(next));
            }
            total_bans += bans;
        }
        for shard in self.shards.iter() {
            let _write_guard = shard.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
            let mut next = (**shard.state.load()).clone();
            let bans = correct_rules(&mut next.ip_rules, now_ms, latest_ms)
                + correct_rules(&mut next.session_rules, now_ms, latest_ms);
            let unbans = correct_unbans(&mut next.unbanned_ips, now_ms, latest_ms);
            if bans + unbans > 0 {
                shard.state.store(Arc::new(next));
            }
            total_bans += bans;
        }
        total_bans
    }
}

fn correct_rules<K: Eq + Hash + Clone>(
    rules: &mut Arc<HashMap<K, RuleEntry>>, now_ms: u64, latest_ms: u64,
) -> usize {
    if !rules.values().any(|rule| rule.created_at_ms > latest_ms) {
        return 0;
    }
    let mut corrected = 0;
    for rule in Arc::make_mut(rules).values_mut().filter(|rule| rule.created_at_ms > latest_ms) {
        // A ban without end has no time of its own.
        if rule.expires_at_ms < u64::MAX {
            let lasts_ms = rule.expires_at_ms.saturating_sub(rule.created_at_ms);
            rule.expires_at_ms = now_ms.saturating_add(lasts_ms);
        }
        rule.created_at_ms = now_ms;
        corrected += 1;
    }
    corrected
}

fn correct_unbans<K: Eq + Hash + Clone>(
    unbans: &mut Arc<HashMap<K, u64>>, now_ms: u64, latest_ms: u64,
) -> usize {
    if !unbans.values().any(|at_ms| *at_ms > latest_ms) {
        return 0;
    }
    let ahead = Arc::make_mut(unbans).values_mut().filter(|at_ms| **at_ms > latest_ms);
    ahead.map(|at_ms| *at_ms = now_ms).count()
}
