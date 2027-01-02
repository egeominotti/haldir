use std::collections::HashMap;
use std::sync::{Arc, PoisonError};

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand};
use ipnet::IpNet;

use super::apply::{apply_to_global, apply_to_ip_shard, finite_expiry_ms};
use super::ops::{canonicalize_net, crossed_prune_interval, prune_expired_global, prune_expired_shard};
use super::types::{GlobalSnapshot, IpShardSnapshot, target_shard_ip};
use super::{ApplyOutcome, BanTable};

impl BanTable {
    /// Atomically applies `cmd` while keeping reads 100% lock-free. Per-IP commands lock ONLY
    /// their owning shard and never contend with `global_mu` or other shards.
    pub fn apply(&self, cmd: &EnforcementCommand, now_ms: u64) -> ApplyOutcome {
        if let Some(canon_ip) = target_shard_ip(cmd) {
            let allowlist = Arc::clone(&self.global.load().allowlist);
            self.apply_shard_cmds(self.shard_idx(canon_ip), &[cmd], &allowlist, now_ms)
        } else {
            self.apply_global_cmds(&[cmd], now_ms)
        }
    }

    /// Atomically applies every command in `cmds`, cloning each touched shard/global map at most
    /// once across the batch. Never holds two locks simultaneously.
    pub fn apply_batch(&self, cmds: &[EnforcementCommand], now_ms: u64) {
        if cmds.is_empty() { return; }
        if let [single] = cmds {
            let _ = self.apply(single, now_ms);
            return;
        }
        let mut global_cmds = Vec::new();
        let mut per_shard: Vec<Vec<&EnforcementCommand>> = (0..self.shards.len()).map(|_| Vec::new()).collect();
        for cmd in cmds {
            if let Some(canon_ip) = target_shard_ip(cmd) {
                per_shard[self.shard_idx(canon_ip)].push(cmd);
            } else {
                global_cmds.push(cmd);
            }
        }
        if !global_cmds.is_empty() {
            let _ = self.apply_global_cmds(&global_cmds, now_ms);
        }
        let allowlist = Arc::clone(&self.global.load().allowlist);
        for (idx, bucket) in per_shard.iter().enumerate() {
            if !bucket.is_empty() {
                let _ = self.apply_shard_cmds(idx, bucket, &allowlist, now_ms);
            }
        }
    }

    fn apply_shard_cmds(
        &self, idx: usize, cmds: &[&EnforcementCommand], allowlist: &[IpNet], now_ms: u64,
    ) -> ApplyOutcome {
        let shard = &self.shards[idx];
        let mut applies = shard.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let prev = *applies;
        let count = u64::try_from(cmds.len()).unwrap_or(u64::MAX);
        *applies = prev.wrapping_add(count);

        let current = shard.state.load();
        let mut next = (**current).clone();
        let mut changed = false;
        if crossed_prune_interval(prev, count) {
            changed |= prune_expired_shard(&mut next, now_ms);
        }
        if cmds.len() >= 4 {
            reserve_shard_batch_maps(&mut next, cmds, now_ms, self.shard_max_entries);
        }
        let mut outcome = ApplyOutcome::Unchanged;
        for cmd in cmds {
            let applied = apply_to_ip_shard(&mut next, allowlist, cmd, now_ms, self.shard_max_entries);
            changed |= applied;
            outcome = ApplyOutcome::of_ip(applied, &next, cmd);
        }
        if changed {
            shard.state.store(Arc::new(next));
        }
        outcome
    }

    fn apply_global_cmds(&self, cmds: &[&EnforcementCommand], now_ms: u64) -> ApplyOutcome {
        let mut applies = self.global_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let prev = *applies;
        let count = u64::try_from(cmds.len()).unwrap_or(u64::MAX);
        *applies = prev.wrapping_add(count);

        let current = self.global.load();
        let mut next = (**current).clone();
        let mut changed = false;
        if crossed_prune_interval(prev, count) {
            changed |= prune_expired_global(&mut next, now_ms);
        }
        if cmds.len() >= 4 {
            reserve_global_batch_maps(&mut next, cmds, now_ms, self.max_entries);
        }
        let mut outcome = ApplyOutcome::Unchanged;
        for cmd in cmds {
            let applied = apply_to_global(&mut next, cmd, now_ms, self.max_entries);
            changed |= applied;
            outcome = ApplyOutcome::of_global(applied, &next, cmd);
        }
        if changed {
            self.global.store(Arc::new(next));
        }
        outcome
    }

    /// Atomically replaces `allowlist_cidrs` in O(1) without cloning any rule map or shard.
    pub fn replace_allowlist(&self, allowlist: Vec<IpNet>) {
        let _write_guard = self.global_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        let current = self.global.load();
        let mut next = (**current).clone();
        next.allowlist = Arc::from(normalized);
        self.global.store(Arc::new(next));
    }
}

fn reserve_map<K: Eq + std::hash::Hash + Clone, V: Clone>(
    map: &mut Arc<HashMap<K, V>>,
    count: usize,
    max_entries: usize,
) {
    if count == 0 { return; }
    let additional = count.min(max_entries.saturating_sub(map.len()));
    if additional == 0 { return; }
    if let Some(inner) = Arc::get_mut(map) {
        inner.reserve(additional);
    } else {
        let mut cloned = HashMap::with_capacity(map.len().saturating_add(additional));
        for (k, v) in map.iter() {
            cloned.insert(k.clone(), v.clone());
        }
        *map = Arc::new(cloned);
    }
}

fn reserve_shard_batch_maps(
    shard: &mut IpShardSnapshot, cmds: &[&EnforcementCommand], now_ms: u64, max_entries: usize,
) {
    let (mut ip, mut session) = (0usize, 0usize);
    for cmd in cmds {
        match &cmd.action {
            EnforcementAction::DropIp { ttl_secs, .. } => {
                let eff = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
                if eff > 0 && now_ms < finite_expiry_ms(cmd.created_at_ms, eff) { ip += 1; }
            }
            EnforcementAction::TarpitIp { actor, ttl_secs } => {
                let eff = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
                if eff > 0 && now_ms < finite_expiry_ms(cmd.created_at_ms, eff) {
                    match actor {
                        ActorKey::Ip(_) => ip += 1,
                        ActorKey::Session { .. } => session += 1,
                        ActorKey::Workload { .. } => {}
                    }
                }
            }
            _ => {}
        }
    }
    reserve_map(&mut shard.ip_rules, ip, max_entries);
    reserve_map(&mut shard.session_rules, session, max_entries);
}

fn reserve_global_batch_maps(
    global: &mut GlobalSnapshot, cmds: &[&EnforcementCommand], now_ms: u64, max_entries: usize,
) {
    let (mut cidr, mut workload, mut cred) = (0usize, 0, 0);
    for cmd in cmds {
        match &cmd.action {
            EnforcementAction::DropCidr { ttl_secs, .. }
            | EnforcementAction::TarpitCidr { ttl_secs, .. } => {
                let eff = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
                if eff > 0 && now_ms < finite_expiry_ms(cmd.created_at_ms, eff) { cidr += 1; }
            }
            EnforcementAction::TarpitIp { actor: ActorKey::Workload { .. }, ttl_secs } => {
                let eff = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
                if eff > 0 && now_ms < finite_expiry_ms(cmd.created_at_ms, eff) { workload += 1; }
            }
            EnforcementAction::RevokeCredential { .. }
                if cmd.ttl_secs == 0 || now_ms < finite_expiry_ms(cmd.created_at_ms, cmd.ttl_secs) =>
            {
                cred += 1;
            }
            EnforcementAction::IsolateWorkload { .. }
                if cmd.ttl_secs == 0 || now_ms < finite_expiry_ms(cmd.created_at_ms, cmd.ttl_secs) =>
            {
                workload += 1;
            }
            _ => {}
        }
    }
    reserve_map(&mut global.cidr_rules, cidr, max_entries);
    reserve_map(&mut global.workload_rules, workload, max_entries);
    reserve_map(&mut global.revoked_credentials, cred, max_entries);
}
