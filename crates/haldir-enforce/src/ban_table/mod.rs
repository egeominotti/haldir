use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use haldir_core::{ActorKey, EnforcementCommand, OffenseLedger, canonical_ip};
use ipnet::IpNet;

use crate::event_share::EventShares;
use crate::{EnforceError, Enforcer};

mod apply;
mod clock;
mod in_force;
mod nat;
mod offenses;
mod ops;
mod outcome;
mod prefixes;
mod types;
mod unban;
mod write;

pub use {ops::ActiveBanInfo, outcome::ApplyOutcome, unban::RemainingBans};
pub(crate) use ops::{canonicalize_net, is_allowlisted, is_prefix_exempt};
#[cfg(test)]
use ops::prune_expired_shard;
use prefixes::active_cidr_verdict;
use types::{
    BAN_SHARDS, GlobalSnapshot, IpShard, RuleEntry, WorkloadKeyRef, WorkloadLookup, ip_shard_index,
};

/// Default hard cap on tracked rules per table (`ip_rules`, `session_rules`, `workload_rules`).
pub const DEFAULT_MAX_BAN_ENTRIES: usize = 65_536;

/// Fast-path enforcement verdict returned by [`BanTable::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanVerdict {
    Allow,
    Drop,
    Tarpit,
}

/// Lock-free enforcement state table backed by 16 per-IP [`ArcSwap`] shards + a global snapshot
/// for O(1) hot-path reads and 16x concurrent CoW write scaling under ban-storms.
#[derive(Debug)]
pub struct BanTable {
    global: ArcSwap<GlobalSnapshot>,
    global_mu: Mutex<u64>,
    shards: Box<[IpShard]>,
    shard_mask: usize,
    shard_max_entries: usize,
    offenses: Mutex<OffenseLedger>,
    event_shares: EventShares,
    max_entries: usize,
}

impl BanTable {
    /// Creates an empty [`BanTable`] enforcing `allowlist` precedence and the default entry cap.
    pub fn new(allowlist: Vec<IpNet>) -> Self {
        Self::with_max_entries(allowlist, DEFAULT_MAX_BAN_ENTRIES)
    }

    /// Creates an empty [`BanTable`] with an explicit hard entry cap (clamped to >= 1).
    pub fn with_max_entries(allowlist: Vec<IpNet>, max_entries: usize) -> Self {
        let max_entries = max_entries.max(1);
        let shard_count = if max_entries >= BAN_SHARDS { BAN_SHARDS } else { 1 };
        let shard_max_entries = (max_entries / shard_count).max(1);
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        let global = GlobalSnapshot {
            allowlist: Arc::from(normalized),
            revoked_credentials: Arc::new(HashMap::new()),
            cidr_rules: Arc::new(HashMap::new()),
            feed_rules: Arc::new(HashMap::new()),
            workload_rules: Arc::new(HashMap::new()),
            unbanned_cidrs: Arc::new(HashMap::new()),
        };
        let shards: Vec<IpShard> = (0..shard_count).map(|_| IpShard::new()).collect();
        Self {
            global: ArcSwap::from_pointee(global),
            global_mu: Mutex::new(0),
            shards: shards.into_boxed_slice(),
            shard_mask: shard_count - 1,
            shard_max_entries,
            offenses: Mutex::new(OffenseLedger::new(max_entries)),
            event_shares: EventShares::default(),
            max_entries,
        }
    }

    /// Number of lock-free per-IP CoW shards backing this table (`16` for production caps).
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[inline]
    pub(super) fn shard_idx(&self, canon_ip: IpAddr) -> usize {
        ip_shard_index(canon_ip, self.shard_mask)
    }

    #[inline]
    fn shard_for(&self, canon_ip: IpAddr) -> &IpShard {
        &self.shards[self.shard_idx(canon_ip)]
    }

    /// Evaluates the active enforcement verdict for `actor` and optional `credential_hash`.
    pub fn check(&self, actor: &ActorKey, credential_hash: Option<[u8; 32]>, now_ms: u64) -> BanVerdict {
        self.check_with_credential_fn(actor, || credential_hash, now_ms)
    }

    /// Evaluates the active enforcement verdict lazily computing `cred_fn` only when needed.
    pub fn check_with_credential_fn(
        &self, actor: &ActorKey, cred_fn: impl FnOnce() -> Option<[u8; 32]>, now_ms: u64,
    ) -> BanVerdict {
        self.check_with_credentials_fn(actor, || cred_fn().into_iter(), now_ms)
    }

    /// Hot-path check lazily computing `session_fp` and credential hashes only when non-empty.
    pub fn check_ip_or_session_lazy<F, C, I>(
        &self, ip: IpAddr, use_session: bool, session_fp: F, creds_fn: C, now_ms: u64,
    ) -> BanVerdict
    where
        F: FnOnce() -> [u8; 16],
        C: FnOnce() -> I,
        I: IntoIterator<Item = [u8; 32]>,
    {
        let global = self.global.load();
        if is_allowlisted(&global.allowlist, ip) {
            return BanVerdict::Allow;
        }
        if !global.revoked_credentials.is_empty()
            && creds_fn().into_iter().any(|h| global.revoked_credentials.get(&h).is_some_and(|&exp| now_ms < exp))
        {
            return BanVerdict::Drop;
        }
        let canon = canonical_ip(ip);
        let shard = self.shard_for(canon).state.load();
        if use_session
            && !shard.session_rules.is_empty()
            && let Some(v) = active_verdict(shard.session_rules.get(&(canon, session_fp())), now_ms)
        {
            return v;
        }
        if !shard.ip_rules.is_empty()
            && let Some(v) = active_verdict(shard.ip_rules.get(&canon), now_ms)
        {
            return v;
        }
        if !global.cidr_rules.is_empty()
            && let Some(v) = active_cidr_verdict(&global.cidr_rules, canon, now_ms)
        {
            return v;
        }
        if !global.feed_rules.is_empty()
            && let Some(v) = active_cidr_verdict(&global.feed_rules, canon, now_ms)
        {
            return v;
        }
        BanVerdict::Allow
    }

    /// Evaluates the active enforcement verdict across IP, session, workload, CIDR, and revoked creds.
    pub fn check_with_credentials_fn<F, I>(&self, actor: &ActorKey, creds_fn: F, now_ms: u64) -> BanVerdict
    where
        F: FnOnce() -> I,
        I: IntoIterator<Item = [u8; 32]>,
    {
        let global = self.global.load();
        if let Some(ip) = actor.ip() && is_allowlisted(&global.allowlist, ip) {
            return BanVerdict::Allow;
        }
        if !global.revoked_credentials.is_empty() {
            for hash in creds_fn() {
                if global.revoked_credentials.get(&hash).is_some_and(|&exp| now_ms < exp) {
                    return BanVerdict::Drop;
                }
            }
        }
        match actor {
            ActorKey::Ip(ip) => {
                let canon = canonical_ip(*ip);
                let shard = self.shard_for(canon).state.load();
                active_verdict(shard.ip_rules.get(&canon), now_ms)
                    .or_else(|| active_cidr_verdict(&global.cidr_rules, canon, now_ms))
                    .or_else(|| active_cidr_verdict(&global.feed_rules, canon, now_ms))
                    .unwrap_or(BanVerdict::Allow)
            }
            ActorKey::Session { ip, fingerprint } => {
                let canon = canonical_ip(*ip);
                let shard = self.shard_for(canon).state.load();
                active_verdict(shard.session_rules.get(&(canon, *fingerprint)), now_ms)
                    .or_else(|| active_verdict(shard.ip_rules.get(&canon), now_ms))
                    .or_else(|| active_cidr_verdict(&global.cidr_rules, canon, now_ms))
                    .or_else(|| active_cidr_verdict(&global.feed_rules, canon, now_ms))
                    .unwrap_or(BanVerdict::Allow)
            }
            ActorKey::Workload { cluster, namespace, pod, pod_ip } => {
                if !global.workload_rules.is_empty() {
                    let lookup = WorkloadLookup(cluster, namespace, pod);
                    let lookup_ref: &dyn WorkloadKeyRef = &lookup;
                    if let Some(v) = active_verdict(global.workload_rules.get(lookup_ref), now_ms) {
                        return v;
                    }
                }
                if let Some(ip) = pod_ip {
                    let canon = canonical_ip(*ip);
                    let shard = self.shard_for(canon).state.load();
                    return active_verdict(shard.ip_rules.get(&canon), now_ms)
                        .or_else(|| active_cidr_verdict(&global.cidr_rules, canon, now_ms))
                        .unwrap_or(BanVerdict::Allow);
                }
                BanVerdict::Allow
            }
        }
    }
}

/// [`Enforcer`] adapter that applies durable commands into a shared [`BanTable`].
#[derive(Debug, Clone)]
pub struct LocalBanEnforcer {
    table: Arc<BanTable>,
}

impl LocalBanEnforcer {
    pub fn new(table: Arc<BanTable>) -> Self {
        Self { table }
    }
}

impl Enforcer for LocalBanEnforcer {
    fn name(&self) -> &'static str { "local_ban" }
    fn execute<'a>(&'a self, cmd: &'a EnforcementCommand) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(async move {
            self.table.apply(cmd, cmd.created_at_ms);
            Ok(())
        })
    }
    fn repeats_on_retry(&self) -> bool { true }
}

fn active_verdict(entry: Option<&RuleEntry>, now_ms: u64) -> Option<BanVerdict> {
    entry.and_then(|rule| rule.is_active(now_ms).then_some(rule.verdict))
}

#[cfg(test)]
mod cow_tests;
