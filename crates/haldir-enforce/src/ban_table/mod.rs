use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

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

pub use {ops::ActiveBanInfo, outcome::ApplyOutcome, unban::RemainingBans};
pub(crate) use ops::{canonicalize_net, is_allowlisted, is_prefix_exempt};
use apply::apply_to_snapshot;
use prefixes::active_cidr_verdict;
use ops::{crossed_prune_interval, prune_expired, reserve_batch_maps};
use types::{BanSnapshot, RuleEntry, WorkloadKey, WorkloadKeyRef, WorkloadLookup};

/// Default hard cap on tracked rules per table (`ip_rules`, `session_rules`, `workload_rules`).
pub const DEFAULT_MAX_BAN_ENTRIES: usize = 65_536;

/// Fast-path enforcement verdict returned by [`BanTable::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanVerdict {
    Allow,
    Drop,
    Tarpit,
}

/// Lock-free enforcement state table backed by [`ArcSwap`] for O(1) hot-path reads.
///
/// Guarantees:
/// - `allowlist_cidrs` (after IPv4-mapped IPv6 canonicalization) ALWAYS takes precedence
///   over blocks, tarpits, workload isolation, and revoked credentials.
/// - `RevokeCredential` blocks matching `token_hash` from ANY non-allowlisted IP.
/// - Mid-epoch `TarpitIp` replaces an earlier `DropIp` for the same IP or session.
/// - Expired entries (`now_ms >= expires_at_ms`) return [`BanVerdict::Allow`].
#[derive(Debug)]
pub struct BanTable {
    state: ArcSwap<BanSnapshot>,
    write_mu: Mutex<u64>,
    offenses: Mutex<OffenseLedger>,
    event_shares: EventShares,
    max_entries: usize,
}

impl BanTable {
    /// Creates an empty [`BanTable`] enforcing `allowlist` precedence and the default entry cap.
    pub fn new(allowlist: Vec<IpNet>) -> Self {
        Self::with_max_entries(allowlist, DEFAULT_MAX_BAN_ENTRIES)
    }

    /// Creates an empty [`BanTable`] with an explicit hard entry cap (clamped to >= 1) applied
    /// independently to `ip_rules`, `session_rules`, `workload_rules`, `revoked_credentials`,
    /// and `unbanned_ips` so IP floods never evict credential revocations.
    pub fn with_max_entries(allowlist: Vec<IpNet>, max_entries: usize) -> Self {
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        let snapshot = BanSnapshot {
            allowlist: Arc::from(normalized),
            revoked_credentials: Arc::new(HashMap::new()),
            ip_rules: Arc::new(HashMap::new()),
            cidr_rules: Arc::new(HashMap::new()),
            session_rules: Arc::new(HashMap::new()),
            workload_rules: Arc::new(HashMap::new()),
            unbanned_ips: Arc::new(HashMap::new()),
            unbanned_cidrs: Arc::new(HashMap::new()),
        };
        Self {
            state: ArcSwap::from_pointee(snapshot),
            write_mu: Mutex::new(0),
            offenses: Mutex::new(OffenseLedger::new(max_entries)),
            event_shares: EventShares::default(),
            max_entries: max_entries.max(1),
        }
    }

    /// Evaluates the active enforcement verdict for `actor` and optional `credential_hash`.
    ///
    /// Checks the allowlist FIRST before any credential revocation, session rule, workload
    /// isolation rule, or IP rule.
    pub fn check(&self, actor: &ActorKey, credential_hash: Option<[u8; 32]>, now_ms: u64) -> BanVerdict {
        self.check_with_credential_fn(actor, || credential_hash, now_ms)
    }

    /// Evaluates the active enforcement verdict for `actor`, lazily invoking `cred_fn` ONLY when
    /// `actor` is not allowlisted AND the same lock-free snapshot contains at least one revoked
    /// credential (zero TOCTOU).
    pub fn check_with_credential_fn(&self, actor: &ActorKey, cred_fn: impl FnOnce() -> Option<[u8; 32]>, now_ms: u64) -> BanVerdict {
        self.check_with_credentials_fn(actor, || cred_fn().into_iter(), now_ms)
    }

    /// Like [`Self::check_with_credentials_fn`], lazily computing `session_fp` ONLY when
    /// `use_session` is true AND the lock-free snapshot holds at least one active session rule.
    pub fn check_ip_or_session_lazy<F, C, I>(
        &self, ip: std::net::IpAddr, use_session: bool, session_fp: F, creds_fn: C, now_ms: u64,
    ) -> BanVerdict
    where F: FnOnce() -> [u8; 16], C: FnOnce() -> I, I: IntoIterator<Item = [u8; 32]> {
        let snapshot = self.state.load();
        if is_allowlisted(&snapshot.allowlist, ip) { return BanVerdict::Allow; }
        if !snapshot.revoked_credentials.is_empty()
            && creds_fn().into_iter().any(|h| snapshot.revoked_credentials.get(&h).is_some_and(|&exp| now_ms < exp))
        {
            return BanVerdict::Drop;
        }
        let canon = canonical_ip(ip);
        if use_session && !snapshot.session_rules.is_empty()
            && let Some(v) = active_verdict(snapshot.session_rules.get(&(canon, session_fp())), now_ms)
        {
            return v;
        }
        active_verdict(snapshot.ip_rules.get(&canon), now_ms)
            .or_else(|| active_cidr_verdict(&snapshot.cidr_rules, canon, now_ms))
            .unwrap_or(BanVerdict::Allow)
    }

    /// Evaluates the active enforcement verdict for `actor`, lazily inspecting every candidate
    /// credential hash returned by `creds_fn` ONLY when `actor` is not allowlisted AND the same
    /// lock-free snapshot contains at least one revoked credential (zero TOCTOU).
    pub fn check_with_credentials_fn<F, I>(
        &self,
        actor: &ActorKey,
        creds_fn: F,
        now_ms: u64,
    ) -> BanVerdict
    where
        F: FnOnce() -> I,
        I: IntoIterator<Item = [u8; 32]>,
    {
        let snapshot = self.state.load();

        if let Some(ip) = actor.ip()
            && is_allowlisted(&snapshot.allowlist, ip)
        {
            return BanVerdict::Allow;
        }

        if !snapshot.revoked_credentials.is_empty() {
            for hash in creds_fn() {
                if let Some(&expires_at_ms) = snapshot.revoked_credentials.get(&hash)
                    && now_ms < expires_at_ms
                {
                    return BanVerdict::Drop;
                }
            }
        }

        match actor {
            ActorKey::Ip(ip) => {
                let canon = canonical_ip(*ip);
                active_verdict(snapshot.ip_rules.get(&canon), now_ms)
                    .or_else(|| active_cidr_verdict(&snapshot.cidr_rules, canon, now_ms))
                    .unwrap_or(BanVerdict::Allow)
            }
            ActorKey::Session { ip, fingerprint } => {
                let canon = canonical_ip(*ip);
                if let Some(verdict) =
                    active_verdict(snapshot.session_rules.get(&(canon, *fingerprint)), now_ms)
                {
                    return verdict;
                }
                active_verdict(snapshot.ip_rules.get(&canon), now_ms)
                    .or_else(|| active_cidr_verdict(&snapshot.cidr_rules, canon, now_ms))
                    .unwrap_or(BanVerdict::Allow)
            }
            ActorKey::Workload {
                cluster,
                namespace,
                pod,
                pod_ip,
            } => {
                if !snapshot.workload_rules.is_empty() {
                    let lookup = WorkloadLookup(cluster, namespace, pod);
                    let lookup_ref: &dyn WorkloadKeyRef = &lookup;
                    if let Some(verdict) =
                        active_verdict(snapshot.workload_rules.get(lookup_ref), now_ms)
                    {
                        return verdict;
                    }
                }
                if let Some(ip) = pod_ip {
                    let canon = canonical_ip(*ip);
                    return active_verdict(snapshot.ip_rules.get(&canon), now_ms)
                        .or_else(|| active_cidr_verdict(&snapshot.cidr_rules, canon, now_ms))
                        .unwrap_or(BanVerdict::Allow);
                }
                BanVerdict::Allow
            }
        }
    }

    /// Atomically applies `cmd` under a single-writer lock while keeping [`BanTable::check`]
    /// 100% lock-free via `ArcSwap::load()`, pruning periodically or on table capacity pressure.
    /// The returned [`ApplyOutcome`] tells a caller that also saves the command whether to.
    pub fn apply(&self, cmd: &EnforcementCommand, now_ms: u64) -> ApplyOutcome {
        self.apply_all(std::slice::from_ref(cmd), now_ms)
    }

    /// Atomically applies every command in `cmds` under a single write lock, cloning each mutated
    /// inner map at most once across the entire batch and publishing a single `ArcSwap` snapshot.
    pub fn apply_batch(&self, cmds: &[EnforcementCommand], now_ms: u64) {
        self.apply_all(cmds, now_ms);
    }

    /// Applies `cmds` and returns the outcome of the last one.
    fn apply_all(&self, cmds: &[EnforcementCommand], now_ms: u64) -> ApplyOutcome {
        let mut outcome = ApplyOutcome::Unchanged;
        if cmds.is_empty() { return outcome; }
        let mut applies = self.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let prev = *applies;
        let count = u64::try_from(cmds.len()).unwrap_or(u64::MAX);
        *applies = prev.wrapping_add(count);

        let current = self.state.load();
        let mut next = (**current).clone();
        let mut changed = false;
        if crossed_prune_interval(prev, count) {
            changed |= prune_expired(&mut next, now_ms);
        }
        if cmds.len() >= 16 {
            reserve_batch_maps(&mut next, cmds, now_ms, self.max_entries);
        }
        for cmd in cmds {
            let applied = apply_to_snapshot(&mut next, cmd, now_ms, self.max_entries);
            changed |= applied;
            outcome = ApplyOutcome::of(applied, &next, cmd);
        }
        if changed {
            self.state.store(Arc::new(next));
        }
        outcome
    }

    /// Atomically replaces `allowlist_cidrs` (canonicalizing IPv4-mapped IPv6 CIDRs) while
    /// preserving all existing IP, session, workload, and credential rules in O(1).
    pub fn replace_allowlist(&self, allowlist: Vec<IpNet>) {
        let _write_guard = self.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        let current = self.state.load();
        let mut next = (**current).clone();
        next.allowlist = Arc::from(normalized);
        self.state.store(Arc::new(next));
    }
}

/// [`Enforcer`] adapter that applies durable commands into a shared [`BanTable`].
#[derive(Debug, Clone)]
pub struct LocalBanEnforcer {
    table: Arc<BanTable>,
}

impl LocalBanEnforcer {
    /// Wraps an existing [`BanTable`] so outbox commands update hot-path state.
    pub fn new(table: Arc<BanTable>) -> Self {
        Self { table }
    }
}

impl Enforcer for LocalBanEnforcer {
    fn name(&self) -> &'static str {
        "local_ban"
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(async move {
            // Anchor pruning and expiry to `cmd.created_at_ms` so synthetic/replayed commands
            // are evaluated consistently regardless of wall-clock drift.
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
