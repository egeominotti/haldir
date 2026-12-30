use std::net::IpAddr;
use std::sync::{MutexGuard, PoisonError};

use haldir_core::{
    ActorKey, ActorState, CanaryId, CoreEffect, HaldirConfig, Observation, OffenseEscalation, OffenseLedger,
    OffenseRecord, VirtualTimestamp,
};
use ipnet::IpNet;

use super::ops::canonicalize_net;
use super::{BanTable, BanVerdict};

/// The offence history lives next to the bans because every surface shares this table and every
/// unban goes through it. Its lock is a leaf: nothing else is locked while it is held.
impl BanTable {
    /// Whether one more event of `ip` that changes nothing goes to the database: see `event_share.rs`.
    /// `given_keys` are those that it was shown.
    pub fn may_save_event(&self, ip: IpAddr, now_ms: u64, given_keys: &[CanaryId]) -> bool {
        let fits = self.event_shares.take(ip, now_ms, given_keys);
        if !fits { metrics::counter!("haldir_events_not_saved_total").increment(1); }
        fits
    }

    /// Counts a finding against the address of `actor` and returns how long to ban it.
    /// See [`OffenseLedger::escalate`].
    pub fn escalate_offense(
        &self, actor: &ActorKey, base_ttl_secs: u64, now_ms: u64, policy: &HaldirConfig,
    ) -> OffenseEscalation {
        let Some(ip) = actor.ip() else {
            let ttl_secs = base_ttl_secs.max(1).min(policy.classifier.max_ttl_secs);
            return OffenseEscalation { offense_count: 1, ttl_secs, record: None };
        };
        let already_banned = self.check(actor, None, now_ms) != BanVerdict::Allow;
        self.ledger().escalate(ip, already_banned, base_ttl_secs, now_ms, policy)
    }

    /// Runs the containment state machine with the offence history of the actor's address.
    /// See [`OffenseLedger::evaluate`].
    pub fn evaluate_offense(
        &self, prev: ActorState, obs: Observation, now_ms: u64, policy: &HaldirConfig,
    ) -> (ActorState, Vec<CoreEffect>, Option<OffenseRecord>) {
        self.ledger().evaluate(prev, obs, VirtualTimestamp(now_ms), policy)
    }

    /// Offences currently held against `ip`.
    pub fn offense_count(&self, ip: IpAddr, now_ms: u64, policy: &HaldirConfig) -> u32 {
        self.ledger().offense_count(ip, now_ms, policy)
    }

    /// Loads the offence history saved by a previous run.
    pub fn restore_offenses(&self, records: impl IntoIterator<Item = OffenseRecord>) {
        self.ledger().restore(records);
    }

    pub(super) fn forget_offenses(&self, network: IpNet) {
        self.ledger().forget(canonicalize_net(network));
    }

    fn ledger(&self) -> MutexGuard<'_, OffenseLedger> {
        self.offenses.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
