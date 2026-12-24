//! Offence history per client address, refining `formal/tla/HaldirOffense.tla`.
//!
//! Bans may target a single session (IP + fingerprint), but the history that decides how long the
//! next ban lasts belongs to the address, so changing the User-Agent does not reset it. It only
//! ever lengthens a ban: what the ban covers is decided elsewhere and does not depend on it.

use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;

use super::helpers::{escalated_ttl_secs, ipv6_prefix_cidr_for_ip};
use super::{ActorState, ContainmentState, CoreEffect, Observation, VirtualTimestamp, evaluate};
use crate::actor::{ActorKey, canonical_ip};
use crate::policy::HaldirConfig;

/// Offence history of one address: an IPv4 host, an IPv6 host, or the IPv6 prefix configured in
/// `enforce.ipv6_prefix_ban_len`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffenseRecord {
    pub network: IpNet,
    pub offense_count: u32,
    /// Until then every finding on the address belongs to the offence already counted.
    pub epoch_until_ms: u64,
    /// End of the last ban; the quiet period starts here.
    pub last_ban_until_ms: u64,
}

impl OffenseRecord {
    const fn is_forgotten(&self, now_ms: u64, policy: &HaldirConfig) -> bool {
        let quiet_ms = policy.classifier.offense_decay_secs.saturating_mul(1_000);
        now_ms >= self.last_ban_until_ms.saturating_add(quiet_ms)
    }
}

/// How long to ban an address for the offence at hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffenseEscalation {
    pub offense_count: u32,
    pub ttl_secs: u64,
    /// The updated history, to be saved with the ban; `None` for an allowlisted address.
    pub record: Option<OffenseRecord>,
}

/// Bounded in-memory offence history keyed by address.
#[derive(Debug)]
pub struct OffenseLedger {
    records: HashMap<IpNet, OffenseRecord>,
    max_records: usize,
}

impl OffenseLedger {
    /// Creates an empty ledger tracking at most `max_records` addresses (clamped to >= 1).
    pub fn new(max_records: usize) -> Self {
        Self { records: HashMap::new(), max_records: max_records.max(1) }
    }

    /// Number of addresses currently tracked.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` when no address has a history.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Offences counted for `ip` so far, or 0 once its quiet period is over.
    pub fn offense_count(&self, ip: IpAddr, now_ms: u64, policy: &HaldirConfig) -> u32 {
        self.live(network_of(ip, policy), now_ms, policy).map_or(0, |r| r.offense_count)
    }

    /// Records a ban of `ip` and returns its length: `base_ttl_secs` doubled for every earlier
    /// offence, up to `classifier.max_ttl_secs`. Findings inside an offence already being
    /// punished, or on a client that is `already_banned`, do not count as another one.
    pub fn escalate(
        &mut self, ip: IpAddr, already_banned: bool, base_ttl_secs: u64, now_ms: u64,
        policy: &HaldirConfig,
    ) -> OffenseEscalation {
        let max_ttl_secs = policy.classifier.max_ttl_secs;
        let base_ttl_secs = base_ttl_secs.max(1);
        if policy.is_allowlisted(ip) {
            let ttl_secs = base_ttl_secs.min(max_ttl_secs);
            return OffenseEscalation { offense_count: 1, ttl_secs, record: None };
        }
        let network = network_of(ip, policy);
        let offense_count = match self.live(network, now_ms, policy) {
            Some(r) if already_banned || now_ms < r.epoch_until_ms => r.offense_count,
            Some(r) => r.offense_count.saturating_add(1),
            None => 1,
        };
        let ttl_secs = escalated_ttl_secs(base_ttl_secs, offense_count, max_ttl_secs);
        let until_ms = now_ms.saturating_add(ttl_secs.saturating_mul(1_000));
        let record = self.note_ban(network, offense_count, already_banned, until_ms, now_ms, policy);
        OffenseEscalation { offense_count, ttl_secs, record: Some(record) }
    }

    /// Runs [`evaluate`] with the history of the actor's address in place of the count kept in
    /// `prev`, then records the ban it emitted, if any.
    pub fn evaluate(
        &mut self, mut prev: ActorState, obs: Observation, now: VirtualTimestamp,
        policy: &HaldirConfig,
    ) -> (ActorState, Vec<CoreEffect>, Option<OffenseRecord>) {
        let ip = match &prev.key {
            ActorKey::Ip(ip) | ActorKey::Session { ip, .. } if !policy.is_allowlisted(*ip) => *ip,
            _ => {
                let (next, effects) = evaluate(prev, obs, now, policy);
                return (next, effects, None);
            }
        };
        let network = network_of(ip, policy);
        let live = self.live(network, now.0, policy);
        if live.is_none() && prev.containment.is_active_containment() {
            // An unban forgot this address: the state kept for the session is stale.
            prev.containment = ContainmentState::PassThrough;
            prev.expires_at_ms = 0;
        }
        let already_banned =
            prev.containment.is_active_containment() && now.0 < prev.expires_at_ms;
        // `evaluate` adds the new offence itself, unless the actor is still banned.
        prev.offense_count = live.map_or(0, |r| {
            let same_offense = !already_banned && now.0 < r.epoch_until_ms;
            r.offense_count.saturating_sub(u32::from(same_offense))
        });
        let (next, effects) = evaluate(prev, obs, now, policy);
        let ban_ttl_secs = effects
            .iter()
            .filter_map(|effect| match effect {
                CoreEffect::EnqueueEnforcement(cmd) => Some(cmd.ttl_secs),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        if ban_ttl_secs == 0 {
            return (next, effects, None);
        }
        let until_ms = now.0.saturating_add(ban_ttl_secs.saturating_mul(1_000));
        let record =
            self.note_ban(network, next.offense_count, already_banned, until_ms, now.0, policy);
        (next, effects, Some(record))
    }

    /// Forgets every address that contains, or is contained in, `network`.
    pub fn forget(&mut self, network: IpNet) {
        self.records.retain(|known, _| !known.contains(&network) && !network.contains(known));
    }

    /// Loads saved records, keeping for each address the one whose ban ends last.
    pub fn restore(&mut self, records: impl IntoIterator<Item = OffenseRecord>) {
        for record in records {
            let newer = self
                .records
                .get(&record.network)
                .is_none_or(|known| known.last_ban_until_ms <= record.last_ban_until_ms);
            if newer {
                self.make_room_for(record.network);
                self.records.insert(record.network, record);
            }
        }
    }

    fn live(&self, network: IpNet, now_ms: u64, policy: &HaldirConfig) -> Option<OffenseRecord> {
        let mut record = *self.records.get(&network)?;
        // No ban lasts longer than `max_ttl_secs`: a later end was written while the clock was
        // ahead. The count stays, but the offence must not stay open until that date.
        let latest_ms = now_ms.saturating_add(policy.classifier.max_ttl_secs.saturating_mul(1_000));
        if record.epoch_until_ms > latest_ms {
            record.epoch_until_ms = now_ms;
        }
        record.last_ban_until_ms = record.last_ban_until_ms.min(latest_ms);
        (!record.is_forgotten(now_ms, policy)).then_some(record)
    }

    fn note_ban(
        &mut self, network: IpNet, offense_count: u32, already_banned: bool, until_ms: u64,
        now_ms: u64, policy: &HaldirConfig,
    ) -> OffenseRecord {
        let record = match self.live(network, now_ms, policy) {
            Some(known) => {
                // Only the ban that opened an offence, or its renewal, decides how long it stays
                // open: sessions banned later must not postpone the next escalation forever.
                let epoch_until_ms = if now_ms >= known.epoch_until_ms {
                    until_ms
                } else if already_banned {
                    known.epoch_until_ms.max(until_ms)
                } else {
                    known.epoch_until_ms
                };
                OffenseRecord {
                    network,
                    offense_count: known.offense_count.max(offense_count),
                    epoch_until_ms,
                    last_ban_until_ms: known.last_ban_until_ms.max(until_ms),
                }
            }
            None => OffenseRecord {
                network,
                offense_count,
                epoch_until_ms: until_ms,
                last_ban_until_ms: until_ms,
            },
        };
        if self.records.len() >= self.max_records && !self.records.contains_key(&network) {
            self.records.retain(|_, r| !r.is_forgotten(now_ms, policy));
        }
        self.make_room_for(network);
        self.records.insert(network, record);
        record
    }

    /// Drops an eighth of a full ledger at once, so a flood of new addresses does not scan it for
    /// each of them. Repeat offenders go last: a botnet cannot flush their history.
    fn make_room_for(&mut self, network: IpNet) {
        if self.records.len() < self.max_records || self.records.contains_key(&network) {
            return;
        }
        let mut by_value: Vec<(u32, u64, IpNet)> = self
            .records
            .values()
            .map(|r| (r.offense_count, r.last_ban_until_ms, r.network))
            .collect();
        let evicted = (self.max_records / 8).clamp(1, by_value.len());
        by_value.select_nth_unstable(evicted - 1);
        for (_, _, victim) in &by_value[..evicted] {
            self.records.remove(victim);
        }
    }
}

fn network_of(ip: IpAddr, policy: &HaldirConfig) -> IpNet {
    ipv6_prefix_cidr_for_ip(ip, policy.enforce.ipv6_prefix_ban_len)
        .unwrap_or_else(|| IpNet::from(canonical_ip(ip)))
}
