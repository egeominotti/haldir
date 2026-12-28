//! The bans that must hold: every one the simulated node ordered, until it expires.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use haldir_enforce::{BanTable, BanVerdict};

/// Kept apart from everything under test, which must agree with it at any time, also after a restart.
#[derive(Default)]
pub(crate) struct StandingBans {
    ips: BTreeMap<IpAddr, u64>,
    credentials: BTreeMap<[u8; 32], u64>,
}

impl StandingBans {
    /// Remembers what `cmd` bans, and until when.
    pub(crate) fn note(&mut self, cmd: &EnforcementCommand) {
        let until_ms = cmd.created_at_ms.saturating_add(cmd.ttl_secs.saturating_mul(1_000));
        match &cmd.action {
            EnforcementAction::DropIp { ip, .. }
            | EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip), .. } => {
                hold(&mut self.ips, canonical_ip(*ip), cmd.created_at_ms, until_ms);
            }
            EnforcementAction::RevokeCredential { token_hash, .. } => {
                hold(&mut self.credentials, *token_hash, cmd.created_at_ms, until_ms);
            }
            _ => {}
        }
    }

    /// Describes a ban in force at `now_ms` that `table` does not know.
    pub(crate) fn find_lost(&self, table: &BanTable, now_ms: u64) -> Option<String> {
        let verdict = |ip, credential| table.check(&ActorKey::Ip(ip), credential, now_ms);
        for (&ip, &until_ms) in &self.ips {
            if now_ms < until_ms && verdict(ip, None) == BanVerdict::Allow {
                return Some(format!("{ip} is allowed at {now_ms} ms but banned until {until_ms} ms"));
            }
        }
        let bystander = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250));
        for (&hash, &until_ms) in &self.credentials {
            if now_ms < until_ms && verdict(bystander, Some(hash)) != BanVerdict::Drop {
                return Some(format!("a credential is accepted at {now_ms} ms but revoked until {until_ms} ms"));
            }
        }
        None
    }
}

/// A ban ordered during another one may be the same offence, which storage does not extend: only
/// the end of the first one is certain.
fn hold<K: Ord>(bans: &mut BTreeMap<K, u64>, key: K, from_ms: u64, until_ms: u64) {
    let end = bans.entry(key).or_insert(until_ms);
    if *end <= from_ms {
        *end = until_ms;
    }
}

#[cfg(test)]
mod tests {
    use haldir_core::DeploymentMode;
    use haldir_enforce::BanTable;

    use crate::actors::ActorRole;
    use crate::config::{ChaosConfig, SimConfig};
    use crate::world::SimWorld;

    /// A world in which every attacker that trips canaries has been banned for it.
    fn world_with_bans(mode: DeploymentMode) -> SimWorld {
        let chaos = ChaosConfig { packet_drop_pct: 0, ..ChaosConfig::default() };
        let mut world = SimWorld::new(SimConfig { seed: 3, ticks: 100, mode, chaos }).expect("world");
        for tick in 0..12 {
            for idx in 0..world.actors.len() {
                // The permits of ordinary requests are given back by the event queue, unused here.
                if world.actors[idx].role != ActorRole::BenignUser {
                    world.handle_actor_turn(idx, tick).expect("turn");
                }
            }
            let next_ms = world.clock.now_ms() + 60;
            world.clock.advance_to(next_ms);
        }
        world.check_all_invariants(12).expect("nothing is lost yet");
        world
    }

    #[test]
    fn a_ban_missing_from_the_table_is_reported() {
        for mode in [DeploymentMode::Inline, DeploymentMode::Standalone] {
            let mut world = world_with_bans(mode);
            world.ban_table = BanTable::new(world.policy.allowlist_cidrs.clone());
            let err = world.check_all_invariants(13).expect_err("every ban is gone");
            assert_eq!(err.invariant, "ban_lost");
        }
    }

    #[test]
    fn a_ban_that_is_not_saved_is_reported_at_the_restart() {
        for role in [ActorRole::Scanner, ActorRole::ReActAiAgent, ActorRole::HoneypotAwareAiAgent] {
            let mut world = world_with_bans(DeploymentMode::Standalone);
            let actor = world.actors.iter().find(|a| a.role == role).expect("actor");
            let ip = actor.key.ip().expect("ip");
            let store = world.store_ref(12).expect("store");
            assert!(store.unban_ip(ip).expect("delete") > 0, "{role:?}");
            // Only the ban is lost, not what is known about the actor.
            store.upsert_actor(&world.persisted_actors[&actor.idx]).expect("actor");
            world.check_all_invariants(12).expect("still in the table");
            world.handle_restart(13).expect("restart");
            let err = world.check_all_invariants(13).expect_err("one ban is gone");
            assert_eq!(err.invariant, "ban_lost");
            assert!(err.detail.contains(&ip.to_string()), "{role:?}: {err}");
        }
    }
}
