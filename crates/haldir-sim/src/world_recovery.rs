use std::net::{IpAddr, Ipv4Addr};

use haldir_core::{
    ActorKey, CanaryEngine, ContainmentState, EnforcementAction, EnforcementCommand, KeyRing,
    VirtualFs,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_storage::SqliteStore;

use crate::actors::ActorRole;
use crate::clock::SimEvent;
use crate::oracle::{InvariantViolation, OracleSnapshot};
use crate::world::{MAX_INLINE_PERMITS, MAX_TARPIT_PERMITS, SimWorld};

const MAX_RECOVERY_DRAIN_STEPS: u32 = 100;

impl SimWorld {
    pub(crate) fn handle_outbox_drain(&mut self, tick: u64) -> Result<(), InvariantViolation> {
        let now_ms = self.clock.now_ms();
        let rows = self
            .store_ref(tick)?
            .claim_pending_outbox(now_ms, 64)
            .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "storage_claim_outbox", err.to_string()))?;
        if rows.is_empty() {
            return Ok(());
        }
        if let Some(recover_at) = self.chaos.maybe_trigger_enforcer_outage(now_ms) {
            self.report.enforcer_outages = self.report.enforcer_outages.saturating_add(1);
            self.queue.push(recover_at, SimEvent::EnforcerRecover);
        }
        let outage = self.chaos.is_enforcer_down(now_ms);
        for row in rows {
            if outage {
                let backoff = self
                    .policy
                    .enforce
                    .outbox_initial_backoff_ms
                    .saturating_mul(1u64.checked_shl(row.attempts.min(3)).unwrap_or(8))
                    .min(self.policy.enforce.outbox_max_backoff_ms);
                self.store_ref(tick)?
                    .nack_outbox(row.id, now_ms.saturating_add(backoff), self.policy.enforce.outbox_max_attempts, "simulated enforcer outage")
                    .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "storage_nack_outbox", err.to_string()))?;
                self.report.outbox_retries = self.report.outbox_retries.saturating_add(1);
                continue;
            }
            let revoked_hash = match &row.action {
                EnforcementAction::RevokeCredential { token_hash, .. } => Some(*token_hash),
                _ => None,
            };
            let cmd = EnforcementCommand {
                idempotency_key: row.idempotency_key,
                action: row.action,
                created_at_ms: row.created_at_ms,
                ttl_secs: row.ttl_secs,
            };
            self.ban_table.apply(&cmd, now_ms);
            self.store_ref(tick)?
                .ack_outbox(row.id)
                .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "storage_ack_outbox", err.to_string()))?;
            if let Some(hash) = revoked_hash {
                self.delivered_revocations.insert(hash);
            }
            self.report.outbox_delivered = self.report.outbox_delivered.saturating_add(1);
        }
        Ok(())
    }

    pub(crate) fn handle_restart(&mut self, tick: u64) -> Result<(), InvariantViolation> {
        let now_ms = self.clock.now_ms();
        drop(self.store.take());
        let reopened = SqliteStore::open(&self.db_path)
            .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "restart_reopen_wal", err.to_string()))?;
        let active_canaries = reopened
            .load_active_canaries()
            .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "restart_load_canaries", err.to_string()))?;
        self.canary_engine = CanaryEngine::new(KeyRing::new(1, self.canary_secret, vec![]), active_canaries);

        let recovered_actors = self.reload_persisted_actors(&reopened, tick)?;
        let recovered_vfs = self.reload_persisted_vfs(&reopened, tick)?;

        self.ban_table = BanTable::new(self.policy.allowlist_cidrs.clone());
        let delivered = reopened
            .list_active_delivered_enforcements(now_ms)
            .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "restart_load_enforcements", err.to_string()))?;
        let mut rehydrated_revocations = 0u64;
        for cmd in &delivered {
            if matches!(cmd.action, EnforcementAction::RevokeCredential { .. }) {
                rehydrated_revocations = rehydrated_revocations.saturating_add(1);
            }
            self.ban_table.apply(cmd, now_ms);
        }
        self.rehydrate_ban_table_from_actors(now_ms);
        self.verify_delivered_revocations(now_ms, tick)?;

        // Advance permit epoch so pre-crash permit release timers cannot underflow live leases.
        self.permit_epoch = self.permit_epoch.saturating_add(1);
        self.inline_in_use = 0;
        self.tarpit_in_use = 0;
        self.store = Some(reopened);
        self.report.restarts = self.report.restarts.saturating_add(1);
        self.report.actors_recovered = self.report.actors_recovered.saturating_add(recovered_actors);
        self.report.vfs_overlays_recovered = self.report.vfs_overlays_recovered.saturating_add(recovered_vfs);
        self.report.delivered_revocations_rehydrated = self
            .report
            .delivered_revocations_rehydrated
            .saturating_add(rehydrated_revocations);
        self.hasher.update(b"restart");
        self.hasher.update(&recovered_actors.to_le_bytes());
        self.hasher.update(&recovered_vfs.to_le_bytes());
        self.hasher.update(&rehydrated_revocations.to_le_bytes());
        Ok(())
    }

    fn reload_persisted_actors(&mut self, store: &SqliteStore, tick: u64) -> Result<u64, InvariantViolation> {
        let mut recovered = 0u64;
        for (&idx, expected) in &self.persisted_actors {
            let Some(actor_state) = store
                .get_actor(&expected.key)
                .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "restart_load_actor", err.to_string()))?
            else {
                return Err(InvariantViolation::new(self.cfg.seed, tick, "restart_actor_missing", format!("actor idx={idx} key={:?} missing after WAL reload", expected.key)));
            };
            if actor_state.containment != expected.containment || actor_state.offense_count != expected.offense_count {
                return Err(InvariantViolation::new(self.cfg.seed, tick, "restart_actor_mismatch", format!("actor idx={idx} key={:?} mismatch after WAL reload", expected.key)));
            }
            self.actor_states.insert(idx, actor_state);
            recovered = recovered.saturating_add(1);
        }
        Ok(recovered)
    }

    fn reload_persisted_vfs(&mut self, store: &SqliteStore, tick: u64) -> Result<u64, InvariantViolation> {
        let readme_nonce = format!("sim-readme-{}", self.cfg.seed);
        let mut recovered = 0u64;
        for (session_id, expected_deltas) in &self.persisted_vfs {
            let loaded = store
                .load_vfs_overlay(session_id)
                .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "restart_load_vfs", err.to_string()))?;
            let mut vfs = VirtualFs::with_ubuntu_seed(&self.aws_canary.token, &readme_nonce);
            vfs.apply_deltas(&loaded)
                .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "restart_replay_vfs", err.to_string()))?;
            if vfs.export_overlay() != *expected_deltas {
                return Err(InvariantViolation::new(self.cfg.seed, tick, "restart_vfs_mismatch", format!("VFS overlay mismatch for {session_id}")));
            }
            self.vfs_sessions.insert(session_id.clone(), vfs);
            recovered = recovered.saturating_add(1);
        }
        Ok(recovered)
    }

    fn verify_delivered_revocations(&self, now_ms: u64, tick: u64) -> Result<(), InvariantViolation> {
        let probe = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250)));
        for &token_hash in &self.delivered_revocations {
            if self.ban_table.check(&probe, Some(token_hash), now_ms) != BanVerdict::Drop {
                return Err(InvariantViolation::new(
                    self.cfg.seed,
                    tick,
                    "restart_revocation_lost",
                    "previously delivered RevokeCredential missing from BanTable after restart",
                ));
            }
        }
        Ok(())
    }

    fn rehydrate_ban_table_from_actors(&self, now_ms: u64) {
        for state in self.persisted_actors.values() {
            if now_ms >= state.expires_at_ms {
                continue;
            }
            let remaining_secs = state.expires_at_ms.saturating_sub(now_ms).div_ceil(1_000);
            let action = match state.containment {
                ContainmentState::Tarpitted => EnforcementAction::TarpitIp { actor: state.key.clone(), ttl_secs: remaining_secs },
                ContainmentState::Blocked => {
                    let Some(ip) = state.key.ip() else { continue };
                    EnforcementAction::DropIp { ip, ttl_secs: remaining_secs }
                }
                _ => continue,
            };
            let cmd = EnforcementCommand::new(action, None, u64::from(state.offense_count), now_ms, remaining_secs);
            self.ban_table.apply(&cmd, now_ms);
        }
    }

    pub(crate) fn run_recovery_drain(&mut self, tick: u64) -> Result<(), InvariantViolation> {
        self.chaos.clear_outage();
        for _ in 0..MAX_RECOVERY_DRAIN_STEPS {
            self.handle_outbox_drain(tick)?;
            let counts = self
                .store_ref(tick)?
                .count_rows()
                .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "storage_count", err.to_string()))?;
            if counts.outbox_pending == 0 {
                break;
            }
            let next_ms = self.clock.now_ms().saturating_add(self.policy.enforce.outbox_max_backoff_ms);
            self.clock.advance_to(next_ms);
        }
        let counts = self
            .store_ref(tick)?
            .count_rows()
            .map_err(|err| InvariantViolation::new(self.cfg.seed, tick, "storage_count", err.to_string()))?;
        self.oracle.check_recovery(self.cfg.seed, tick, &counts)?;
        self.check_all_invariants(tick)
    }

    pub(crate) fn check_all_invariants(&mut self, tick: u64) -> Result<(), InvariantViolation> {
        let now_ms = self.clock.now_ms();
        let limits = self.router.limits();
        let mut benign_violation = self.pending_benign_violation.clone();
        let mut allowlist_violation = self.pending_allowlist_violation.clone();
        let mut session_budget_violation = None;

        for actor in &self.actors {
            let Some(state) = self.actor_states.get(&actor.idx) else {
                continue;
            };
            let contained = matches!(state.containment, ContainmentState::Tarpitted | ContainmentState::Blocked);
            match actor.role {
                ActorRole::BenignUser if contained || self.ban_table.check(&actor.key, None, now_ms) != BanVerdict::Allow => {
                    benign_violation = Some(format!("actor={:?} state={:?} verdict={:?}", actor.key, state.containment, self.ban_table.check(&actor.key, None, now_ms)));
                }
                ActorRole::AllowlistedAdmin if contained || self.ban_table.check(&actor.key, Some(self.aws_token_hash), now_ms) != BanVerdict::Allow => {
                    allowlist_violation = Some(format!("actor={:?} state={:?} verdict={:?}", actor.key, state.containment, self.ban_table.check(&actor.key, Some(self.aws_token_hash), now_ms)));
                }
                _ => {}
            }
            let t1_used = self.router.session_tokens_t1(&actor.session_id);
            let t2_used = self.router.session_tokens_t2(&actor.session_id);
            if t1_used > limits.max_session_tokens_t1 || t2_used > limits.max_session_tokens_t2 {
                session_budget_violation = Some(format!("session={} t1={t1_used}/{} t2={t2_used}/{}", actor.session_id, limits.max_session_tokens_t1, limits.max_session_tokens_t2));
            }
        }

        self.oracle.check_tick(OracleSnapshot {
            seed: self.cfg.seed,
            tick,
            allowlist_violation,
            benign_violation,
            fail_open_violation: self.pending_fail_open_violation.clone(),
            session_budget_violation,
            active_t1: self.router.active_t1(),
            max_t1: limits.max_concurrent_t1,
            active_t2: self.router.active_t2(),
            max_t2: limits.max_concurrent_t2,
            scanner_llm_spend: self.scanner_llm_spend,
            tarpit_in_use: self.tarpit_in_use,
            max_tarpit: MAX_TARPIT_PERMITS,
            inline_in_use: self.inline_in_use,
            max_inline: MAX_INLINE_PERMITS,
            inline_blocked_by_tarpit: self.inline_blocked_by_tarpit,
            passive_violation: self.pending_passive_violation.clone(),
            tarpit_coherence_violation: self.pending_coherence_violation.clone(),
        })
    }
}
