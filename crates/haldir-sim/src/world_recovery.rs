use haldir_core::{
    CanaryEngine, ContainmentState, EnforcementAction, EnforcementCommand, KeyRing, VirtualFs,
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
            .map_err(|err| {
                InvariantViolation::new(
                    self.cfg.seed,
                    tick,
                    "storage_claim_outbox",
                    err.to_string(),
                )
            })?;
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
                    .nack_outbox(
                        row.id,
                        now_ms.saturating_add(backoff),
                        self.policy.enforce.outbox_max_attempts,
                        "simulated enforcer outage",
                    )
                    .map_err(|err| {
                        InvariantViolation::new(
                            self.cfg.seed,
                            tick,
                            "storage_nack_outbox",
                            err.to_string(),
                        )
                    })?;
                self.report.outbox_retries = self.report.outbox_retries.saturating_add(1);
                continue;
            }
            let cmd = EnforcementCommand {
                idempotency_key: row.idempotency_key,
                action: row.action,
                created_at_ms: row.created_at_ms,
                ttl_secs: row.ttl_secs,
            };
            self.ban_table.apply(&cmd, now_ms);
            self.store_ref(tick)?.ack_outbox(row.id).map_err(|err| {
                InvariantViolation::new(
                    self.cfg.seed,
                    tick,
                    "storage_ack_outbox",
                    err.to_string(),
                )
            })?;
            self.report.outbox_delivered = self.report.outbox_delivered.saturating_add(1);
        }
        Ok(())
    }

    pub(crate) fn handle_restart(&mut self, tick: u64) -> Result<(), InvariantViolation> {
        drop(self.store.take());
        let reopened = SqliteStore::open(&self.db_path).map_err(|err| {
            InvariantViolation::new(self.cfg.seed, tick, "restart_reopen_wal", err.to_string())
        })?;
        let active_canaries = reopened.load_active_canaries().map_err(|err| {
            InvariantViolation::new(
                self.cfg.seed,
                tick,
                "restart_load_canaries",
                err.to_string(),
            )
        })?;
        self.canary_engine =
            CanaryEngine::new(KeyRing::new(1, self.canary_secret, vec![]), active_canaries);

        let mut recovered_actors = 0u64;
        for (&idx, expected) in &self.persisted_actors {
            let loaded = reopened.get_actor(&expected.key).map_err(|err| {
                InvariantViolation::new(
                    self.cfg.seed,
                    tick,
                    "restart_load_actor",
                    err.to_string(),
                )
            })?;
            let Some(actor_state) = loaded else {
                return Err(InvariantViolation::new(
                    self.cfg.seed,
                    tick,
                    "restart_actor_missing",
                    format!("persisted actor idx={idx} missing after WAL reload"),
                ));
            };
            if actor_state.containment != expected.containment
                || actor_state.offense_count != expected.offense_count
            {
                return Err(InvariantViolation::new(
                    self.cfg.seed,
                    tick,
                    "restart_actor_mismatch",
                    format!("actor idx={idx} mismatch after WAL reload"),
                ));
            }
            self.actor_states.insert(idx, actor_state);
            recovered_actors = recovered_actors.saturating_add(1);
        }

        let readme_nonce = format!("sim-readme-{}", self.cfg.seed);
        let mut recovered_vfs = 0u64;
        for (session_id, expected_deltas) in &self.persisted_vfs {
            let loaded = reopened.load_vfs_overlay(session_id).map_err(|err| {
                InvariantViolation::new(self.cfg.seed, tick, "restart_load_vfs", err.to_string())
            })?;
            let mut vfs = VirtualFs::with_ubuntu_seed(&self.aws_canary.token, &readme_nonce);
            vfs.apply_deltas(&loaded).map_err(|err| {
                InvariantViolation::new(self.cfg.seed, tick, "restart_replay_vfs", err.to_string())
            })?;
            if vfs.export_overlay() != *expected_deltas {
                return Err(InvariantViolation::new(
                    self.cfg.seed,
                    tick,
                    "restart_vfs_mismatch",
                    format!("VFS overlay mismatch for {session_id}"),
                ));
            }
            self.vfs_sessions.insert(session_id.clone(), vfs);
            recovered_vfs = recovered_vfs.saturating_add(1);
        }

        self.ban_table = BanTable::new(self.policy.allowlist_cidrs.clone());
        self.rehydrate_ban_table_from_actors(self.clock.now_ms());
        self.store = Some(reopened);
        self.report.restarts = self.report.restarts.saturating_add(1);
        self.report.actors_recovered = self.report.actors_recovered.saturating_add(recovered_actors);
        self.report.vfs_overlays_recovered = self
            .report
            .vfs_overlays_recovered
            .saturating_add(recovered_vfs);
        self.hasher.update(b"restart");
        self.hasher.update(&recovered_actors.to_le_bytes());
        self.hasher.update(&recovered_vfs.to_le_bytes());
        Ok(())
    }

    pub(crate) fn rehydrate_ban_table_from_actors(&self, now_ms: u64) {
        for state in self.persisted_actors.values() {
            if now_ms >= state.expires_at_ms {
                continue;
            }
            let remaining_secs = state.expires_at_ms.saturating_sub(now_ms).div_ceil(1_000);
            let action = match state.containment {
                ContainmentState::Tarpitted => EnforcementAction::TarpitIp {
                    actor: state.key.clone(),
                    ttl_secs: remaining_secs,
                },
                ContainmentState::Blocked => {
                    let Some(ip) = state.key.ip() else { continue };
                    EnforcementAction::DropIp {
                        ip,
                        ttl_secs: remaining_secs,
                    }
                }
                _ => continue,
            };
            let cmd = EnforcementCommand::new(
                action,
                None,
                u64::from(state.offense_count),
                now_ms,
                remaining_secs,
            );
            self.ban_table.apply(&cmd, now_ms);
        }
    }

    pub(crate) fn run_recovery_drain(&mut self, tick: u64) -> Result<(), InvariantViolation> {
        self.chaos.clear_outage();
        for _ in 0..MAX_RECOVERY_DRAIN_STEPS {
            self.handle_outbox_drain(tick)?;
            let counts = self.store_ref(tick)?.count_rows().map_err(|err| {
                InvariantViolation::new(self.cfg.seed, tick, "storage_count", err.to_string())
            })?;
            if counts.outbox_pending == 0 {
                break;
            }
            let next_ms = self
                .clock
                .now_ms()
                .saturating_add(self.policy.enforce.outbox_max_backoff_ms);
            self.clock.advance_to(next_ms);
        }
        let counts = self.store_ref(tick)?.count_rows().map_err(|err| {
            InvariantViolation::new(self.cfg.seed, tick, "storage_count", err.to_string())
        })?;
        self.oracle.check_recovery(self.cfg.seed, tick, &counts)?;
        self.check_all_invariants(tick)
    }

    pub(crate) fn check_all_invariants(&mut self, tick: u64) -> Result<(), InvariantViolation> {
        let now_ms = self.clock.now_ms();
        let mut benign_blocked = self.pending_benign_violation;
        let mut allowlisted_blocked = self.pending_allowlist_violation;

        for actor in &self.actors {
            let Some(state) = self.actor_states.get(&actor.idx) else {
                continue;
            };
            let contained = matches!(
                state.containment,
                ContainmentState::Tarpitted | ContainmentState::Blocked
            );
            match actor.role {
                ActorRole::BenignUser
                    if contained
                        || self.ban_table.check(&actor.key, None, now_ms) != BanVerdict::Allow =>
                {
                    benign_blocked = true;
                }
                ActorRole::AllowlistedAdmin
                    if contained
                        || self
                            .ban_table
                            .check(&actor.key, Some(self.aws_token_hash), now_ms)
                            != BanVerdict::Allow =>
                {
                    allowlisted_blocked = true;
                }
                _ => {}
            }
        }

        let limits = self.router.limits();
        self.oracle.check_tick(OracleSnapshot {
            seed: self.cfg.seed,
            tick,
            allowlisted_blocked,
            benign_blocked,
            active_t1: self.router.active_t1(),
            max_t1: limits.max_concurrent_t1,
            active_t2: self.router.active_t2(),
            max_t2: limits.max_concurrent_t2,
            scanner_llm_spend: self.scanner_llm_spend,
            tarpit_in_use: self.tarpit_permits_in_use,
            max_tarpit: MAX_TARPIT_PERMITS,
            inline_available: self.inline_permits_available,
            max_inline: MAX_INLINE_PERMITS,
            passive_violation: self.pending_passive_violation,
        })
    }
}
