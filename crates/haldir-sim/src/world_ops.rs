use haldir_core::{
    ActorClass, ActorState, CanaryId, CanaryKind, CanaryMatch, CanaryTripRecord, CoreEffect,
    DeploymentMode, EnforcementAction, Observation, evaluate,
};

use crate::actors::{ActorRole, next_stimulus};
use crate::clock::SimEvent;
use crate::oracle::InvariantViolation;
use crate::world::{MAX_INLINE_PERMITS, MAX_TARPIT_PERMITS, SimWorld};

impl SimWorld {
    pub(crate) fn handle_actor_turn(
        &mut self,
        actor_idx: usize,
        tick: u64,
    ) -> Result<(), InvariantViolation> {
        let stimulus = {
            let Some(actor) = self.actors.get_mut(actor_idx) else {
                return Ok(());
            };
            next_stimulus(
                actor,
                &self.canary_engine,
                &self.aws_canary,
                self.chaos.rng_mut(),
            )
        };
        let (jitter_ms, reordered) = self.chaos.delivery_delay_ms();
        if reordered {
            self.report.reordered_events = self.report.reordered_events.saturating_add(1);
        }
        let next_at = self
            .clock
            .now_ms()
            .saturating_add(stimulus.next_delay_ms)
            .saturating_add(jitter_ms);
        self.queue.push(next_at, SimEvent::ActorTurn { actor_idx });

        if self.chaos.should_drop_packet() {
            self.report.packet_drops = self.report.packet_drops.saturating_add(1);
            self.hasher.update(b"drop");
            return Ok(());
        }

        if stimulus.is_benign_inline {
            self.acquire_inline_permit();
        }

        let obs = if stimulus.is_benign_inline
            && self.policy.mode == DeploymentMode::Inline
            && self.chaos.should_inject_backend_fault()
        {
            self.report.backend_faults_injected =
                self.report.backend_faults_injected.saturating_add(1);
            Observation::BackendFault
        } else {
            stimulus.observation
        };

        let Some(prev_state) = self.actor_states.get(&actor_idx).cloned() else {
            return Ok(());
        };
        let (next_state, effects) =
            evaluate(prev_state.clone(), obs.clone(), self.clock.now(), &self.policy);
        let state_changed = next_state.class != prev_state.class
            || next_state.containment != prev_state.containment
            || next_state.offense_count != prev_state.offense_count
            || next_state.suspicion_score != prev_state.suspicion_score;
        self.actor_states.insert(actor_idx, next_state.clone());

        if state_changed || !self.persisted_actors.contains_key(&actor_idx) {
            self.store_ref(tick)?
                .upsert_actor(&next_state)
                .map_err(|err| {
                    InvariantViolation::new(
                        self.cfg.seed,
                        tick,
                        "storage_upsert_actor",
                        err.to_string(),
                    )
                })?;
            self.persisted_actors.insert(actor_idx, next_state.clone());
        }

        let served_tarpit = self.apply_core_effects(actor_idx, tick, &obs, &next_state, effects)?;
        let mut needs_llm = !stimulus.deterministic_covered;
        if let Some(cmdline) = stimulus.shell_cmd
            && self.execute_vfs_step(actor_idx, tick, cmdline)?
        {
            needs_llm = true;
        }
        if served_tarpit || stimulus.request_tarpit_hop {
            self.execute_tarpit_step(actor_idx, tick)?;
        }
        if needs_llm || next_state.class == ActorClass::Scanner {
            self.maybe_route_llm(
                actor_idx,
                stimulus.deterministic_covered,
                stimulus.estimated_tokens,
            );
        }

        self.hasher.update(&(actor_idx as u64).to_le_bytes());
        self.hasher.update(&[next_state.containment.rank()]);
        Ok(())
    }

    fn acquire_inline_permit(&mut self) {
        if self.inline_in_use < MAX_INLINE_PERMITS {
            self.inline_in_use = self.inline_in_use.saturating_add(1);
            self.report.max_inline_in_use_observed = self
                .report
                .max_inline_in_use_observed
                .max(self.inline_in_use);
            if self.tarpit_in_use == MAX_TARPIT_PERMITS {
                self.report.inline_during_tarpit_saturation = self
                    .report
                    .inline_during_tarpit_saturation
                    .saturating_add(1);
            }
            let hold_ms = self.chaos.range_u64(80, 220);
            let epoch = self.permit_epoch;
            self.queue.push(
                self.clock.now_ms().saturating_add(hold_ms),
                SimEvent::InlinePermitRelease { epoch },
            );
        } else if self.tarpit_in_use == MAX_TARPIT_PERMITS {
            self.inline_blocked_by_tarpit = true;
        }
    }

    fn apply_core_effects(
        &mut self,
        actor_idx: usize,
        tick: u64,
        obs: &Observation,
        state: &ActorState,
        effects: Vec<CoreEffect>,
    ) -> Result<bool, InvariantViolation> {
        let Some((role, actor_key)) = self.actors.get(actor_idx).map(|a| (a.role, a.key.clone()))
        else {
            return Ok(false);
        };
        let mut saw_forward_upstream = false;
        let mut served_tarpit = false;
        let mut enqueued_cmds = Vec::new();
        let mut last_audit = None;

        for effect in effects {
            match effect {
                CoreEffect::ForwardUpstream => saw_forward_upstream = true,
                CoreEffect::ServeDecoy { .. } => {
                    self.report.tier0_calls = self.report.tier0_calls.saturating_add(1);
                }
                CoreEffect::ServeTarpit => {
                    served_tarpit = true;
                    self.record_containment_violation(role, &actor_key, state, "ServeTarpit");
                }
                CoreEffect::DenyBlocked => {
                    self.record_containment_violation(role, &actor_key, state, "DenyBlocked");
                }
                CoreEffect::EnqueueEnforcement(cmd) => {
                    let is_blocking = matches!(
                        cmd.action,
                        EnforcementAction::DropIp { .. }
                            | EnforcementAction::TarpitIp { .. }
                            | EnforcementAction::IsolateWorkload { .. }
                    );
                    if is_blocking {
                        self.record_containment_violation(
                            role,
                            &actor_key,
                            state,
                            "blocking enforcement",
                        );
                    }
                    enqueued_cmds.push(cmd);
                }
                CoreEffect::EmitAudit(audit) => last_audit = Some(audit),
            }
        }

        if role == ActorRole::BenignUser
            && self.policy.mode == DeploymentMode::Inline
            && matches!(obs, Observation::BackendFault)
            && !saw_forward_upstream
        {
            self.pending_fail_open_violation = Some(format!(
                "actor={actor_key:?} state={:?} missing ForwardUpstream on BackendFault",
                state.containment
            ));
        }

        // As in the daemon, a ban is in force at once and saved with the trip.
        let now_ms = self.clock.now_ms();
        self.ban_table.apply_batch(&enqueued_cmds, now_ms);
        enqueued_cmds.iter().for_each(|cmd| self.standing_bans.note(cmd));
        if let Some(audit) = last_audit
            && !enqueued_cmds.is_empty()
        {
            // No surface of the daemon reports a scanner that tripped no canary. Its ban is saved
            // here like the others, so that it has to survive a restart as well.
            let canary = match obs {
                Observation::CanaryTripped(canary) => canary.clone(),
                _ => CanaryMatch {
                    canary_id: CanaryId([0; 8]),
                    kind: CanaryKind::Route,
                    token_hash: [0; 32],
                    source: audit.reason.clone(),
                },
            };
            let action = enqueued_cmds
                .first()
                .map(|c| c.action.clone())
                .unwrap_or_else(|| EnforcementAction::AuditOnly {
                    reason: "canary_trip".to_owned(),
                });
            let trip = CanaryTripRecord {
                timestamp_ms: now_ms,
                actor: actor_key,
                canary_id: canary.canary_id,
                kind: canary.kind,
                token_hash: canary.token_hash,
                source: canary.source,
                action,
                shadow_mode: self.policy.shadow_mode,
            };
            self.store_ref(tick)?
                .record_trip_and_enqueue_atomic(&trip, &enqueued_cmds, &audit)
                .map_err(|err| {
                    InvariantViolation::new(
                        self.cfg.seed,
                        tick,
                        "storage_trip_atomic",
                        err.to_string(),
                    )
                })?;
            if matches!(obs, Observation::CanaryTripped(_)) {
                self.report.canary_trips = self.report.canary_trips.saturating_add(1);
            }
            self.report.outbox_enqueued = self
                .report
                .outbox_enqueued
                .saturating_add(enqueued_cmds.len() as u64);
        }
        Ok(served_tarpit)
    }

    fn record_containment_violation(
        &mut self,
        role: ActorRole,
        key: &haldir_core::ActorKey,
        state: &ActorState,
        effect: &str,
    ) {
        let msg = format!(
            "actor={key:?} class={:?} containment={:?} effect={effect}",
            state.class, state.containment
        );
        if role == ActorRole::BenignUser && self.pending_benign_violation.is_none() {
            self.pending_benign_violation = Some(msg);
        } else if role == ActorRole::AllowlistedAdmin && self.pending_allowlist_violation.is_none()
        {
            self.pending_allowlist_violation = Some(msg);
        }
    }
}
