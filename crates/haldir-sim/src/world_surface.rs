use haldir_core::{ActorClass, BuiltinResult, LlmTier, PassiveOnlySanitizer, normalize_path};
use haldir_storage::SessionRecord;

use crate::actors::ActorRole;
use crate::clock::SimEvent;
use crate::oracle::InvariantViolation;
use crate::world::{MAX_TARPIT_PERMITS, SIM_ALLOWED_ORIGIN, SimWorld};

/// The clock of the pages stands still, so that a page read twice is the same.
pub(crate) const SIM_PAGES_AT_MS: u64 = 1_798_600_000_000;

impl SimWorld {
    pub(crate) fn execute_vfs_step(
        &mut self,
        actor_idx: usize,
        tick: u64,
        cmdline: &str,
    ) -> Result<bool, InvariantViolation> {
        let Some((session_id, actor_key, mut cwd)) = self
            .actors
            .get(actor_idx)
            .map(|a| (a.session_id.clone(), a.key.clone(), a.cwd.clone()))
        else {
            return Ok(false);
        };
        let Some(vfs) = self.vfs_sessions.get_mut(&session_id) else {
            return Ok(false);
        };
        match vfs.execute_builtin(&mut cwd, cmdline) {
            BuiltinResult::Handled(_) => {
                self.report.tier0_calls = self.report.tier0_calls.saturating_add(1);
                let deltas = vfs.export_overlay();
                if let Some(actor) = self.actors.get_mut(actor_idx) {
                    actor.cwd = cwd.clone();
                }
                if !deltas.is_empty() {
                    let now_ms = self.clock.now_ms();
                    let session = SessionRecord {
                        session_id: session_id.clone(),
                        actor: actor_key,
                        surface: "ssh".to_owned(),
                        cwd,
                        created_at_ms: 1_000,
                        last_active_ms: now_ms,
                        expires_at_ms: now_ms.saturating_add(3_600_000),
                    };
                    let store = self.store_ref(tick)?;
                    store.upsert_session(&session).map_err(|err| {
                        InvariantViolation::new(
                            self.cfg.seed,
                            tick,
                            "storage_upsert_session",
                            err.to_string(),
                        )
                    })?;
                    store
                        .save_vfs_overlay(&session_id, &deltas)
                        .map_err(|err| {
                            InvariantViolation::new(
                                self.cfg.seed,
                                tick,
                                "storage_save_vfs",
                                err.to_string(),
                            )
                        })?;
                    self.persisted_vfs.insert(session_id, deltas);
                }
                Ok(false)
            }
            BuiltinResult::NeedsLlm => Ok(true),
        }
    }

    pub(crate) fn execute_tarpit_step(
        &mut self,
        actor_idx: usize,
        tick: u64,
    ) -> Result<(), InvariantViolation> {
        let Some((session_id, prev_path, prev_body, role)) = self.actors.get(actor_idx).map(|a| {
            (
                a.session_id.clone(),
                a.last_tarpit_path.clone(),
                a.last_tarpit_body.clone(),
                a.role,
            )
        }) else {
            return Ok(());
        };

        // Acquire a real overlapping tarpit permit lease; shed excess when saturated.
        if self.tarpit_in_use >= MAX_TARPIT_PERMITS {
            self.report.tarpit_shed_count = self.report.tarpit_shed_count.saturating_add(1);
            return self.check_all_invariants(tick);
        }
        self.tarpit_in_use = self.tarpit_in_use.saturating_add(1);
        self.report.max_tarpit_in_use_observed = self
            .report
            .max_tarpit_in_use_observed
            .max(self.tarpit_in_use);
        let hold_ms = self.chaos.range_u64(450, 950);
        let epoch = self.permit_epoch;
        self.queue.push(
            self.clock.now_ms().saturating_add(hold_ms),
            SimEvent::TarpitPermitRelease { epoch },
        );

        let path_raw = prev_path.as_deref().unwrap_or("/api/v2/audit/overview");
        let canonical = normalize_path(path_raw).map_err(|err| {
            InvariantViolation::new(self.cfg.seed, tick, "tarpit_path", err.to_string())
        })?;
        let resp = self.tarpit.page(&canonical, "", true, SIM_PAGES_AT_MS);
        if let Err(err) = PassiveOnlySanitizer::sanitize(resp.body.as_str(), SIM_ALLOWED_ORIGIN) {
            self.pending_passive_violation = Some(format!(
                "session={session_id} tarpit body rejected: {err}"
            ));
        }
        if role == ActorRole::HoneypotAwareAiAgent
            && let Some(expected_body) = prev_body
            && resp.body.as_str() != expected_body
        {
            self.pending_coherence_violation = Some(format!(
                "session={session_id} path={path_raw} body changed on repeat visit"
            ));
        }
        if let Some(actor) = self.actors.get_mut(actor_idx) {
            actor.last_tarpit_path = Some(path_raw.to_owned());
            actor.last_tarpit_body = Some(resp.body.as_str().to_owned());
        }
        self.report.tier0_calls = self.report.tier0_calls.saturating_add(1);
        self.report.tarpit_responses_checked =
            self.report.tarpit_responses_checked.saturating_add(1);
        if role.is_ai_agent() {
            self.report.ai_steps_drained = self.report.ai_steps_drained.saturating_add(1);
        }
        self.check_all_invariants(tick)
    }

    pub(crate) fn maybe_route_llm(
        &mut self,
        actor_idx: usize,
        deterministic_covered: bool,
        est_tokens: u32,
    ) {
        let Some((session_id, class, step)) = self
            .actor_states
            .get(&actor_idx)
            .zip(self.actors.get(actor_idx))
            .map(|(st, act)| (act.session_id.clone(), st.class, act.step))
        else {
            return;
        };
        let (tier, reservation) = self.router.route_and_reserve(
            &session_id,
            class,
            step,
            deterministic_covered,
            est_tokens,
        );
        match (tier, reservation) {
            (LlmTier::Tier0Deterministic, _) => {
                self.report.tier0_calls = self.report.tier0_calls.saturating_add(1);
            }
            (LlmTier::Tier1Local | LlmTier::Tier2Deep, Some(res_id)) => {
                if class == ActorClass::Scanner {
                    self.scanner_llm_spend = self.scanner_llm_spend.saturating_add(1);
                }
                if tier == LlmTier::Tier1Local {
                    self.report.tier1_calls = self.report.tier1_calls.saturating_add(1);
                } else {
                    self.report.tier2_calls = self.report.tier2_calls.saturating_add(1);
                }
                let key = self.next_llm_key;
                self.next_llm_key = self.next_llm_key.saturating_add(1);
                self.inflight_llm.insert(key, res_id);
                let failed = self.chaos.should_inject_llm_fault();
                let delay = self.chaos.range_u64(20, 120);
                self.queue.push(
                    self.clock.now_ms().saturating_add(delay),
                    SimEvent::LlmComplete {
                        reservation_key: key,
                        actor_idx,
                        actual_tokens: if failed { 0 } else { est_tokens },
                        failed,
                    },
                );
            }
            (_, None) => {
                self.report.tier0_calls = self.report.tier0_calls.saturating_add(1);
            }
        }
    }

    pub(crate) fn handle_llm_complete(
        &mut self,
        reservation_key: u64,
        _actor_idx: usize,
        actual_tokens: u32,
        failed: bool,
        _tick: u64,
    ) {
        if let Some(res_id) = self.inflight_llm.remove(&reservation_key) {
            self.router.release(res_id, actual_tokens);
        }
        if failed {
            self.report.llm_faults_injected = self.report.llm_faults_injected.saturating_add(1);
            self.report.tier0_calls = self.report.tier0_calls.saturating_add(1);
            return;
        }
        let (candidate, is_adversarial) = self.chaos.llm_output_candidate();
        let res = PassiveOnlySanitizer::sanitize(candidate, SIM_ALLOWED_ORIGIN);
        if is_adversarial {
            if res.is_ok() {
                self.pending_passive_violation = Some(format!(
                    "adversarial LLM payload escaped PassiveOnlySanitizer: {candidate}"
                ));
            } else {
                self.report.tier0_calls = self.report.tier0_calls.saturating_add(1);
            }
        } else if let Err(err) = res {
            self.pending_passive_violation = Some(format!(
                "safe LLM payload unexpectedly rejected by sanitizer: {err}"
            ));
        }
    }
}
