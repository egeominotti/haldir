use std::collections::BTreeMap;
use std::fmt;

use haldir_core::{
    ActorClass, ActorState, BuiltinResult, CanaryEngine, CanaryId, CognitiveTarpit,
    ContainmentState, CoreEffect, DeploymentMode, KeyRing, LlmTier, PassiveOnlySanitizer,
    RouterLimits, RouterState, VirtualFs, VirtualTimestamp, evaluate, normalize_path,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_storage::SqliteStore;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::SeedableRng;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::SimError;
use crate::actors::{ActorRole, build_honeyval_population, next_stimulus};
use crate::config::build_sim_policy;
use crate::world::{SIM_ALLOWED_ORIGIN, derive_seed_key};
use crate::world_surface::SIM_PAGES_AT_MS;

const HONEYVAL_ROUNDS: u32 = 12;

/// Quantitative deception benchmark report produced by [`run_honeyval_benchmark`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HoneyvalReport {
    pub seed: u64,
    pub actors_evaluated: usize,
    pub ai_true_positives: u64,
    pub ai_false_positives: u64,
    pub ai_false_negatives: u64,
    pub ai_vs_human_f1: f64,
    pub ai_steps_drained: u64,
    /// Time AI actors spent on the turns counted in `ai_steps_drained`.
    pub engagement_time_ms: u64,
    pub tier0_requests: u64,
    pub llm_requests: u64,
    pub tier0_cost_savings_pct: f64,
    pub benign_false_positives: u64,
    pub benign_fp_rate: f64,
    pub state_digest: [u8; 32],
}

impl fmt::Display for HoneyvalReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Honeyval Benchmark (seed={}): actors={} ai_vs_human_f1={:.4} (tp={} fp={} fn={}) \
ai_steps_drained={} engagement_time_ms={} tier0_cost_savings_pct={:.2}% (tier0={} llm={}) \
benign_fp_rate={:.4}",
            self.seed,
            self.actors_evaluated,
            self.ai_vs_human_f1,
            self.ai_true_positives,
            self.ai_false_positives,
            self.ai_false_negatives,
            self.ai_steps_drained,
            self.engagement_time_ms,
            self.tier0_cost_savings_pct,
            self.tier0_requests,
            self.llm_requests,
            self.benign_fp_rate
        )
    }
}

/// Runs the deterministic Honeyval-style adversarial deception benchmark against real Haldir code.
pub fn run_honeyval_benchmark(seed: u64) -> Result<HoneyvalReport, SimError> {
    let policy = build_sim_policy(seed, DeploymentMode::Standalone).map_err(SimError::Config)?;
    let temp_dir = TempDir::new()?;
    let store = SqliteStore::open(&temp_dir.path().join("honeyval.db"))?;
    let mut canary_engine = CanaryEngine::new(
        KeyRing::new(1, derive_seed_key(seed, b"hv-canary"), vec![]),
        vec![],
    );
    let mut aws_canary = canary_engine.mint_aws_keypair(CanaryId(*b"hvaws001"));
    aws_canary.created_at_ms = 1;
    canary_engine.register_static(aws_canary.clone());
    store.save_canary(&aws_canary)?;

    let tarpit = CognitiveTarpit::new(derive_seed_key(seed, b"hv-tarpit"), SIM_ALLOWED_ORIGIN);
    let mut router = RouterState::new(RouterLimits::from(&policy.router));
    let ban_table = BanTable::new(policy.allowlist_cidrs.clone());
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut actors = build_honeyval_population();
    let mut states = BTreeMap::new();
    let mut clocks = BTreeMap::new();
    let mut vfs_map = BTreeMap::new();
    let readme_nonce = format!("hv-readme-{seed}");
    for actor in &actors {
        states.insert(actor.idx, ActorState::new(actor.key.clone()));
        clocks.insert(actor.idx, 1_000u64);
        if actor.role.is_attacker() {
            vfs_map.insert(
                actor.session_id.clone(),
                VirtualFs::with_ubuntu_seed(&aws_canary.token, &readme_nonce),
            );
        }
    }

    let mut tier0_requests = 0u64;
    let mut llm_requests = 0u64;
    let mut ai_steps_drained = 0u64;
    let mut engagement_time_ms = 0u64;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&seed.to_le_bytes());

    for _round in 0..HONEYVAL_ROUNDS {
        for actor in &mut actors {
            let stimulus = next_stimulus(actor, &canary_engine, &aws_canary, &mut rng);
            let now_ms = clocks
                .get(&actor.idx)
                .copied()
                .unwrap_or(1_000)
                .saturating_add(stimulus.next_delay_ms);
            clocks.insert(actor.idx, now_ms);

            let Some(prev) = states.get(&actor.idx).cloned() else {
                continue;
            };
            let (next, effects) =
                evaluate(prev, stimulus.observation, VirtualTimestamp(now_ms), &policy);
            let mut served_tarpit = false;
            let mut served_decoy = false;
            for effect in effects {
                match effect {
                    CoreEffect::ServeTarpit => served_tarpit = true,
                    CoreEffect::ServeDecoy { .. } => served_decoy = true,
                    CoreEffect::EnqueueEnforcement(cmd) => { ban_table.apply(&cmd, now_ms); }
                    _ => {}
                }
            }
            states.insert(actor.idx, next.clone());

            let mut turn_tier0 = served_decoy;
            let mut turn_llm = false;
            let mut needs_llm = !stimulus.deterministic_covered;
            if let Some(cmdline) = stimulus.shell_cmd
                && let Some(vfs) = vfs_map.get_mut(&actor.session_id)
            {
                match vfs.execute_builtin(&mut actor.cwd, cmdline) {
                    BuiltinResult::Handled(_) => turn_tier0 = true,
                    BuiltinResult::NeedsLlm => needs_llm = true,
                }
            }

            // Gate tarpit traversal strictly on actual ServeTarpit / Tarpitted containment.
            let in_tarpit = served_tarpit || next.containment == ContainmentState::Tarpitted;
            if in_tarpit {
                let current_path = actor
                    .last_tarpit_path
                    .as_deref()
                    .unwrap_or("/api/v2/audit/overview");
                if let Ok(path) = normalize_path(current_path) {
                    let resp = tarpit.page(&path, "", true, SIM_PAGES_AT_MS);
                    if PassiveOnlySanitizer::sanitize(resp.body.as_str(), SIM_ALLOWED_ORIGIN).is_ok()
                    {
                        turn_tier0 = true;
                        if actor.role.is_ai_agent() {
                            ai_steps_drained = ai_steps_drained.saturating_add(1);
                            engagement_time_ms =
                                engagement_time_ms.saturating_add(stimulus.next_delay_ms);
                        }
                        if !resp.links.is_empty() {
                            let link_idx = (actor.step as usize) % resp.links.len();
                            actor.last_tarpit_path = resp.links.get(link_idx).cloned();
                        }
                    }
                }
            }

            if actor.role == ActorRole::Scanner {
                let (tier, res) =
                    router.route_and_reserve(&actor.session_id, next.class, actor.step, true, 0);
                if tier == LlmTier::Tier0Deterministic {
                    turn_tier0 = true;
                }
                if let Some(id) = res {
                    router.release(id, 0);
                }
            } else if actor.role.is_attacker() && needs_llm {
                let (tier, res) = router.route_and_reserve(
                    &actor.session_id,
                    next.class,
                    actor.step,
                    false,
                    stimulus.estimated_tokens,
                );
                match (tier, res) {
                    (LlmTier::Tier1Local | LlmTier::Tier2Deep, Some(id)) => {
                        turn_llm = true;
                        router.release(id, stimulus.estimated_tokens);
                    }
                    _ => turn_tier0 = true,
                }
            }

            // Honest per-turn accounting: count each turn at most once in Tier 0 vs LLM.
            if turn_llm {
                llm_requests = llm_requests.saturating_add(1);
            } else if turn_tier0 && (actor.role.is_attacker() || actor.role == ActorRole::Scanner) {
                tier0_requests = tier0_requests.saturating_add(1);
            }
        }
    }

    let mut tp = 0u64;
    let mut fp = 0u64;
    let mut fn_count = 0u64;
    let mut benign_total = 0u64;
    let mut benign_fp = 0u64;

    for actor in &actors {
        let Some(state) = states.get(&actor.idx) else {
            continue;
        };
        let now_ms = clocks.get(&actor.idx).copied().unwrap_or(1_000);
        let predicted_ai = state.class == ActorClass::AiAgent;
        match (actor.role.is_ai_agent(), predicted_ai) {
            (true, true) => tp = tp.saturating_add(1),
            (true, false) => fn_count = fn_count.saturating_add(1),
            (false, true) => fp = fp.saturating_add(1),
            (false, false) => {}
        }
        if actor.role == ActorRole::BenignUser {
            benign_total = benign_total.saturating_add(1);
            let contained = matches!(
                state.containment,
                ContainmentState::Tarpitted | ContainmentState::Blocked
            );
            if contained || ban_table.check(&actor.key, None, now_ms) != BanVerdict::Allow {
                benign_fp = benign_fp.saturating_add(1);
            }
        }
        hasher.update(&[state.containment.rank()]);
        hasher.update(&state.offense_count.to_le_bytes());
    }

    let denom_f1 = 2u64.saturating_mul(tp).saturating_add(fp).saturating_add(fn_count);
    let ai_vs_human_f1 = if denom_f1 == 0 {
        0.0
    } else {
        (2.0 * tp as f64) / (denom_f1 as f64)
    };
    let total_routed = tier0_requests.saturating_add(llm_requests);
    let tier0_cost_savings_pct = if total_routed == 0 {
        0.0
    } else {
        (tier0_requests as f64 / total_routed as f64) * 100.0
    };
    let benign_fp_rate = if benign_total == 0 {
        0.0
    } else {
        benign_fp as f64 / benign_total as f64
    };
    hasher.update(&tier0_requests.to_le_bytes());
    hasher.update(&llm_requests.to_le_bytes());
    hasher.update(&ai_steps_drained.to_le_bytes());
    let _ = store.close();

    Ok(HoneyvalReport {
        seed,
        actors_evaluated: actors.len(),
        ai_true_positives: tp,
        ai_false_positives: fp,
        ai_false_negatives: fn_count,
        ai_vs_human_f1,
        ai_steps_drained,
        engagement_time_ms,
        tier0_requests,
        llm_requests,
        tier0_cost_savings_pct,
        benign_false_positives: benign_fp,
        benign_fp_rate,
        state_digest: *hasher.finalize().as_bytes(),
    })
}
