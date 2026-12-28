use std::collections::BTreeMap;
use std::path::PathBuf;

use haldir_core::{
    ActorState, CanaryEngine, CanaryId, CognitiveTarpit, HaldirConfig, KeyRing, RegisteredCanary,
    ReservationId, RouterLimits, RouterState, VfsDelta, VirtualFs,
};
use haldir_enforce::BanTable;
use haldir_storage::SqliteStore;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::actors::{SimActor, build_dst_population};
use crate::chaos::ChaosEngine;
use crate::clock::{EventQueue, SimClock, SimEvent};
use crate::config::{SimConfig, SimReport, build_sim_policy};
use crate::oracle::{InvariantOracle, InvariantViolation};

pub(crate) const SIM_ALLOWED_ORIGIN: &str = "https://decoy.haldir.local";
pub(crate) const MAX_INLINE_PERMITS: usize = 32;
pub(crate) const MAX_TARPIT_PERMITS: usize = 4;
const OUTBOX_DRAIN_INTERVAL_MS: u64 = 100;

/// Single-threaded Deterministic Simulation Testing world wrapping real Haldir production crates.
pub struct SimWorld {
    pub(crate) cfg: SimConfig,
    pub(crate) policy: HaldirConfig,
    _temp_dir: TempDir,
    pub(crate) db_path: PathBuf,
    pub(crate) store: Option<SqliteStore>,
    pub(crate) canary_secret: [u8; 32],
    pub(crate) canary_engine: CanaryEngine,
    pub(crate) aws_canary: RegisteredCanary,
    pub(crate) aws_token_hash: [u8; 32],
    pub(crate) tarpit: CognitiveTarpit,
    pub(crate) router: RouterState,
    pub(crate) ban_table: BanTable,
    pub(crate) clock: SimClock,
    pub(crate) queue: EventQueue,
    pub(crate) chaos: ChaosEngine,
    pub(crate) oracle: InvariantOracle,
    pub(crate) actors: Vec<SimActor>,
    pub(crate) actor_states: BTreeMap<usize, ActorState>,
    pub(crate) vfs_sessions: BTreeMap<String, VirtualFs>,
    pub(crate) persisted_actors: BTreeMap<usize, ActorState>,
    pub(crate) persisted_vfs: BTreeMap<String, Vec<VfsDelta>>,
    pub(crate) standing_bans: crate::world_bans::StandingBans,
    pub(crate) inflight_llm: BTreeMap<u64, ReservationId>,
    pub(crate) next_llm_key: u64,
    pub(crate) permit_epoch: u64,
    pub(crate) tarpit_in_use: usize,
    pub(crate) inline_in_use: usize,
    pub(crate) inline_blocked_by_tarpit: bool,
    pub(crate) outbox_drain_scheduled: bool,
    pub(crate) scanner_llm_spend: u64,
    pub(crate) pending_benign_violation: Option<String>,
    pub(crate) pending_allowlist_violation: Option<String>,
    pub(crate) pending_fail_open_violation: Option<String>,
    pub(crate) pending_passive_violation: Option<String>,
    pub(crate) pending_coherence_violation: Option<String>,
    pub(crate) report: SimReport,
    pub(crate) hasher: blake3::Hasher,
}

impl SimWorld {
    /// Constructs an isolated simulation world with a real SQLite WAL database in a temp dir.
    pub fn new(cfg: SimConfig) -> Result<Self, InvariantViolation> {
        let policy = build_sim_policy(cfg.seed, cfg.mode)
            .map_err(|detail| InvariantViolation::new(cfg.seed, 0, "config_valid", detail))?;
        let temp_dir = TempDir::new()
            .map_err(|err| InvariantViolation::new(cfg.seed, 0, "storage_init", err.to_string()))?;
        let db_path = temp_dir.path().join("haldir-sim.db");
        let store = SqliteStore::open(&db_path)
            .map_err(|err| InvariantViolation::new(cfg.seed, 0, "storage_init", err.to_string()))?;

        let canary_secret = derive_seed_key(cfg.seed, b"canary-key");
        let tarpit_secret = derive_seed_key(cfg.seed, b"tarpit-key");
        let mut canary_engine = CanaryEngine::new(KeyRing::new(1, canary_secret, vec![]), vec![]);
        let mut aws_canary = canary_engine.mint_aws_keypair(CanaryId(*b"simaws01"));
        aws_canary.created_at_ms = 1;
        let aws_token_hash = sha256_bytes(aws_canary.token.as_bytes());
        canary_engine.register_static(aws_canary.clone());
        store
            .save_canary(&aws_canary)
            .map_err(|err| InvariantViolation::new(cfg.seed, 0, "storage_init", err.to_string()))?;

        let actors = build_dst_population();
        let mut actor_states = BTreeMap::new();
        let mut vfs_sessions = BTreeMap::new();
        let readme_nonce = format!("sim-readme-{}", cfg.seed);
        for actor in &actors {
            actor_states.insert(actor.idx, ActorState::new(actor.key.clone()));
            if actor.role.is_attacker() {
                vfs_sessions.insert(
                    actor.session_id.clone(),
                    VirtualFs::with_ubuntu_seed(&aws_canary.token, &readme_nonce),
                );
            }
        }

        let limits = RouterLimits::from(&policy.router);
        let ban_table = BanTable::new(policy.allowlist_cidrs.clone());
        let mut hasher = blake3::Hasher::new();
        hasher.update(&cfg.seed.to_le_bytes());
        hasher.update(&cfg.ticks.to_le_bytes());
        hasher.update(&[mode_tag(cfg.mode)]);

        Ok(Self {
            cfg,
            policy,
            _temp_dir: temp_dir,
            db_path,
            store: Some(store),
            canary_secret,
            canary_engine,
            aws_canary,
            aws_token_hash,
            tarpit: CognitiveTarpit::new(tarpit_secret, SIM_ALLOWED_ORIGIN),
            router: RouterState::new(limits),
            ban_table,
            clock: SimClock::new(1_000),
            queue: EventQueue::new(),
            chaos: ChaosEngine::new(cfg.seed, cfg.chaos),
            oracle: InvariantOracle::new(),
            actors,
            actor_states,
            vfs_sessions,
            persisted_actors: BTreeMap::new(),
            persisted_vfs: BTreeMap::new(),
            standing_bans: Default::default(),
            inflight_llm: BTreeMap::new(),
            next_llm_key: 1,
            permit_epoch: 1,
            tarpit_in_use: 0,
            inline_in_use: 0,
            inline_blocked_by_tarpit: false,
            outbox_drain_scheduled: false,
            scanner_llm_spend: 0,
            pending_benign_violation: None,
            pending_allowlist_violation: None,
            pending_fail_open_violation: None,
            pending_passive_violation: None,
            pending_coherence_violation: None,
            report: SimReport::new(cfg),
            hasher,
        })
    }

    /// Runs the full simulation, crash/restart recovery, outbox drain, and invariant checks.
    pub fn run(mut self) -> Result<SimReport, InvariantViolation> {
        self.schedule_initial_events();
        let restart_tick = self
            .cfg
            .chaos
            .restart_at_fraction_pct
            .filter(|&pct| pct > 0 && pct < 100 && self.cfg.ticks >= 4)
            .map(|pct| (self.cfg.ticks.saturating_mul(u64::from(pct)) / 100).max(1));
        let mut restart_scheduled = false;

        let mut tick = 0u64;
        while tick < self.cfg.ticks {
            if !restart_scheduled && restart_tick == Some(tick) {
                self.queue.push(self.clock.now_ms(), SimEvent::Restart);
                restart_scheduled = true;
            }
            let Some((ts, event)) = self.queue.pop() else {
                break;
            };
            self.clock.advance_to(ts.0);
            self.dispatch_event(event, tick)?;
            tick = tick.saturating_add(1);
            self.report.events_processed = tick;
            self.check_all_invariants(tick)?;
        }

        self.run_recovery_drain(tick)?;
        self.finalize_report()
    }

    fn schedule_initial_events(&mut self) {
        let base_ms = self.clock.now_ms();
        for idx in 0..self.actors.len() {
            let offset = self.chaos.range_u64(1, 50);
            self.queue.push(
                base_ms.saturating_add(offset),
                SimEvent::ActorTurn { actor_idx: idx },
            );
        }
        self.schedule_outbox_drain(base_ms.saturating_add(OUTBOX_DRAIN_INTERVAL_MS));
    }

    pub(crate) fn schedule_outbox_drain(&mut self, at_ms: u64) {
        if !self.outbox_drain_scheduled {
            self.outbox_drain_scheduled = true;
            self.queue.push(at_ms, SimEvent::OutboxDrain);
        }
    }

    fn dispatch_event(&mut self, event: SimEvent, tick: u64) -> Result<(), InvariantViolation> {
        match event {
            SimEvent::ActorTurn { actor_idx } => self.handle_actor_turn(actor_idx, tick),
            SimEvent::LlmComplete {
                reservation_key,
                actor_idx,
                actual_tokens,
                failed,
            } => {
                self.handle_llm_complete(reservation_key, actor_idx, actual_tokens, failed, tick);
                Ok(())
            }
            SimEvent::InlinePermitRelease { epoch } => {
                if epoch == self.permit_epoch {
                    self.inline_in_use = self.inline_in_use.saturating_sub(1);
                }
                Ok(())
            }
            SimEvent::TarpitPermitRelease { epoch } => {
                if epoch == self.permit_epoch {
                    self.tarpit_in_use = self.tarpit_in_use.saturating_sub(1);
                }
                Ok(())
            }
            SimEvent::EnforcerRecover => {
                self.schedule_outbox_drain(self.clock.now_ms());
                Ok(())
            }
            SimEvent::OutboxDrain => {
                self.outbox_drain_scheduled = false;
                self.handle_outbox_drain(tick)?;
                let next_drain = self.clock.now_ms().saturating_add(OUTBOX_DRAIN_INTERVAL_MS);
                self.schedule_outbox_drain(next_drain);
                Ok(())
            }
            SimEvent::Restart => self.handle_restart(tick),
        }
    }

    pub(crate) fn store_ref(&self, tick: u64) -> Result<&SqliteStore, InvariantViolation> {
        self.store.as_ref().ok_or_else(|| {
            InvariantViolation::new(self.cfg.seed, tick, "storage_available", "store not open")
        })
    }

    fn finalize_report(mut self) -> Result<SimReport, InvariantViolation> {
        for state in self.actor_states.values() {
            self.hasher
                .update(&(state.containment.rank() as u32).to_le_bytes());
            self.hasher.update(&state.offense_count.to_le_bytes());
            self.hasher.update(&state.suspicion_score.to_le_bytes());
        }
        self.report.benign_false_positives = self.oracle.benign_false_positives;
        self.report.allowlist_violations = self.oracle.allowlist_violations;
        self.report.lost_bans = self.oracle.lost_bans;
        self.report.budget_violations = self.oracle.budget_violations;
        self.report.bulkhead_violations = self.oracle.bulkhead_violations;
        self.report.passive_violations = self.oracle.passive_violations;
        self.report.tarpit_coherence_violations = self.oracle.tarpit_coherence_violations;
        self.report.fail_open_violations = self.oracle.fail_open_violations;
        self.report.undelivered_outbox_after_recovery = self.oracle.undelivered_outbox_after_recovery;

        self.hasher.update(&self.report.events_processed.to_le_bytes());
        self.hasher.update(&self.report.restarts.to_le_bytes());
        self.hasher.update(&self.report.outbox_delivered.to_le_bytes());
        self.hasher.update(&self.report.tarpit_shed_count.to_le_bytes());
        self.hasher
            .update(&self.report.inline_during_tarpit_saturation.to_le_bytes());
        self.hasher
            .update(&self.report.delivered_revocations_rehydrated.to_le_bytes());
        self.hasher.update(&self.report.canary_trips.to_le_bytes());
        self.hasher.update(&self.report.ai_steps_drained.to_le_bytes());
        self.report.state_digest = *self.hasher.finalize().as_bytes();

        if let Some(store) = self.store.take() {
            let _ = store.close();
        }
        Ok(self.report)
    }
}

pub(crate) fn derive_seed_key(seed: u64, label: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(label);
    hasher.update(&seed.to_le_bytes());
    *hasher.finalize().as_bytes()
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

const fn mode_tag(mode: haldir_core::DeploymentMode) -> u8 {
    match mode {
        haldir_core::DeploymentMode::Standalone => 1,
        haldir_core::DeploymentMode::Inline => 2,
        haldir_core::DeploymentMode::ForwardAuth => 3,
    }
}
