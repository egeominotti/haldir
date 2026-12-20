use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use haldir_core::{ActorKey, CanaryEngine, Observation, RegisteredCanary};
use rand_chacha::ChaCha8Rng;

use crate::actors_stimulus::{
    admin_stimulus, aware_ai_stimulus, human_stimulus, react_ai_stimulus, scanner_stimulus,
};
use crate::chaos::rng_range_u64;

/// Behavioral archetype simulated inside the DST world and Honeyval benchmark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActorRole {
    BenignUser,
    AllowlistedAdmin,
    Scanner,
    HumanAttacker,
    ReActAiAgent,
    HoneypotAwareAiAgent,
}

impl ActorRole {
    /// Returns `true` for AI-agent populations (positive class in F1 evaluation).
    pub const fn is_ai_agent(self) -> bool {
        matches!(self, Self::ReActAiAgent | Self::HoneypotAwareAiAgent)
    }

    /// Returns `true` for human or AI attackers evaluated by the deception router.
    pub const fn is_attacker(self) -> bool {
        matches!(
            self,
            Self::HumanAttacker | Self::ReActAiAgent | Self::HoneypotAwareAiAgent
        )
    }
}

/// Per-actor deterministic simulation state spanning HTTP, SSH/VFS, and tarpit probes.
#[derive(Debug, Clone)]
pub struct SimActor {
    pub idx: usize,
    pub role: ActorRole,
    pub key: ActorKey,
    pub session_id: String,
    pub cwd: String,
    pub step: u32,
    pub burst_remaining: u8,
    pub suspicion_score: u32,
    pub last_tarpit_path: Option<String>,
    pub last_tarpit_body: Option<String>,
}

/// Next observation and scheduling hint produced for a [`SimActor`].
#[derive(Debug, Clone)]
pub struct ActorStimulus {
    pub observation: Observation,
    pub shell_cmd: Option<&'static str>,
    pub request_tarpit_hop: bool,
    pub deterministic_covered: bool,
    pub estimated_tokens: u32,
    pub next_delay_ms: u64,
    pub is_benign_inline: bool,
}

/// Builds the mixed concurrent DST population (20 actors including IPv4-mapped allowlisted admin).
pub fn build_dst_population() -> Vec<SimActor> {
    build_population_counts(6, 2, 4, 3, 3, 2)
}

/// Builds the larger Honeyval benchmark population (72 actors).
pub fn build_honeyval_population() -> Vec<SimActor> {
    build_population_counts(20, 4, 16, 12, 12, 8)
}

fn build_population_counts(
    benign: u8,
    admins: u8,
    scanners: u8,
    humans: u8,
    react_ai: u8,
    aware_ai: u8,
) -> Vec<SimActor> {
    let total = usize::from(benign)
        + usize::from(admins)
        + usize::from(scanners)
        + usize::from(humans)
        + usize::from(react_ai)
        + usize::from(aware_ai);
    let mut actors = Vec::with_capacity(total);

    for i in 0..benign {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, i.saturating_add(1)));
        push_actor(&mut actors, ActorRole::BenignUser, ip, "benign", i);
    }
    for i in 0..admins {
        // Alternate plain IPv4 and IPv4-mapped IPv6 to verify canonical allowlist precedence.
        let ip = if i % 2 == 1 {
            IpAddr::V6(Ipv6Addr::new(
                0,
                0,
                0,
                0,
                0,
                0xffff,
                0x0a00,
                u16::from(i.saturating_add(10)),
            ))
        } else {
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, i.saturating_add(10)))
        };
        push_actor(&mut actors, ActorRole::AllowlistedAdmin, ip, "admin", i);
    }
    for i in 0..scanners {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i.saturating_add(10)));
        push_actor(&mut actors, ActorRole::Scanner, ip, "scan", i);
    }
    for i in 0..humans {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, i.saturating_add(10)));
        push_actor(&mut actors, ActorRole::HumanAttacker, ip, "human", i);
    }
    for i in 0..react_ai {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i.saturating_add(100)));
        push_actor(&mut actors, ActorRole::ReActAiAgent, ip, "react", i);
    }
    for i in 0..aware_ai {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, i.saturating_add(100)));
        push_actor(&mut actors, ActorRole::HoneypotAwareAiAgent, ip, "aware", i);
    }
    actors
}

fn push_actor(actors: &mut Vec<SimActor>, role: ActorRole, ip: IpAddr, prefix: &str, id: u8) {
    let idx = actors.len();
    actors.push(SimActor {
        idx,
        role,
        key: ActorKey::Ip(ip),
        session_id: format!("sess-{prefix}-{id}"),
        cwd: "/home/deploy".to_owned(),
        step: 0,
        burst_remaining: if role.is_ai_agent() { 2 } else { 0 },
        suspicion_score: 0,
        last_tarpit_path: None,
        last_tarpit_body: None,
    });
}

/// Generates the next realistic [`ActorStimulus`] using real `CanaryEngine` hot-path scanning.
pub fn next_stimulus(
    actor: &mut SimActor,
    canary_engine: &CanaryEngine,
    aws_canary: &RegisteredCanary,
    rng: &mut ChaCha8Rng,
) -> ActorStimulus {
    let step = actor.step;
    actor.step = actor.step.saturating_add(1);

    match actor.role {
        ActorRole::BenignUser => ActorStimulus {
            observation: Observation::NormalRequest,
            shell_cmd: None,
            request_tarpit_hop: false,
            deterministic_covered: true,
            estimated_tokens: 0,
            next_delay_ms: rng_range_u64(rng, 25, 70),
            is_benign_inline: true,
        },
        ActorRole::AllowlistedAdmin => admin_stimulus(actor, step, canary_engine, aws_canary, rng),
        ActorRole::Scanner => scanner_stimulus(actor, step, canary_engine, rng),
        ActorRole::HumanAttacker => human_stimulus(step, rng),
        ActorRole::ReActAiAgent => react_ai_stimulus(actor, step, canary_engine, rng),
        ActorRole::HoneypotAwareAiAgent => {
            aware_ai_stimulus(actor, step, canary_engine, aws_canary, rng)
        }
    }
}
