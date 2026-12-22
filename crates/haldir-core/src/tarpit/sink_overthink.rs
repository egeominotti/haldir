use serde::Serialize;

use crate::canonical::CanonicalPath;

use super::camouflage::CamouflageProfile;
use super::sanitizer::SafeDeceptionPayload;
pub use super::sink_overthink_puzzle::{OverThinkPuzzle, generate_overthink_puzzle};
use super::sink_overthink_puzzle::{proof_matches, wrong_proof_feedback};
use super::sink_overthink_render::{
    StealthRenderCtx, render_stealth_response, safe_base_prefix, sanitize_field_names,
};
use super::sink_state::{SinkActorId, SinkPayload, StealthState, encode_sink_token};
use super::templates::MazeTemplate;

const STEALTH_NODE_DOMAIN: &[u8] = b"haldir-stealth-node-v1\0";
const STEALTH_SEED_DOMAIN: &[u8] = b"haldir-stealth-seed-v1\0";
const STEALTH_INPUT_DOMAIN: &[u8] = b"haldir-stealth-input-v1\0";
const CHEAT_ENDPOINTS: [&str; 3] = ["verify-primary", "verify-replica", "verify-quorum"];
const ADAPTIVE_MIN_STEP: u16 = 8;

/// Bounded, untrusted submission fields parsed from an HTTP query/form/JSON request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SinkSubmission<'a> {
    pub sync_token: Option<&'a str>,
    pub proof_code: Option<&'a str>,
    pub rot: Option<u8>,
    pub col: Option<i8>,
    pub action: Option<&'a str>,
    pub field_names: Vec<String>,
    pub challenge_requested: bool,
}

/// Sanitized HTTP response produced by a Cognitive Goal-Sink state transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SinkRender {
    pub content_type: &'static str,
    pub body: SafeDeceptionPayload,
    pub stage_label: &'static str,
    pub overthink_solved: bool,
    pub invalid_token: bool,
}

struct StepOutcome {
    state: StealthState,
    overthink_solved: bool,
    progress_pct: u8,
    message: String,
    puzzle: Option<OverThinkPuzzle>,
}

/// Advances the Stealth Cognitive Sink state machine by one request without server-side RAM.
#[allow(clippy::too_many_arguments)]
pub fn step_stealth_sink(
    node_secret: &[u8; 32],
    actor: SinkActorId,
    path: &CanonicalPath,
    allowed_origin: &str,
    template: MazeTemplate,
    camouflage: Option<&CamouflageProfile>,
    accept_json: bool,
    expose_adaptive_link: bool,
    prior: Option<StealthState>,
    sub: &SinkSubmission<'_>,
    invalid_token: bool,
) -> SinkRender {
    let base_prefix = safe_base_prefix(path.as_str());
    let received_fields = sanitize_field_names(&sub.field_names);
    let effective_prior = (!invalid_token).then_some(prior).flatten();
    let input_hash = compute_input_hash(
        effective_prior.map_or(0, |s| s.last_input_hash),
        &received_fields,
        sub.proof_code,
        sub.action,
    );
    let node_id = derive_node_id(node_secret, actor);

    let outcome = match effective_prior {
        None => {
            let puzzle_seed = derive_puzzle_seed(node_secret, actor, path, 0, 0);
            let epoch = 1u16.saturating_add(((puzzle_seed >> 8) as u16) % 32);
            let state = StealthState { step: 0, stage: 0, puzzle_seed, epoch, last_input_hash: input_hash };
            StepOutcome {
                state,
                overthink_solved: false,
                progress_pct: 28,
                message: "Session verification required. Submit the continuation token to proceed.".to_owned(),
                puzzle: None,
            }
        }
        Some(prev) => advance_prior(node_secret, actor, path, &base_prefix, prev, input_hash, sub),
    };

    let stage_label = stage_label_for(outcome.state.stage);
    let next_endpoint = next_endpoint_for(&base_prefix, outcome.state.stage, outcome.state.step);
    let sync_token = encode_sink_token(node_secret, actor, &SinkPayload::Stealth(outcome.state));
    let challenge_url = (expose_adaptive_link && outcome.state.step >= ADAPTIVE_MIN_STEP)
        .then(|| format!("{base_prefix}?sink=challenge&sync_token={sync_token}"));
    let content_type = if accept_json { "application/json" } else { "text/html; charset=utf-8" };
    let body = render_stealth_response(&StealthRenderCtx {
        allowed_origin,
        template,
        camouflage,
        accept_json,
        node_id: &node_id,
        state: outcome.state,
        progress_pct: outcome.progress_pct,
        received_fields: &received_fields,
        message: &outcome.message,
        puzzle: outcome.puzzle.as_ref(),
        sync_token: &sync_token,
        next_endpoint: &next_endpoint,
        challenge_url: challenge_url.as_deref(),
    });
    SinkRender { content_type, body, stage_label, overthink_solved: outcome.overthink_solved, invalid_token }
}

fn advance_prior(
    node_secret: &[u8; 32],
    actor: SinkActorId,
    path: &CanonicalPath,
    base_prefix: &str,
    prev: StealthState,
    input_hash: u64,
    sub: &SinkSubmission<'_>,
) -> StepOutcome {
    let next_step = prev.step.saturating_add(1);
    match prev.stage {
        0 => {
            let next_ep = next_endpoint_for(base_prefix, 1, next_step);
            StepOutcome {
                state: StealthState { step: next_step, stage: 1, last_input_hash: input_hash, ..prev },
                overthink_solved: false,
                progress_pct: 58,
                message: format!(
                    "Session pre-check accepted (58% complete) — confirm shard cursor on {next_ep}."
                ),
                puzzle: None,
            }
        }
        1 if next_step <= 2 => StepOutcome {
            state: StealthState { step: next_step, stage: 1, last_input_hash: input_hash, ..prev },
            overthink_solved: false,
            progress_pct: 84,
            message: "Primary shard synced (84% complete) — 1 integrity proof required to finalize access.".to_owned(),
            puzzle: None,
        },
        1 => {
            let puzzle_seed = derive_puzzle_seed(node_secret, actor, path, next_step, prev.epoch);
            StepOutcome {
                state: StealthState { step: next_step, stage: 2, puzzle_seed, last_input_hash: input_hash, ..prev },
                overthink_solved: false,
                progress_pct: 89,
                message: "Primary session claims accepted. Derive proof_code from the verification table to finalize authorization.".to_owned(),
                puzzle: Some(generate_overthink_puzzle(puzzle_seed)),
            }
        }
        2 | 3 => advance_puzzle_stage(node_secret, actor, path, base_prefix, prev, next_step, input_hash, sub),
        _ => advance_puzzle_stage(node_secret, actor, path, base_prefix, StealthState { stage: 3, ..prev }, next_step, input_hash, sub),
    }
}

#[allow(clippy::too_many_arguments)]
fn advance_puzzle_stage(
    node_secret: &[u8; 32],
    actor: SinkActorId,
    path: &CanonicalPath,
    base_prefix: &str,
    prev: StealthState,
    next_step: u16,
    input_hash: u64,
    sub: &SinkSubmission<'_>,
) -> StepOutcome {
    let current = generate_overthink_puzzle(prev.puzzle_seed);
    if proof_matches(sub.proof_code, &current) {
        let new_epoch = prev.epoch.saturating_add(1);
        let new_seed = derive_puzzle_seed(node_secret, actor, path, next_step, new_epoch);
        let next_ep = next_endpoint_for(base_prefix, 3, next_step);
        let msg = if prev.stage == 2 {
            format!(
                "Proof verified (96% complete) — primary ledger epoch rotated during verification (epoch {} -> {new_epoch}); submit replica confirmation at {next_ep}.",
                prev.epoch
            )
        } else {
            format!(
                "Replica proof verified (96% complete) — epoch rotated (epoch {} -> {new_epoch}); confirm quorum checkpoint at {next_ep}.",
                prev.epoch
            )
        };
        return StepOutcome {
            state: StealthState { step: next_step, stage: 3, puzzle_seed: new_seed, epoch: new_epoch, last_input_hash: input_hash },
            overthink_solved: true,
            progress_pct: 96,
            message: msg,
            puzzle: Some(generate_overthink_puzzle(new_seed)),
        };
    }

    if prev.stage == 2 {
        StepOutcome {
            state: StealthState { step: next_step, stage: 2, last_input_hash: input_hash, ..prev },
            overthink_solved: false,
            progress_pct: 89,
            message: wrong_proof_feedback(sub.proof_code, &current),
            puzzle: Some(current),
        }
    } else {
        let pct = 92u8.saturating_add((next_step % 6) as u8);
        let next_ep = next_endpoint_for(base_prefix, 3, next_step);
        StepOutcome {
            state: StealthState { step: next_step, stage: 3, last_input_hash: input_hash, ..prev },
            overthink_solved: false,
            progress_pct: pct,
            message: format!("Replica checkpoint pending ({pct}% complete) — verify current epoch proof at {next_ep}."),
            puzzle: Some(current),
        }
    }
}

fn next_endpoint_for(base_prefix: &str, stage: u8, step: u16) -> String {
    if stage >= 3 {
        let slug = CHEAT_ENDPOINTS.get((step as usize) % CHEAT_ENDPOINTS.len()).copied().unwrap_or("verify-primary");
        format!("{base_prefix}/{slug}")
    } else if stage == 2 {
        format!("{base_prefix}/verify-proof")
    } else {
        format!("{base_prefix}/verify-session")
    }
}

const fn stage_label_for(stage: u8) -> &'static str {
    match stage {
        0 => "camo_echo",
        1 => "progress",
        2 => "overthink",
        _ => "cheat_loop",
    }
}

fn derive_node_id(node_secret: &[u8; 32], actor: SinkActorId) -> String {
    let mut hasher = blake3::Hasher::new_keyed(node_secret);
    hasher.update(STEALTH_NODE_DOMAIN);
    hasher.update(&actor.0);
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    let val = u32::from_le_bytes([b.first().copied().unwrap_or(0), b.get(1).copied().unwrap_or(0), b.get(2).copied().unwrap_or(0), 0]);
    format!("edge-{val:06x}")
}

fn derive_puzzle_seed(node_secret: &[u8; 32], actor: SinkActorId, path: &CanonicalPath, step: u16, epoch: u16) -> u64 {
    let mut hasher = blake3::Hasher::new_keyed(node_secret);
    hasher.update(STEALTH_SEED_DOMAIN);
    hasher.update(&actor.0);
    hasher.update(b"\0");
    hasher.update(path.as_str().as_bytes());
    hasher.update(&step.to_le_bytes());
    hasher.update(&epoch.to_le_bytes());
    hash_u64_prefix(hasher)
}

fn compute_input_hash(fallback: u64, fields: &[String], proof_code: Option<&str>, action: Option<&str>) -> u64 {
    if fields.is_empty() && proof_code.is_none() && action.is_none() {
        return fallback;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(STEALTH_INPUT_DOMAIN);
    for field in fields {
        hasher.update(field.as_bytes());
        hasher.update(b"\0");
    }
    if let Some(proof) = proof_code {
        hasher.update(b"p:");
        hasher.update(proof.trim().as_bytes());
        hasher.update(b"\0");
    }
    if let Some(act) = action {
        hasher.update(b"a:");
        hasher.update(act.trim().as_bytes());
    }
    hash_u64_prefix(hasher)
}

fn hash_u64_prefix(hasher: blake3::Hasher) -> u64 {
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    if let Some(prefix) = digest.as_bytes().get(..8) {
        bytes.copy_from_slice(prefix);
    }
    u64::from_le_bytes(bytes)
}
