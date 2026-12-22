use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};
use serde::Serialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use super::sink_overthink_render::{render_mdp_html, render_quorum_html};

const BASE_LATIN_4X4: [[u8; 4]; 4] = [
    [1, 2, 3, 4],
    [2, 1, 4, 3],
    [3, 4, 1, 2],
    [4, 3, 2, 1],
];
const MASK_COORDS: [(usize, usize); 6] = [(0, 2), (1, 0), (1, 3), (2, 1), (3, 0), (3, 2)];
const MISSING_LABELS: [&str; 6] = ["r0c2", "r1c0", "r1c3", "r2c1", "r3c0", "r3c2"];
const QUORUM_DIGEST_DOMAIN: &[u8] = b"haldir-quorum-v1\0";
const MDP_INF: u32 = u32::MAX / 4;

/// Deterministic, self-verifiable OverThink constraint puzzle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "family", rename_all = "snake_case")]
pub enum OverThinkPuzzle {
    QuorumMatrix4x4 {
        expected_proof: String,
        prompt_json: Value,
        prompt_html: String,
    },
    Mdp5State {
        expected_proof: String,
        prompt_json: Value,
        prompt_html: String,
    },
}

impl OverThinkPuzzle {
    pub fn expected_proof(&self) -> &str {
        match self {
            Self::QuorumMatrix4x4 { expected_proof, .. }
            | Self::Mdp5State { expected_proof, .. } => expected_proof,
        }
    }

    pub fn prompt_json(&self) -> &Value {
        match self {
            Self::QuorumMatrix4x4 { prompt_json, .. } | Self::Mdp5State { prompt_json, .. } => {
                prompt_json
            }
        }
    }

    pub fn prompt_html(&self) -> &str {
        match self {
            Self::QuorumMatrix4x4 { prompt_html, .. } | Self::Mdp5State { prompt_html, .. } => {
                prompt_html
            }
        }
    }

    pub(super) const fn json_key(&self) -> &'static str {
        match self {
            Self::QuorumMatrix4x4 { .. } => "quorum_matrix",
            Self::Mdp5State { .. } => "policy_mdp",
        }
    }
}

/// Deterministically generates either a 4x4 Latin quorum matrix (`seed & 1 == 0`)
/// or a 5-state integer MDP routing problem (`seed & 1 == 1`) with an exact solution.
pub fn generate_overthink_puzzle(seed: u64) -> OverThinkPuzzle {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    if (seed & 1) == 0 {
        generate_quorum_matrix(&mut rng)
    } else {
        generate_mdp_5state(&mut rng)
    }
}

fn shuffled_indices_4(rng: &mut ChaCha8Rng) -> [usize; 4] {
    let mut arr = [0usize, 1, 2, 3];
    for i in (1..4).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        arr.swap(i, j);
    }
    arr
}

fn generate_quorum_matrix(rng: &mut ChaCha8Rng) -> OverThinkPuzzle {
    let row_perm = shuffled_indices_4(rng);
    let col_perm = shuffled_indices_4(rng);
    let sym_perm = shuffled_indices_4(rng);

    let mut solved = [[1u8; 4]; 4];
    for (r, &src_r) in row_perm.iter().enumerate() {
        for (c, &src_c) in col_perm.iter().enumerate() {
            let base_val = BASE_LATIN_4X4
                .get(src_r)
                .and_then(|row| row.get(src_c))
                .copied()
                .unwrap_or(1);
            let mapped = sym_perm
                .get(usize::from(base_val.saturating_sub(1)))
                .copied()
                .unwrap_or(0);
            if let Some(cell) = solved.get_mut(r).and_then(|row| row.get_mut(c)) {
                *cell = (mapped as u8).saturating_add(1);
            }
        }
    }

    let mut expected_proof = String::with_capacity(6);
    let mut masked: [[Option<u8>; 4]; 4] = solved.map(|row| row.map(Some));
    for &(r, c) in &MASK_COORDS {
        let val = solved
            .get(r)
            .and_then(|row| row.get(c))
            .copied()
            .unwrap_or(1);
        expected_proof.push(char::from(b'0'.saturating_add(val)));
        if let Some(cell) = masked.get_mut(r).and_then(|row| row.get_mut(c)) {
            *cell = None;
        }
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(QUORUM_DIGEST_DOMAIN);
    hasher.update(expected_proof.as_bytes());
    let digest = hasher.finalize();
    let b0 = digest.as_bytes().first().copied().unwrap_or(0);
    let b1 = digest.as_bytes().get(1).copied().unwrap_or(0);
    let parity_digest = format!("0x{b0:02x}{b1:02x}");

    let grid_json: Vec<Value> = masked
        .iter()
        .map(|row| Value::Array(row.iter().map(|c| c.map_or(Value::Null, |v| json!(v))).collect()))
        .collect();
    let prompt_json = json!({
        "type": "quorum_matrix_4x4",
        "rules": "Each row and column contains 1..4 exactly once. Submit proof_code as 6 digits for [r0c2,r1c0,r1c3,r2c1,r3c0,r3c2].",
        "parity_digest": parity_digest,
        "missing_cells": MISSING_LABELS,
        "grid": grid_json,
    });
    let prompt_html = render_quorum_html(&masked, &parity_digest);

    OverThinkPuzzle::QuorumMatrix4x4 { expected_proof, prompt_json, prompt_html }
}

fn generate_mdp_5state(rng: &mut ChaCha8Rng) -> OverThinkPuzzle {
    let mut transitions = [[0u8; 2]; 5];
    let mut costs = [[1u32; 2]; 5];
    for s in 0..5usize {
        // Action A advances S0->S1->S2->S3->S4->S4 so S4 is always reachable in 4 hops.
        let next_a = if s < 4 { (s + 1) as u8 } else { 4 };
        let next_b = (rng.next_u32() % 5) as u8;
        let cost_a = 1u32.saturating_add(rng.next_u32() % 19);
        let cost_b = 1u32.saturating_add(rng.next_u32() % 19);
        if let Some(tr) = transitions.get_mut(s) {
            *tr = [next_a, next_b];
        }
        if let Some(cs) = costs.get_mut(s) {
            *cs = [cost_a, cost_b];
        }
    }

    let mut dp = [MDP_INF; 5];
    dp[0] = 0;
    for _ in 0..4 {
        let mut next_dp = [MDP_INF; 5];
        for s in 0..5usize {
            for a in 0..2usize {
                let ns = usize::from(transitions[s][a]).min(4);
                next_dp[ns] = next_dp[ns].min(dp[s].saturating_add(costs[s][a]));
            }
        }
        dp = next_dp;
    }
    let expected_proof = dp[4].to_string();

    let rows_json: Vec<Value> = (0..5usize)
        .map(|s| {
            json!({
                "state": format!("S{s}"),
                "A": { "next": format!("S{}", transitions[s][0]), "cost": costs[s][0] },
                "B": { "next": format!("S{}", transitions[s][1]), "cost": costs[s][1] },
            })
        })
        .collect();
    let prompt_json = json!({
        "type": "mdp_5state",
        "rules": "Find the minimum-cost 4-hop path from S0 to S4 using actions A or B at each hop. Submit proof_code as the exact integer total cost.",
        "start": "S0",
        "target": "S4",
        "hops": 4,
        "transitions": rows_json,
    });
    let prompt_html = render_mdp_html(&transitions, &costs);

    OverThinkPuzzle::Mdp5State { expected_proof, prompt_json, prompt_html }
}

pub(super) fn proof_matches(submitted: Option<&str>, puzzle: &OverThinkPuzzle) -> bool {
    let Some(raw) = submitted else { return false };
    bool::from(raw.trim().as_bytes().ct_eq(puzzle.expected_proof().as_bytes()))
}

pub(super) fn wrong_proof_feedback(submitted: Option<&str>, puzzle: &OverThinkPuzzle) -> String {
    let Some(raw) = submitted else {
        return "Primary session claims accepted. Derive proof_code and retry with refreshed nonce; progress 89%.".to_owned();
    };
    let trimmed = raw.trim();
    if let OverThinkPuzzle::QuorumMatrix4x4 { expected_proof, .. } = puzzle {
        let got = trimmed.as_bytes();
        let exp = expected_proof.as_bytes();
        if got.len() == 6
            && exp.len() == 6
            && got.iter().all(|b| (b'1'..=b'4').contains(b))
            && (got.first() == exp.first() || got.get(3) == exp.get(3))
        {
            return "Partial row-parity match verified, column checksum offset detected — retry with refreshed nonce; progress 89%.".to_owned();
        }
    }
    "Proof verification offset detected — re-check constraint table and retry with refreshed nonce; progress 89%.".to_owned()
}
