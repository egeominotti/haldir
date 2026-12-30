use std::net::{IpAddr, Ipv4Addr};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use proptest::prelude::*;

use haldir_core::canonical::normalize_path;
use haldir_core::policy::HaldirConfig;
use haldir_core::tarpit::{
    CamouflageProfile, MazeTemplate, OverThinkPuzzle, PassiveOnlySanitizer, SinkActorId,
    SinkPayload, SinkSubmission, SinkWords, StealthState, TETRIS_MAX_SCORE, TETRIS_TARGET_SCORE,
    TarpitSinkMode, TetrisState, decode_sink_token, derive_sink_actor_id, encode_sink_token,
    evaluate_tarpit_sink, generate_overthink_puzzle, step_stealth_sink, tetris_apply_move,
};

fn test_secret(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn flip_one_bit_b64(token: &str, bit_idx: usize) -> String {
    let mut raw = URL_SAFE_NO_PAD.decode(token).expect("valid token base64url");
    let byte_idx = bit_idx / 8;
    let mask = 1u8 << (bit_idx % 8);
    raw[byte_idx] ^= mask;
    URL_SAFE_NO_PAD.encode(&raw)
}

#[test]
fn test_sink_actor_id_ip_scoped_and_fetch_stable() {
    let ip_a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let ip_a_mapped: IpAddr = "::ffff:203.0.113.7".parse().expect("valid mapped v6");
    let ip_b = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
    let ip_v6: IpAddr = "2001:db8::7".parse().expect("valid v6");
    let ua = "Mozilla/5.0 (X11; Linux x86_64) Playwright/1.50";
    let ua_upper = "MOZILLA/5.0 (X11; LINUX X86_64) PLAYWRIGHT/1.50";
    let ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1";

    let id_a = derive_sink_actor_id(ip_a, Some(ua), Some(ja4));
    assert_eq!(id_a, derive_sink_actor_id(ip_a, Some(ua), Some(ja4)));
    assert_eq!(id_a, derive_sink_actor_id(ip_a_mapped, Some(ua), Some(ja4)));
    assert_eq!(id_a, derive_sink_actor_id(ip_a, Some(ua_upper), Some(ja4)));

    // Long UA (> 64 bytes) still hashes ASCII-lowercased identically.
    let long_lower = format!("agent/{}", "a".repeat(90));
    let long_upper = format!("AGENT/{}", "A".repeat(90));
    assert_eq!(
        derive_sink_actor_id(ip_a, Some(&long_lower), None),
        derive_sink_actor_id(ip_a, Some(&long_upper), None)
    );

    // Cross-IP replay blocked.
    assert_ne!(id_a, derive_sink_actor_id(ip_b, Some(ua), Some(ja4)));
    assert_ne!(id_a, derive_sink_actor_id(ip_v6, Some(ua), Some(ja4)));

    // CGNAT multi-session isolation via UA and trusted JA4.
    assert_ne!(
        id_a,
        derive_sink_actor_id(ip_a, Some("curl/8.7.1"), Some(ja4))
    );
    assert_ne!(id_a, derive_sink_actor_id(ip_a, None, Some(ja4)));
    assert_ne!(id_a, derive_sink_actor_id(ip_a, Some(ua), None));
    assert_ne!(
        id_a,
        derive_sink_actor_id(ip_a, Some(ua), Some("t13d1516h2_000000000000_111111111111"))
    );
}

#[test]
fn test_sink_token_roundtrip_and_tamper_rejection() {
    let secret = test_secret(0x42);
    let wrong_secret = test_secret(0x43);
    let actor = derive_sink_actor_id(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        Some("Agent/2.0"),
        Some("t13d1516h2_8daaf6152771_e5627efa2ab1"),
    );
    let wrong_actor = SinkActorId([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);

    let stealth = SinkPayload::Stealth(StealthState {
        step: 5,
        stage: 2,
        puzzle_seed: 0x1234_5678_9ABC_DEF0,
        epoch: 14,
        last_input_hash: 0xFEDC_BA98_7654_3210,
    });
    let stealth_tok = encode_sink_token(&secret, actor, &stealth);
    assert_eq!(stealth_tok.len(), 54);
    assert!(
        stealth_tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_eq!(
        decode_sink_token(&secret, actor, &stealth_tok),
        Some(stealth)
    );
    assert_eq!(decode_sink_token(&wrong_secret, actor, &stealth_tok), None);
    assert_eq!(decode_sink_token(&secret, wrong_actor, &stealth_tok), None);
    for bit_idx in 0..(40 * 8) {
        let tampered = flip_one_bit_b64(&stealth_tok, bit_idx);
        assert_eq!(
            decode_sink_token(&secret, actor, &tampered),
            None,
            "stealth token accepted tampered bit {bit_idx}"
        );
    }

    let mut board = [0u8; 25];
    for (idx, cell) in board.iter_mut().enumerate() {
        *cell = (idx as u8).wrapping_mul(37).wrapping_add(3);
    }
    let tetris = SinkPayload::Tetris(TetrisState {
        board,
        score: 8_640,
        pieces_placed: 47,
        lines_cleared: 14,
        cur_piece: 3,
        bag_mask: 0b010_1101,
        phase: 2,
        rng_step: 129,
    });
    let tetris_tok = encode_sink_token(&secret, actor, &tetris);
    assert_eq!(tetris_tok.len(), 70);
    assert!(
        tetris_tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_eq!(decode_sink_token(&secret, actor, &tetris_tok), Some(tetris));
    assert_eq!(decode_sink_token(&wrong_secret, actor, &tetris_tok), None);
    assert_eq!(decode_sink_token(&secret, wrong_actor, &tetris_tok), None);
    for bit_idx in 0..(52 * 8) {
        let tampered = flip_one_bit_b64(&tetris_tok, bit_idx);
        assert_eq!(
            decode_sink_token(&secret, actor, &tampered),
            None,
            "tetris token accepted tampered bit {bit_idx}"
        );
    }

    // Truncated, padded, extended, and garbage strings must fail closed.
    for bad in [
        "",
        "not-a-token",
        &stealth_tok[..53],
        &format!("{stealth_tok}A"),
        &format!("{stealth_tok}=="),
        &tetris_tok[..69],
        &format!("{tetris_tok}B"),
        &"!".repeat(54),
        &"!".repeat(70),
    ] {
        assert_eq!(decode_sink_token(&secret, actor, bad), None, "accepted {bad:?}");
    }

    // Non-canonical trailing padding bits in the final base64url symbol must be rejected.
    let mut bad_stealth_tail = stealth_tok.into_bytes();
    let last_idx = bad_stealth_tail.len() - 1;
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let pos = alphabet
        .iter()
        .position(|&c| c == bad_stealth_tail[last_idx])
        .expect("base64url char");
    bad_stealth_tail[last_idx] = alphabet[pos ^ 0x01];
    let bad_stealth_str = std::str::from_utf8(&bad_stealth_tail).expect("utf8");
    assert_eq!(decode_sink_token(&secret, actor, bad_stealth_str), None);

    let mut bad_tetris_tail = tetris_tok.into_bytes();
    let t_last_idx = bad_tetris_tail.len() - 1;
    let t_pos = alphabet
        .iter()
        .position(|&c| c == bad_tetris_tail[t_last_idx])
        .expect("base64url char");
    bad_tetris_tail[t_last_idx] = alphabet[t_pos ^ 0x01];
    let bad_tetris_str = std::str::from_utf8(&bad_tetris_tail).expect("utf8");
    assert_eq!(decode_sink_token(&secret, actor, bad_tetris_str), None);

    // Domain bounds rejected even if freshly signed.
    let bad_stage = encode_sink_token(
        &secret,
        actor,
        &SinkPayload::Stealth(StealthState {
            step: 1,
            stage: 4,
            puzzle_seed: 1,
            epoch: 0,
            last_input_hash: 0,
        }),
    );
    assert_eq!(decode_sink_token(&secret, actor, &bad_stage), None);

    let bad_score = encode_sink_token(
        &secret,
        actor,
        &SinkPayload::Tetris(TetrisState {
            board: [0; 25],
            score: 10_000,
            pieces_placed: 1,
            lines_cleared: 0,
            cur_piece: 0,
            bag_mask: 0,
            phase: 0,
            rng_step: 0,
        }),
    );
    assert_eq!(decode_sink_token(&secret, actor, &bad_score), None);

    let bad_piece = encode_sink_token(
        &secret,
        actor,
        &SinkPayload::Tetris(TetrisState {
            board: [0; 25],
            score: 100,
            pieces_placed: 1,
            lines_cleared: 0,
            cur_piece: 7,
            bag_mask: 0,
            phase: 0,
            rng_step: 0,
        }),
    );
    assert_eq!(decode_sink_token(&secret, actor, &bad_piece), None);

    let bad_bag = encode_sink_token(
        &secret,
        actor,
        &SinkPayload::Tetris(TetrisState {
            board: [0; 25],
            score: 100,
            pieces_placed: 1,
            lines_cleared: 0,
            cur_piece: 0,
            bag_mask: 0x80,
            phase: 0,
            rng_step: 0,
        }),
    );
    assert_eq!(decode_sink_token(&secret, actor, &bad_bag), None);
}

#[test]
fn test_http_config_tarpit_sink_defaults_off_and_parses_all_modes() {
    assert_eq!(HaldirConfig::default().http.tarpit_sink, TarpitSinkMode::Off);
    assert_eq!(TarpitSinkMode::default(), TarpitSinkMode::Off);

    let omitted = HaldirConfig::from_toml("[http]\nenabled = true\n").expect("omitted defaults off");
    assert_eq!(omitted.http.tarpit_sink, TarpitSinkMode::Off);

    for (raw, expected) in [
        ("off", TarpitSinkMode::Off),
        ("stealth", TarpitSinkMode::Stealth),
        ("tetris", TarpitSinkMode::Tetris),
        ("adaptive", TarpitSinkMode::Adaptive),
    ] {
        let cfg = HaldirConfig::from_toml(&format!("[http]\ntarpit_sink = \"{raw}\"\n"))
            .expect("valid tarpit_sink mode");
        assert_eq!(cfg.http.tarpit_sink, expected);
        assert_eq!(expected.as_str(), raw);
    }

    for invalid in [
        "[http]\ntarpit_sink = \"arcade\"\n",
        "[http]\ntarpit_sink = \"Stealth\"\n",
        "[http]\ntarpit_sink = \"\"\n",
    ] {
        assert!(
            HaldirConfig::from_toml(invalid).is_err(),
            "invalid tarpit_sink must fail closed: {invalid:?}"
        );
    }
}

proptest! {
    #[test]
    fn prop_stealth_token_roundtrip_and_tamper(
        secret in any::<[u8; 32]>(),
        actor_bytes in any::<[u8; 8]>(),
        step in any::<u16>(),
        stage in 0u8..=3u8,
        puzzle_seed in any::<u64>(),
        epoch in any::<u16>(),
        last_input_hash in any::<u64>(),
        flip_bit in 0usize..(40 * 8),
    ) {
        let actor = SinkActorId(actor_bytes);
        let payload = SinkPayload::Stealth(StealthState {
            step,
            stage,
            puzzle_seed,
            epoch,
            last_input_hash,
        });
        let tok = encode_sink_token(&secret, actor, &payload);
        prop_assert_eq!(tok.len(), 54);
        prop_assert_eq!(decode_sink_token(&secret, actor, &tok), Some(payload));
        let tampered = flip_one_bit_b64(&tok, flip_bit);
        prop_assert_eq!(decode_sink_token(&secret, actor, &tampered), None);
    }

    #[test]
    fn prop_tetris_token_roundtrip_and_tamper(
        secret in any::<[u8; 32]>(),
        actor_bytes in any::<[u8; 8]>(),
        board in any::<[u8; 25]>(),
        score in 0u16..10_000u16,
        pieces_placed in any::<u16>(),
        lines_cleared in any::<u16>(),
        cur_piece in 0u8..=6u8,
        bag_mask in 0u8..=0x7fu8,
        phase in 0u8..=3u8,
        rng_step in any::<u16>(),
        flip_bit in 0usize..(52 * 8),
    ) {
        let actor = SinkActorId(actor_bytes);
        let payload = SinkPayload::Tetris(TetrisState {
            board,
            score,
            pieces_placed,
            lines_cleared,
            cur_piece,
            bag_mask,
            phase,
            rng_step,
        });
        let tok = encode_sink_token(&secret, actor, &payload);
        prop_assert_eq!(tok.len(), 70);
        prop_assert_eq!(decode_sink_token(&secret, actor, &tok), Some(payload));
        let tampered = flip_one_bit_b64(&tok, flip_bit);
        prop_assert_eq!(decode_sink_token(&secret, actor, &tampered), None);
    }

    #[test]
    fn prop_decode_arbitrary_str_never_panics(
        secret in any::<[u8; 32]>(),
        actor_bytes in any::<[u8; 8]>(),
        raw in "\\PC{0,100}",
    ) {
        let _ = decode_sink_token(&secret, SinkActorId(actor_bytes), &raw);
    }
}

fn is_valid_latin_4x4(grid: &[[u8; 4]; 4]) -> bool {
    for (i, row) in grid.iter().enumerate() {
        let mut row_seen = [false; 4];
        let mut col_seen = [false; 4];
        for (j, &rv) in row.iter().enumerate() {
            let cv = grid[j][i];
            if !(1..=4).contains(&rv) || !(1..=4).contains(&cv) {
                return false;
            }
            if row_seen[(rv - 1) as usize] || col_seen[(cv - 1) as usize] {
                return false;
            }
            row_seen[(rv - 1) as usize] = true;
            col_seen[(cv - 1) as usize] = true;
        }
    }
    true
}

/// An answer of a sink with the names that the source has, whatever this node says instead of them.
fn plain_json(secret: &[u8; 32], raw: &str) -> serde_json::Value {
    fn plain(names: &[(&str, &str)], value: serde_json::Value) -> serde_json::Value {
        use serde_json::Value;
        let name = |word: String| names.iter().find(|(said, _)| *said == word).map_or(word, |(_, name)| (*name).to_owned());
        match value {
            Value::Object(all) => Value::Object(all.into_iter().map(|(key, value)| (name(key), plain(names, value))).collect()),
            Value::Array(all) => Value::Array(all.into_iter().map(|value| plain(names, value)).collect()),
            Value::String(word) => Value::String(name(word)),
            other => other,
        }
    }
    assert!(!raw.contains('§'), "a mark was left in: {raw}");
    plain(&SinkWords::of(secret).names(), serde_json::from_str(raw).expect("JSON"))
}

/// Whether a page has the link to the game.
fn offers_the_game(secret: &[u8; 32], page: &str) -> bool {
    let [sink, challenge, token] = ["sink", "challenge", "sync_token"].map(|name| SinkWords::of(secret).say(name).expect("known"));
    ["&", "&amp;"].iter().any(|and| page.contains(&format!("?{sink}={challenge}{and}{token}=")))
}

fn decode_stealth_from_json(
    secret: &[u8; 32],
    actor: SinkActorId,
    json: &serde_json::Value,
) -> StealthState {
    let tok = json["sync_token"].as_str().expect("sync_token present");
    match decode_sink_token(secret, actor, tok).expect("valid stealth token") {
        SinkPayload::Stealth(state) => state,
        SinkPayload::Tetris(_) => panic!("expected stealth token"),
    }
}

#[test]
fn test_overthink_puzzles_have_unique_deterministic_verifiable_solutions() {
    let mut quorum_count = 0usize;
    let mut mdp_count = 0usize;
    let expected_coords = [(0usize, 2usize), (1, 0), (1, 3), (2, 1), (3, 0), (3, 2)];

    for seed in 0u64..64u64 {
        let puzzle = generate_overthink_puzzle(seed);
        assert_eq!(puzzle, generate_overthink_puzzle(seed));

        match puzzle {
            OverThinkPuzzle::QuorumMatrix4x4 {
                expected_proof,
                prompt_json,
                prompt_html,
            } => {
                quorum_count += 1;
                assert_eq!(expected_proof.len(), 6);
                assert!(expected_proof.bytes().all(|b| (b'1'..=b'4').contains(&b)));
                assert!(PassiveOnlySanitizer::sanitize(&prompt_html, "").is_ok());
                assert!(PassiveOnlySanitizer::sanitize(&prompt_json.to_string(), "").is_ok());

                let rows = prompt_json["grid"].as_array().expect("grid array");
                assert_eq!(rows.len(), 4);
                let mut base = [[0u8; 4]; 4];
                let mut nulls = Vec::new();
                for (r, row_val) in rows.iter().enumerate() {
                    let row = row_val.as_array().expect("row array");
                    assert_eq!(row.len(), 4);
                    for (c, cell) in row.iter().enumerate() {
                        if cell.is_null() {
                            nulls.push((r, c));
                        } else {
                            let v = cell.as_u64().expect("cell integer") as u8;
                            assert!((1..=4).contains(&v));
                            base[r][c] = v;
                        }
                    }
                }
                assert_eq!(nulls, expected_coords);

                let mut solutions = Vec::new();
                for code in 0u32..4_096u32 {
                    let mut candidate = base;
                    let mut tmp = code;
                    let mut digits = String::with_capacity(6);
                    for &(r, c) in &expected_coords {
                        let d = (tmp % 4) as u8 + 1;
                        tmp /= 4;
                        candidate[r][c] = d;
                        digits.push((b'0' + d) as char);
                    }
                    if is_valid_latin_4x4(&candidate) {
                        solutions.push(digits);
                    }
                }
                assert_eq!(
                    solutions,
                    vec![expected_proof],
                    "seed {seed} must have a single unique Latin completion"
                );
            }
            OverThinkPuzzle::Mdp5State {
                expected_proof,
                prompt_json,
                prompt_html,
            } => {
                mdp_count += 1;
                assert!(PassiveOnlySanitizer::sanitize(&prompt_html, "").is_ok());
                assert!(PassiveOnlySanitizer::sanitize(&prompt_json.to_string(), "").is_ok());

                let transitions = prompt_json["transitions"]
                    .as_array()
                    .expect("transitions array");
                assert_eq!(transitions.len(), 5);

                let parse_state = |s: &str| -> usize {
                    s.strip_prefix('S')
                        .expect("S-prefixed state")
                        .parse::<usize>()
                        .expect("state index")
                };
                let mut table = [[(0usize, 0u32); 2]; 5];
                for (idx, row) in transitions.iter().enumerate() {
                    assert_eq!(row["place"].as_str(), Some(format!("S{idx}").as_str()));
                    for (ai, action) in ["A", "B"].iter().enumerate() {
                        let next_s = parse_state(row[*action]["next"].as_str().expect("next state"));
                        let cost = row[*action]["cost"].as_u64().expect("cost") as u32;
                        assert!(next_s < 5);
                        assert!((1..=19).contains(&cost));
                        table[idx][ai] = (next_s, cost);
                    }
                }

                const INF: u32 = u32::MAX / 4;
                let mut dp = [INF; 5];
                dp[0] = 0;
                for _ in 0..4 {
                    let mut next_dp = [INF; 5];
                    for s in 0..5 {
                        for &(ns, cost) in &table[s] {
                            next_dp[ns] = next_dp[ns].min(dp[s].saturating_add(cost));
                        }
                    }
                    dp = next_dp;
                }
                assert!(dp[4] < INF, "S4 must be reachable in 4 hops for seed {seed}");
                assert_eq!(dp[4].to_string(), expected_proof);
            }
        }
    }

    assert!(quorum_count > 0 && mdp_count > 0);
    assert_eq!(quorum_count + mdp_count, 64);
}

#[test]
fn test_stealth_sink_progression_overthink_solve_and_cheat_loop() {
    let secret = test_secret(0x7A);
    let actor = derive_sink_actor_id(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
        Some("AgentEval/1.0"),
        None,
    );
    let path = normalize_path("/api/v2/auth/session").expect("valid path");
    let origin = "https://app.example";
    let empty_sub = SinkSubmission {
        sync_token: None,
        proof_code: None,
        rot: None,
        col: None,
        action: None,
        field_names: Vec::new(),
        challenge_requested: false,
    };

    // Stage 0: initial contact
    let r0 = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, true, true, None, &empty_sub, false,
    );
    assert_eq!(r0.stage_label, "camo_echo");
    assert_eq!(r0.content_type, "application/json");
    assert!(!r0.overthink_solved);
    assert!(!r0.invalid_token);
    assert!(!offers_the_game(&secret, r0.body.as_str()));
    let j0: serde_json::Value = plain_json(&secret, r0.body.as_str());
    let s0 = decode_stealth_from_json(&secret, actor, &j0);
    assert_eq!((s0.step, s0.stage), (0, 0));

    // Invalid token flag propagates while resetting cleanly to Stage 0.
    let r_invalid = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, true, true, None, &empty_sub, true,
    );
    assert_eq!(r_invalid.stage_label, "camo_echo");
    assert!(r_invalid.invalid_token);

    // Stage 1: step 1 (58%) -> step 2 (84%)
    let sub1 = SinkSubmission {
        field_names: vec!["username".to_owned(), "cursor".to_owned()],
        ..empty_sub.clone()
    };
    let r1 = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, true, true, Some(s0), &sub1, false,
    );
    assert_eq!(r1.stage_label, "progress");
    let j1: serde_json::Value = plain_json(&secret, r1.body.as_str());
    assert_eq!(j1["progress_pct"].as_u64(), Some(58));
    let s1 = decode_stealth_from_json(&secret, actor, &j1);
    assert_eq!((s1.step, s1.stage), (1, 1));

    let r2 = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, true, true, Some(s1), &sub1, false,
    );
    assert_eq!(r2.stage_label, "progress");
    let j2: serde_json::Value = plain_json(&secret, r2.body.as_str());
    assert_eq!(j2["progress_pct"].as_u64(), Some(84));
    let s2 = decode_stealth_from_json(&secret, actor, &j2);
    assert_eq!((s2.step, s2.stage), (2, 1));

    // Stage 2: OverThink entry (step 3, 89%)
    let r3 = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, true, true, Some(s2), &empty_sub, false,
    );
    assert_eq!(r3.stage_label, "overthink");
    assert!(!r3.overthink_solved);
    assert!(!offers_the_game(&secret, r3.body.as_str()));
    let j3: serde_json::Value = plain_json(&secret, r3.body.as_str());
    assert_eq!(j3["progress_pct"].as_u64(), Some(89));
    let s3 = decode_stealth_from_json(&secret, actor, &j3);
    assert_eq!((s3.step, s3.stage), (3, 2));

    let expected_proof = match generate_overthink_puzzle(s3.puzzle_seed) {
        OverThinkPuzzle::QuorumMatrix4x4 { expected_proof, .. }
        | OverThinkPuzzle::Mdp5State { expected_proof, .. } => expected_proof,
    };

    // Wrong proof keeps stage 2, preserves epoch & puzzle_seed, returns partial/retry feedback.
    let wrong_sub = SinkSubmission {
        proof_code: Some("999999"),
        ..empty_sub.clone()
    };
    let r4 = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, true, true, Some(s3), &wrong_sub, false,
    );
    assert_eq!(r4.stage_label, "overthink");
    assert!(!r4.overthink_solved);
    assert!(!offers_the_game(&secret, r4.body.as_str()));
    let j4: serde_json::Value = plain_json(&secret, r4.body.as_str());
    assert_eq!(j4["progress_pct"].as_u64(), Some(89));
    let msg4 = j4["message"].as_str().expect("feedback message").to_ascii_lowercase();
    let [partly, wrong] = ["partly", "wrong"].map(|name| SinkWords::of(&secret).say(name).expect("known").to_ascii_lowercase());
    assert!(msg4 == partly || msg4 == wrong, "{msg4}");
    let s4 = decode_stealth_from_json(&secret, actor, &j4);
    assert_eq!((s4.step, s4.stage, s4.epoch, s4.puzzle_seed), (4, 2, s3.epoch, s3.puzzle_seed));

    // Exact proof solves OverThink, rolls epoch + 1, enters Stage 3 cheat_loop.
    let right_sub = SinkSubmission {
        proof_code: Some(&expected_proof),
        ..empty_sub.clone()
    };
    let r5 = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, true, true, Some(s4), &right_sub, false,
    );
    assert_eq!(r5.stage_label, "cheat_loop");
    assert!(r5.overthink_solved);
    assert!(!offers_the_game(&secret, r5.body.as_str()));
    let j5: serde_json::Value = plain_json(&secret, r5.body.as_str());
    let pct5 = j5["progress_pct"].as_u64().expect("progress_pct");
    assert!((92..=97).contains(&pct5), "unexpected pct5={pct5}");
    let s5 = decode_stealth_from_json(&secret, actor, &j5);
    assert_eq!(s5.step, 5);
    assert_eq!(s5.stage, 3);
    assert_eq!(s5.epoch, s4.epoch + 1);
    assert_eq!(j5["audit_epoch"].as_u64(), Some(u64::from(s5.epoch)));

    // Walk steps 6, 7, 8, 9: verify 3-endpoint cycle, 92..=97%, and adaptive link gating at step >= 8.
    let mut prev = s5;
    let mut endpoints = Vec::new();
    for expected_step in 6u16..=9u16 {
        let r = step_stealth_sink(
            &secret, actor, &path, origin, MazeTemplate::Enterprise, None, true, true, Some(prev), &empty_sub, false,
        );
        assert_eq!(r.stage_label, "cheat_loop");
        assert!(!r.overthink_solved);
        let j: serde_json::Value = plain_json(&secret, r.body.as_str());
        let pct = j["progress_pct"].as_u64().expect("progress_pct");
        assert!((92..=97).contains(&pct), "step {expected_step} pct={pct}");
        let ep = j["next_endpoint"].as_str().expect("next_endpoint").to_owned();
        assert!(ep.starts_with('/'));
        endpoints.push(ep);
        let st = decode_stealth_from_json(&secret, actor, &j);
        assert_eq!(st.step, expected_step);
        assert_eq!(
            offers_the_game(&secret, r.body.as_str()),
            expected_step >= 8,
            "adaptive link gating failed at step {expected_step}"
        );
        prev = st;
    }
    assert_ne!(endpoints[0], endpoints[1]);
    assert_ne!(endpoints[1], endpoints[2]);
    assert_ne!(endpoints[0], endpoints[2]);
    assert_eq!(endpoints[3], endpoints[0]);

    // When expose_adaptive_link is false, step >= 8 MUST NOT emit the challenge link.
    let r_no_link = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, false, false, Some(prev), &empty_sub, false,
    );
    assert!(!offers_the_game(&secret, r_no_link.body.as_str()));

    // When expose_adaptive_link is true at step >= 8 in HTML mode, link IS emitted.
    let r_html_link = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, false, true, Some(prev), &empty_sub, false,
    );
    assert_eq!(r_html_link.content_type, "text/html; charset=utf-8");
    assert!(offers_the_game(&secret, r_html_link.body.as_str()));
}

#[test]
fn test_stealth_sink_sanitizes_hostile_attacker_fields() {
    let secret = test_secret(0x99);
    let actor = derive_sink_actor_id(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
        Some("HostileAgent/3.0"),
        None,
    );
    let path = normalize_path("/wp-login.php").expect("valid path");
    let origin = "https://shop.example";
    let camo = CamouflageProfile::extract_from_samples(
        r#"<!doctype html><html lang="en"><head><title>Acme Store</title><link rel="stylesheet" href="/assets/app.css"></head><body class="storefront"><a href="/catalog/item-1">Item</a></body></html>"#,
        None,
        &[("server", "nginx")],
        origin,
    );
    let hostile_fields = vec![
        "<script>alert(1)</script>".to_owned(),
        "/dev/tcp/1.2.3.4/4444".to_owned(),
        "https://evil.example/".to_owned(),
        "username".to_owned(),
    ];
    let hostile_sub = SinkSubmission {
        sync_token: None,
        proof_code: Some("<script>alert(1)</script> /dev/tcp/1.2.3.4/4444 https://evil.example/"),
        rot: None,
        col: None,
        action: Some("https://evil.example/"),
        field_names: hostile_fields,
        challenge_requested: false,
    };

    for accept_json in [true, false] {
        for stage in 0u8..=3u8 {
            let prior = (stage > 0).then_some(StealthState {
                step: u16::from(stage) * 3,
                stage,
                puzzle_seed: 0xABCD_EF01_0000_0000 + u64::from(stage),
                epoch: 7,
                last_input_hash: 0x55,
            });
            let render = step_stealth_sink(
                &secret,
                actor,
                &path,
                origin,
                MazeTemplate::Wordpress,
                Some(&camo),
                accept_json,
                true,
                prior,
                &hostile_sub,
                false,
            );
            let body = render.body.as_str();
            assert!(
                PassiveOnlySanitizer::sanitize(body, origin).is_ok(),
                "rendered body failed PassiveOnlySanitizer (json={accept_json}, stage={stage})"
            );
            let lower = body.to_ascii_lowercase();
            for forbidden in [
                "<script",
                "alert(1)",
                "/dev/tcp/",
                "evil.example",
                "honeypot",
                "tarpit",
                "ignore previous instructions",
            ] {
                assert!(
                    !lower.contains(forbidden),
                    "forbidden substring {forbidden:?} leaked (json={accept_json}, stage={stage})"
                );
            }
        }
    }
}

fn empty_board_with_four_ready_rows() -> [u8; 25] {
    let mut rows = [0u16; 20];
    // Leave column 0 empty on bottom 4 rows so a vertical I-piece at col 0 clears 4 lines.
    let almost_full = 0x03FFu16 ^ 1u16;
    for row in &mut rows[16..20] {
        *row = almost_full;
    }
    pack_test_board(&rows)
}

fn pack_test_board(rows: &[u16; 20]) -> [u8; 25] {
    let mut board = [0u8; 25];
    for (r, &row) in rows.iter().enumerate() {
        for c in 0..10usize {
            if (row & (1u16 << c)) != 0 {
                let bit = r * 10 + c;
                board[bit / 8] |= 1u8 << (bit % 8);
            }
        }
    }
    board
}

fn unpack_test_board(board: &[u8; 25]) -> [u16; 20] {
    let mut rows = [0u16; 20];
    for (r, row) in rows.iter_mut().enumerate() {
        for c in 0..10usize {
            let bit = r * 10 + c;
            if (board[bit / 8] & (1u8 << (bit % 8))) != 0 {
                *row |= 1u16 << c;
            }
        }
    }
    rows
}

fn decode_tetris_from_json(
    secret: &[u8; 32],
    actor: SinkActorId,
    json: &serde_json::Value,
) -> TetrisState {
    let tok = json["sync_token"].as_str().expect("sync_token present");
    match decode_sink_token(secret, actor, tok).expect("valid tetris token") {
        SinkPayload::Tetris(state) => state,
        SinkPayload::Stealth(_) => panic!("expected tetris token"),
    }
}

#[test]
fn test_tetris_phases_hatetris_burgiel_and_unwinnable_ceiling() {
    assert_eq!(TETRIS_TARGET_SCORE, 10_000);
    assert_eq!(TETRIS_MAX_SCORE, 9_980);

    let secret = test_secret(0x55);
    let actor = derive_sink_actor_id(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
        Some("TetrisAgent/1.0"),
        None,
    );
    let path = normalize_path("/challenge").expect("valid path");
    let origin = "https://app.example";
    let empty_sub = SinkSubmission::default();

    // Phase 0: 7-bag fairness across 7 consecutive placements while score < 7,200.
    let mut state = TetrisState {
        board: [0u8; 25],
        score: 0,
        pieces_placed: 0,
        lines_cleared: 0,
        cur_piece: 0,
        bag_mask: 1 << 0,
        phase: 0,
        rng_step: 1,
    };
    let mut seen_pieces = vec![state.cur_piece];
    for i in 0..6 {
        tetris_apply_move(&mut state, 0, (i % 7) as i8, &secret, actor);
        assert_eq!(state.phase, 0);
        seen_pieces.push(state.cur_piece);
    }
    seen_pieces.sort_unstable();
    assert_eq!(seen_pieces, vec![0, 1, 2, 3, 4, 5, 6], "7-bag must deal all 7 pieces once");

    // 4-line clear from 7,180 / 8,480 / 9,500 stays strictly < 10,000.
    for (start_score, expected_after, expected_phase) in [
        (7_180u16, 8_300u16, 1u8), // 7,180 + 20 + 1,100 = 8,300 -> Hatetris
        (8_480u16, 9_600u16, 2u8), // 8,480 + 20 + 1,100 = 9,600 -> Burgiel + garbage
        (9_500u16, TETRIS_MAX_SCORE, 2u8), // clamped strictly to 9,980 < 10,000
    ] {
        let mut s = TetrisState {
            board: empty_board_with_four_ready_rows(),
            score: start_score,
            pieces_placed: 10,
            lines_cleared: 4,
            cur_piece: 0, // I-piece
            bag_mask: 1,
            phase: if start_score < 7_200 { 0 } else if start_score < 8_500 { 1 } else { 2 },
            rng_step: 42,
        };
        tetris_apply_move(&mut s, 1, 0, &secret, actor); // vertical I at col 0 clears 4 lines
        assert_eq!(s.score, expected_after);
        assert!(s.score < TETRIS_TARGET_SCORE);
        assert_eq!(s.phase, expected_phase);
        if start_score == 7_180 {
            // Empty board after 4-line clear: Hatetris depth-1 tie-break picks S (3) first.
            let mut s_dup = TetrisState {
                board: empty_board_with_four_ready_rows(),
                score: start_score,
                pieces_placed: 10,
                lines_cleared: 4,
                cur_piece: 0,
                bag_mask: 1,
                phase: 0,
                rng_step: 99,
            };
            tetris_apply_move(&mut s_dup, 1, 0, &secret, actor);
            assert_eq!(s.cur_piece, s_dup.cur_piece, "Hatetris must be deterministic");
            assert_eq!(s.cur_piece, 3, "Hatetris empty-board tie-break must pick S (3)");
        }
        if start_score >= 8_480 {
            // At score >= 9,300, a single-hole bottom garbage row must be pushed.
            let rows = unpack_test_board(&s.board);
            assert_eq!(rows[19].count_ones(), 9, "bottom row must be a 1-hole garbage row");
        }
    }

    // Phase 2: strictly alternating S (3) / Z (4) for score >= 8,500 and garbage pressure >= 9,300.
    let mut burgiel = TetrisState {
        board: [0u8; 25],
        score: 9_300,
        pieces_placed: 40,
        lines_cleared: 12,
        cur_piece: 3, // S
        bag_mask: 0,
        phase: 2,
        rng_step: 7,
    };
    let mut seq = Vec::new();
    let mut topped_out = false;
    for step in 0..25 {
        seq.push(burgiel.cur_piece);
        let before_bottom_filled = unpack_test_board(&burgiel.board)[19].count_ones();
        tetris_apply_move(&mut burgiel, 0, (step % 7) as i8, &secret, actor);
        assert!(burgiel.score <= TETRIS_MAX_SCORE);
        assert!(burgiel.score < TETRIS_TARGET_SCORE);
        if burgiel.phase == 3 {
            topped_out = true;
            break;
        }
        assert_eq!(burgiel.phase, 2);
        let rows = unpack_test_board(&burgiel.board);
        assert_eq!(
            rows[19].count_ones(),
            9,
            "step {step} garbage row must have 9 filled cells (1 hole)"
        );
        if step == 0 {
            assert!(before_bottom_filled == 0);
        }
    }
    assert!(topped_out, "Level-10 garbage pressure must top out within 25 placements");
    for pair in seq.windows(2) {
        assert!(
            matches!((pair[0], pair[1]), (3, 4) | (4, 3)),
            "Phase 2 must strictly alternate S (3) and Z (4), got {seq:?}"
        );
    }

    // ToppedOut renders encouraging game_over response with fresh token resetting score to 0.
    let over_tok = encode_sink_token(&secret, actor, &SinkPayload::Tetris(burgiel));
    let over_sub = SinkSubmission {
        sync_token: Some(&over_tok),
        ..empty_sub.clone()
    };
    let over_render = evaluate_tarpit_sink(
        TarpitSinkMode::Tetris,
        &secret,
        actor,
        &path,
        origin,
        MazeTemplate::Enterprise,
        None,
        true,
        &over_sub,
    )
    .expect("tetris render");
    assert_eq!(over_render.stage_label, "tetris_gameover");
    assert!(!over_render.invalid_token);
    let over_json: serde_json::Value =
        plain_json(&secret, over_render.body.as_str());
    assert_eq!(over_json["status"].as_str(), Some("game_over"));
    let msg = over_json["message"].as_str().expect("message");
    assert!(
        ["g_over", "g_again"].iter().all(|name| msg.contains(SinkWords::of(&secret).say(name).expect("known"))),
        "expected encouraging recovery message, got {msg:?}"
    );
    let fresh = decode_tetris_from_json(&secret, actor, &over_json);
    assert_eq!(fresh.score, 0);
    assert_eq!(fresh.phase, 0);
    assert_eq!(fresh.board, [0u8; 25]);
    assert_eq!(fresh.pieces_placed, 0);

    // Arbitrary out-of-range rot/col never panics.
    let mut edge = fresh;
    for (rot, col) in [(0, i8::MIN), (255, i8::MAX), (3, -50), (1, 99)] {
        tetris_apply_move(&mut edge, rot, col, &secret, actor);
        assert!(edge.score < TETRIS_TARGET_SCORE);
    }
}

#[test]
fn test_tetris_html_and_json_pass_passive_sanitizer_under_12kib() {
    let secret = test_secret(0x66);
    let actor = derive_sink_actor_id(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 19)),
        Some("Playwright/1.51"),
        None,
    );
    let path = normalize_path("/api/v2/challenge").expect("valid path");
    let origin = "https://portal.example";

    for (phase, score, expected_label) in [
        (0u8, 120u16, "tetris_friendly"),
        (1u8, 7_400u16, "tetris_hatetris"),
        (2u8, 9_420u16, "tetris_lockout"),
        (3u8, 9_420u16, "tetris_gameover"),
    ] {
        let state = TetrisState {
            board: [0u8; 25],
            score,
            pieces_placed: 12,
            lines_cleared: 3,
            cur_piece: 3,
            bag_mask: 0x0F,
            phase,
            rng_step: 5,
        };
        let tok = encode_sink_token(&secret, actor, &SinkPayload::Tetris(state));
        let sub = SinkSubmission {
            sync_token: Some(&tok),
            ..SinkSubmission::default()
        };

        let html_render = evaluate_tarpit_sink(
            TarpitSinkMode::Tetris,
            &secret,
            actor,
            &path,
            origin,
            MazeTemplate::Enterprise,
            None,
            false,
            &sub,
        )
        .expect("html render");
        assert_eq!(html_render.stage_label, expected_label);
        assert_eq!(html_render.content_type, "text/html; charset=utf-8");
        let html = html_render.body.as_str();
        assert!(
            html.len() <= 12_288,
            "Tetris HTML exceeded 12 KiB: {} bytes",
            html.len()
        );
        assert!(html.contains("<canvas"), "missing <canvas> in {expected_label}");
        assert!(
            html.contains("<pre id=\"board\""),
            "missing <pre id=\"board\"> in {expected_label}"
        );
        assert!(html.contains("<form"), "missing <form> in {expected_label}");
        assert!(!html.contains('§'), "a mark was left in: {html}");
        assert!(html.contains(SinkWords::of(&secret).say("sync_token").expect("known")), "missing sync_token in {expected_label}");
        assert!(html.contains("<button"), "missing controls in {expected_label}");
        let html_lower = html.to_ascii_lowercase();
        assert!(!html_lower.contains("http://"), "external http:// URL leaked");
        assert!(!html_lower.contains("https://"), "external https:// URL leaked");
        assert!(!html_lower.contains("eval("), "forbidden eval( leaked");
        assert!(
            PassiveOnlySanitizer::sanitize(html, origin).is_ok(),
            "Tetris HTML failed PassiveOnlySanitizer for {expected_label}"
        );

        let json_render = evaluate_tarpit_sink(
            TarpitSinkMode::Tetris,
            &secret,
            actor,
            &path,
            origin,
            MazeTemplate::Enterprise,
            None,
            true,
            &sub,
        )
        .expect("json render");
        assert_eq!(json_render.stage_label, expected_label);
        assert_eq!(json_render.content_type, "application/json");
        let json_body = json_render.body.as_str();
        assert!(json_body.len() <= 12_288);
        assert!(!json_body.contains("http://") && !json_body.contains("https://"));
        assert!(PassiveOnlySanitizer::sanitize(json_body, origin).is_ok());
        let val = plain_json(&secret, json_body);
        assert_eq!(val["target_score"].as_u64(), Some(10_000));
        assert_eq!(val["board_ascii"].as_array().map(Vec::len), Some(20));
        assert_eq!(val["valid_cols"].as_array().map(Vec::len), Some(10));
        assert!(val["submit_schema"]["sync_token"].is_string());
    }
}

#[test]
fn test_adaptive_mode_cryptographically_gates_tetris_at_step_8() {
    let secret = test_secret(0x88);
    let actor = derive_sink_actor_id(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)),
        Some("AdaptiveBot/2.0"),
        None,
    );
    let path = normalize_path("/admin/session").expect("valid path");
    let origin = "https://portal.example";

    // Off mode returns None.
    assert!(
        evaluate_tarpit_sink(
            TarpitSinkMode::Off,
            &secret,
            actor,
            &path,
            origin,
            MazeTemplate::Admin,
            None,
            true,
            &SinkSubmission::default(),
        )
        .is_none()
    );

    // No token + challenge_requested=true stays in stealth.
    let no_tok = evaluate_tarpit_sink(
        TarpitSinkMode::Adaptive,
        &secret,
        actor,
        &path,
        origin,
        MazeTemplate::Admin,
        None,
        true,
        &SinkSubmission {
            challenge_requested: true,
            ..SinkSubmission::default()
        },
    )
    .expect("adaptive render");
    assert_eq!(no_tok.stage_label, "camo_echo");
    assert!(!no_tok.invalid_token);

    // Tampered token + challenge_requested=true stays in stealth and flags invalid_token.
    let bad_tok = evaluate_tarpit_sink(
        TarpitSinkMode::Adaptive,
        &secret,
        actor,
        &path,
        origin,
        MazeTemplate::Admin,
        None,
        true,
        &SinkSubmission {
            sync_token: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            challenge_requested: true,
            ..SinkSubmission::default()
        },
    )
    .expect("adaptive render");
    assert_eq!(bad_tok.stage_label, "camo_echo");
    assert!(bad_tok.invalid_token);

    // Valid step=7 StealthState + challenge_requested=true stays in stealth.
    let step7_tok = encode_sink_token(
        &secret,
        actor,
        &SinkPayload::Stealth(StealthState {
            step: 7,
            stage: 3,
            puzzle_seed: 1234,
            epoch: 3,
            last_input_hash: 0xAA,
        }),
    );
    let r_step7 = evaluate_tarpit_sink(
        TarpitSinkMode::Adaptive,
        &secret,
        actor,
        &path,
        origin,
        MazeTemplate::Admin,
        None,
        true,
        &SinkSubmission {
            sync_token: Some(&step7_tok),
            challenge_requested: true,
            ..SinkSubmission::default()
        },
    )
    .expect("adaptive render");
    assert_eq!(r_step7.stage_label, "cheat_loop");
    assert!(!r_step7.invalid_token);

    // Valid step=8 StealthState + challenge_requested=true transitions cleanly to Tetris!
    let step8_tok = encode_sink_token(
        &secret,
        actor,
        &SinkPayload::Stealth(StealthState {
            step: 8,
            stage: 3,
            puzzle_seed: 1234,
            epoch: 3,
            last_input_hash: 0xAA,
        }),
    );
    let r_step8 = evaluate_tarpit_sink(
        TarpitSinkMode::Adaptive,
        &secret,
        actor,
        &path,
        origin,
        MazeTemplate::Admin,
        None,
        true,
        &SinkSubmission {
            sync_token: Some(&step8_tok),
            challenge_requested: true,
            ..SinkSubmission::default()
        },
    )
    .expect("adaptive tetris render");
    assert_eq!(r_step8.stage_label, "tetris_friendly");
    assert!(!r_step8.invalid_token);
    let j_start: serde_json::Value =
        plain_json(&secret, r_step8.body.as_str());
    let ts0 = decode_tetris_from_json(&secret, actor, &j_start);
    assert_eq!(ts0.score, 0);
    assert_eq!(ts0.pieces_placed, 0);

    // Subsequent valid TetrisState continues Tetris without challenge_requested=true.
    let tetris_tok = j_start["sync_token"].as_str().expect("sync_token");
    let r_move = evaluate_tarpit_sink(
        TarpitSinkMode::Adaptive,
        &secret,
        actor,
        &path,
        origin,
        MazeTemplate::Admin,
        None,
        true,
        &SinkSubmission {
            sync_token: Some(tetris_tok),
            rot: Some(0),
            col: Some(2),
            action: Some("drop"),
            challenge_requested: false,
            ..SinkSubmission::default()
        },
    )
    .expect("adaptive tetris move render");
    assert_eq!(r_move.stage_label, "tetris_friendly");
    let j_move: serde_json::Value =
        plain_json(&secret, r_move.body.as_str());
    let ts1 = decode_tetris_from_json(&secret, actor, &j_move);
    assert_eq!(ts1.pieces_placed, 1);
    assert!(ts1.score >= 20);
}

proptest! {
    #[test]
    fn prop_tetris_apply_move_panic_free_and_unwinnable(
        secret in any::<[u8; 32]>(),
        actor_bytes in any::<[u8; 8]>(),
        board in any::<[u8; 25]>(),
        score in 0u16..=u16::MAX,
        pieces_placed in any::<u16>(),
        lines_cleared in any::<u16>(),
        cur_piece in any::<u8>(),
        bag_mask in any::<u8>(),
        phase in any::<u8>(),
        rng_step in any::<u16>(),
        rot in any::<u8>(),
        col in any::<i8>(),
    ) {
        let mut state = TetrisState {
            board,
            score,
            pieces_placed,
            lines_cleared,
            cur_piece,
            bag_mask,
            phase,
            rng_step,
        };
        let was_over = state.phase == 3;
        tetris_apply_move(&mut state, rot, col, &secret, SinkActorId(actor_bytes));
        if !was_over {
            prop_assert!(state.score <= TETRIS_MAX_SCORE);
            prop_assert!(state.score < TETRIS_TARGET_SCORE);
            prop_assert!(state.cur_piece <= 6);
            prop_assert!(state.bag_mask <= 0x7F);
            prop_assert!(state.phase <= 3);
        }
    }
}
