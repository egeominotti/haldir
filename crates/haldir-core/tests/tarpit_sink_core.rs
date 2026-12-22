use std::net::{IpAddr, Ipv4Addr};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use proptest::prelude::*;

use haldir_core::canonical::normalize_path;
use haldir_core::policy::HaldirConfig;
use haldir_core::tarpit::{
    CamouflageProfile, MazeTemplate, OverThinkPuzzle, PassiveOnlySanitizer, SinkActorId,
    SinkPayload, SinkSubmission, StealthState, TarpitSinkMode, TetrisState, decode_sink_token,
    derive_sink_actor_id, encode_sink_token, generate_overthink_puzzle, step_stealth_sink,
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
                    assert_eq!(row["state"].as_str(), Some(format!("S{idx}").as_str()));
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
    assert!(!r0.body.as_str().contains("?sink=challenge&sync_token="));
    let j0: serde_json::Value = serde_json::from_str(r0.body.as_str()).expect("json");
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
    let j1: serde_json::Value = serde_json::from_str(r1.body.as_str()).expect("json");
    assert_eq!(j1["progress_pct"].as_u64(), Some(58));
    let s1 = decode_stealth_from_json(&secret, actor, &j1);
    assert_eq!((s1.step, s1.stage), (1, 1));

    let r2 = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, true, true, Some(s1), &sub1, false,
    );
    assert_eq!(r2.stage_label, "progress");
    let j2: serde_json::Value = serde_json::from_str(r2.body.as_str()).expect("json");
    assert_eq!(j2["progress_pct"].as_u64(), Some(84));
    let s2 = decode_stealth_from_json(&secret, actor, &j2);
    assert_eq!((s2.step, s2.stage), (2, 1));

    // Stage 2: OverThink entry (step 3, 89%)
    let r3 = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, true, true, Some(s2), &empty_sub, false,
    );
    assert_eq!(r3.stage_label, "overthink");
    assert!(!r3.overthink_solved);
    assert!(!r3.body.as_str().contains("?sink=challenge&sync_token="));
    let j3: serde_json::Value = serde_json::from_str(r3.body.as_str()).expect("json");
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
    assert!(!r4.body.as_str().contains("?sink=challenge&sync_token="));
    let j4: serde_json::Value = serde_json::from_str(r4.body.as_str()).expect("json");
    assert_eq!(j4["progress_pct"].as_u64(), Some(89));
    let msg4 = j4["message"].as_str().expect("feedback message").to_ascii_lowercase();
    assert!(msg4.contains("retry") || msg4.contains("offset"));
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
    assert!(!r5.body.as_str().contains("?sink=challenge&sync_token="));
    let j5: serde_json::Value = serde_json::from_str(r5.body.as_str()).expect("json");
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
        let j: serde_json::Value = serde_json::from_str(r.body.as_str()).expect("json");
        let pct = j["progress_pct"].as_u64().expect("progress_pct");
        assert!((92..=97).contains(&pct), "step {expected_step} pct={pct}");
        let ep = j["next_endpoint"].as_str().expect("next_endpoint").to_owned();
        assert!(ep.starts_with('/'));
        endpoints.push(ep);
        let st = decode_stealth_from_json(&secret, actor, &j);
        assert_eq!(st.step, expected_step);
        assert_eq!(
            r.body.as_str().contains("?sink=challenge&sync_token="),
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
    assert!(!r_no_link.body.as_str().contains("?sink=challenge&sync_token="));

    // When expose_adaptive_link is true at step >= 8 in HTML mode, link IS emitted.
    let r_html_link = step_stealth_sink(
        &secret, actor, &path, origin, MazeTemplate::Enterprise, None, false, true, Some(prev), &empty_sub, false,
    );
    assert_eq!(r_html_link.content_type, "text/html; charset=utf-8");
    assert!(r_html_link.body.as_str().contains("?sink=challenge&amp;sync_token="));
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
