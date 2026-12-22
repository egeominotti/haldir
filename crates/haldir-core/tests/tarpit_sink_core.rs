use std::net::{IpAddr, Ipv4Addr};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use proptest::prelude::*;

use haldir_core::policy::HaldirConfig;
use haldir_core::tarpit::{
    SinkActorId, SinkPayload, StealthState, TarpitSinkMode, TetrisState, decode_sink_token,
    derive_sink_actor_id, encode_sink_token,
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
