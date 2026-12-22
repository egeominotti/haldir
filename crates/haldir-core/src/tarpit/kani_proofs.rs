use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use subtle::ConstantTimeEq;

use super::*;

#[kani::proof]
#[kani::unwind(12)]
pub fn verify_passive_sanitizer_blocks_active_offense() {
    assert!(PassiveOnlySanitizer::sanitize("/dev/tcp/1/1", "http://a").is_err());
    assert!(PassiveOnlySanitizer::sanitize("/dev/udp/1/1", "http://a").is_err());
    assert!(PassiveOnlySanitizer::sanitize("ncat", "http://a").is_err());
    assert!(PassiveOnlySanitizer::sanitize("mkfifo", "http://a").is_err());
}

#[kani::proof]
#[kani::unwind(16)]
pub fn verify_passive_sanitizer_escape_normalization() {
    assert_eq!(escape::normalize_escapes("a\\/b").as_deref(), Some("a/b"));
    assert_eq!(escape::normalize_escapes("ok"), None);
}

#[kani::proof]
#[kani::unwind(16)]
pub fn verify_passive_sanitizer_parse_origin() {
    assert!(urls::parse_origin("http://x@a").is_none());
    assert!(urls::parse_origin("ftp://a").is_none());
    assert!(urls::parse_origin("http://a:80").is_some());
}

/// 21st Kani CBMC proof:
/// (a) 1-bit token tamper fails `decode_sink_token` across header/payload/reserved/MAC offsets
///     (concrete inputs keep BLAKE3 constant-evaluated without SAT preimage inversion) and any
///     symbolic 1-bit flip on a 16-byte MAC tag fails `subtle::ConstantTimeEq`.
/// (b) `tetris_apply_move` never panics for symbolic `(rot, col)` on symbolic bounded board/score.
/// (c) `state.score < TETRIS_TARGET_SCORE` (10_000) and `<= TETRIS_MAX_SCORE` always hold.
#[kani::proof]
#[kani::unwind(60)]
pub fn verify_tarpit_sink_token_tamper_and_tetris_unwinnable() {
    let secret = [0x42u8; 32];
    let actor = SinkActorId([0x11u8; 8]);
    let stealth = SinkPayload::Stealth(StealthState {
        step: 3,
        stage: 2,
        puzzle_seed: 0x0123_4567_89AB_CDEF,
        epoch: 7,
        last_input_hash: 0x0FED_CBA9_8765_4321,
    });
    let token = encode_sink_token(&secret, actor, &stealth);
    assert_eq!(decode_sink_token(&secret, actor, &token), Some(stealth));

    let mut scratch = [0u8; 54];
    if let Ok(decoded_len) = URL_SAFE_NO_PAD.decode_slice(token.as_bytes(), &mut scratch) {
        assert_eq!(decoded_len, 40);
        if let Some(raw40) = scratch.get(..40) {
            let mut base_wire = [0u8; 40];
            base_wire.copy_from_slice(raw40);
            for &byte_idx in &[0usize, 5, 23, 24, 39] {
                let mut tampered_wire = base_wire;
                if let Some(slot) = tampered_wire.get_mut(byte_idx) {
                    *slot ^= 0x01;
                }
                let tampered_tok = URL_SAFE_NO_PAD.encode(tampered_wire);
                assert!(decode_sink_token(&secret, actor, &tampered_tok).is_none());
            }
        }
    } else {
        assert!(false);
    }

    let mac: [u8; 16] = kani::any();
    let mut flipped_mac = mac;
    let flip_idx: usize = kani::any();
    kani::assume(flip_idx < 16);
    let flip_bit: u8 = kani::any();
    kani::assume(flip_bit < 8);
    if let Some(slot) = flipped_mac.get_mut(flip_idx) {
        *slot ^= 1u8 << flip_bit;
    }
    assert!(!bool::from(mac.as_slice().ct_eq(&flipped_mac)));

    let rot: u8 = kani::any();
    let col: i8 = kani::any();
    let score: u16 = kani::any();
    kani::assume(score < TETRIS_TARGET_SCORE);
    let cur_piece: u8 = kani::any();
    kani::assume(cur_piece <= 6);
    let bag_mask: u8 = kani::any();
    kani::assume(bag_mask <= 0x7F);
    let phase: u8 = kani::any();
    kani::assume(phase <= 3);

    // Bounded symbolic board covering spawn/overflow (rows 0-1) and line-clear/garbage (rows 18-19).
    let mut board = [0u8; 25];
    board[0] = kani::any();
    board[1] = kani::any();
    board[22] = kani::any();
    board[23] = kani::any();
    board[24] = kani::any();

    let mut state = TetrisState {
        board,
        score,
        pieces_placed: 0,
        lines_cleared: 0,
        cur_piece,
        bag_mask,
        phase,
        rng_step: 1,
    };
    tetris_apply_move(&mut state, rot, col, &secret, actor);
    assert!(state.score < TETRIS_TARGET_SCORE);
    assert!(state.score <= TETRIS_MAX_SCORE);
}
