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

/// 21st Kani CBMC proof (pure non-`blake3`, non-`base64` path so CBMC never hits x86_64
/// CPUID or `extern "C"` assembly on `ubuntu-latest`):
/// (a) Stealth (40 B) and Tetris (52 B) wire roundtrip, out-of-range domain rejection, and
///     symbolic 1-bit flip rejection across every MAC bit (`subtle::ConstantTimeEq`) and payload
///     mutation/rejection across every payload byte.
/// (b) `tetris_apply_move_with_rng` never panics for symbolic `(rot, col, bag_rand, garbage_rand)`
///     on a bounded symbolic board for Phase 0/2/Garbage/ToppedOut, and on a fully concrete
///     pre- and post-move board (`rot = 0, col = 3, bag_rand = 0, garbage_rand = 0`) for Phase 1
///     (`hatetris_worst_piece`) so CBMC constant-folds Phase 1 with zero symbolic muxes.
/// (c) `state.score < TETRIS_TARGET_SCORE` (10_000) and `<= TETRIS_MAX_SCORE` (9_980) always hold.
#[kani::proof]
#[kani::unwind(28)]
pub fn verify_tarpit_sink_token_tamper_and_tetris_unwinnable() {
    let mac: [u8; 16] = kani::any();
    let bit: u8 = kani::any();
    kani::assume(bit < 8);

    // (a.1) Stealth 40-byte wire roundtrip & symbolic 1-bit tamper across all 320 bits.
    let stealth = StealthState {
        step: 3,
        stage: 2,
        puzzle_seed: 0x0123_4567_89AB_CDEF,
        epoch: 7,
        last_input_hash: 0x0FED_CBA9_8765_4321,
    };
    let s_wire = sink_state::pack_stealth_wire(&stealth, mac);
    assert_eq!(
        sink_state::unpack_stealth_wire_checked(&s_wire, &mac),
        Some(SinkPayload::Stealth(stealth))
    );
    let mut s_tampered = s_wire;
    let s_pos: usize = kani::any();
    kani::assume(s_pos < s_wire.len());
    if let Some(slot) = s_tampered.get_mut(s_pos) {
        *slot ^= 1u8 << bit;
    }
    let s_decoded = sink_state::unpack_stealth_wire_checked(&s_tampered, &mac);
    if s_pos >= 24 {
        assert!(s_decoded.is_none());
    } else if let Some(payload) = s_decoded {
        assert!(payload != SinkPayload::Stealth(stealth));
    }

    // (a.2) Tetris 52-byte wire roundtrip & symbolic 1-bit tamper across all 416 bits.
    let tetris = TetrisState {
        board: [0x05; 25],
        score: 8_640,
        pieces_placed: 47,
        lines_cleared: 14,
        cur_piece: 3,
        bag_mask: 0b010_1101,
        phase: 2,
        rng_step: 129,
    };
    let t_wire = sink_state::pack_tetris_wire(&tetris, mac);
    assert_eq!(
        sink_state::unpack_tetris_wire_checked(&t_wire, &mac),
        Some(SinkPayload::Tetris(tetris))
    );
    let mut t_tampered = t_wire;
    let t_pos: usize = kani::any();
    kani::assume(t_pos < t_wire.len());
    if let Some(slot) = t_tampered.get_mut(t_pos) {
        *slot ^= 1u8 << bit;
    }
    let t_decoded = sink_state::unpack_tetris_wire_checked(&t_tampered, &mac);
    if t_pos >= 36 {
        assert!(t_decoded.is_none());
    } else if let Some(payload) = t_decoded {
        assert!(payload != SinkPayload::Tetris(tetris));
    }

    // (a.3) Out-of-range domain values are rejected even with a matching MAC.
    let bad_stage = StealthState { stage: 4, ..stealth };
    assert!(sink_state::unpack_stealth_wire_checked(&sink_state::pack_stealth_wire(&bad_stage, mac), &mac).is_none());
    let bad_score = TetrisState { score: TETRIS_TARGET_SCORE, ..tetris };
    assert!(sink_state::unpack_tetris_wire_checked(&sink_state::pack_tetris_wire(&bad_score, mac), &mac).is_none());
    let bad_piece = TetrisState { cur_piece: 7, ..tetris };
    assert!(sink_state::unpack_tetris_wire_checked(&sink_state::pack_tetris_wire(&bad_piece, mac), &mac).is_none());
    let bad_bag = TetrisState { bag_mask: 0x80, ..tetris };
    assert!(sink_state::unpack_tetris_wire_checked(&sink_state::pack_tetris_wire(&bad_bag, mac), &mac).is_none());

    // (b.1) Unrestricted symbolic score (0..=65_535), (rot, col, cur_piece, bag_mask, phase,
    // bag_rand, garbage_rand), and bounded symbolic board bytes on `apply_drop_and_score` +
    // `select_friendly_piece` / `select_lockout_piece` + `finish_move_state` (keeps
    // `hatetris_worst_piece` out of the symbolic CFG so CBMC goto-symex never unrolls 240
    // placements over symbolic board bits).
    let rot: u8 = kani::any();
    let col: i8 = kani::any();
    let bag_rand: u8 = kani::any();
    let garbage_rand: u8 = kani::any();
    let score: u16 = kani::any();
    let cur_piece: u8 = kani::any();
    let bag_mask: u8 = kani::any();
    let phase: u8 = kani::any();

    let mut board = [0u8; 25];
    board[0] = kani::any();
    board[1] = kani::any();
    board[22] = kani::any();
    board[23] = kani::any();
    board[24] = kani::any();

    let mut state = TetrisState {
        board, score, pieces_placed: 0, lines_cleared: 0, cur_piece, bag_mask, phase, rng_step: 1,
    };
    if let Some((rows, placed_piece, topped_out)) =
        sink_tetris::apply_drop_and_score(&mut state, rot, col, garbage_rand)
    {
        let (next_piece, next_bag, next_phase) = if state.score < 7_200 {
            sink_tetris::select_friendly_piece(state.bag_mask, bag_rand)
        } else {
            sink_tetris::select_lockout_piece(placed_piece, state.bag_mask)
        };
        sink_tetris::finish_move_state(&mut state, &rows, next_piece, next_bag, next_phase, topped_out);
    }
    assert!(state.score < TETRIS_TARGET_SCORE);
    assert!(state.score <= TETRIS_MAX_SCORE);

    // (b.2) Phase 1 (hatetris_worst_piece) isolated on a fully concrete pre- and post-move board
    // (concrete rot/col/rng) so CBMC constant-folds all 240 placements with zero symbolic muxes.
    let mut h_board = [0u8; 25];
    h_board[23] = 0x55;
    h_board[24] = 0x3F;
    let mut h_state = TetrisState {
        board: h_board, score: 7_500, pieces_placed: 20, lines_cleared: 5,
        cur_piece: 0, bag_mask: 0x01, phase: 1, rng_step: 21,
    };
    sink_tetris::tetris_apply_move_with_rng(&mut h_state, 0, 3, 0, 0);
    assert!(h_state.cur_piece < 7);
    assert!(h_state.score < TETRIS_TARGET_SCORE);
    assert!(h_state.score <= TETRIS_MAX_SCORE);
}
