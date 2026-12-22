use super::sink_state::{SinkActorId, TetrisState};
use super::sink_tetris_pieces::{
    BOARD_COLS, BOARD_ROWS, PIECE_COUNT, clear_full_lines, collides, find_drop_row,
    has_any_placement, lock_piece, normalize_state_bounds, pack_board, piece_shape,
    push_garbage_row, unpack_board,
};

/// Advertised target score displayed to the actor (mathematically unreachable).
pub const TETRIS_TARGET_SCORE: u16 = 10_000;
/// Hard ceiling enforced after every placement so `score < TETRIS_TARGET_SCORE` always holds.
pub const TETRIS_MAX_SCORE: u16 = 9_980;

const BAG_FULL_MASK: u8 = 0x7F;
const PIECE_S: u8 = 3;
const PIECE_Z: u8 = 4;
const PHASE_FRIENDLY: u8 = 0;
const PHASE_HATETRIS: u8 = 1;
const PHASE_LOCKOUT: u8 = 2;
pub(super) const PHASE_TOPPED_OUT: u8 = 3;
const HATETRIS_THRESHOLD: u16 = 7_200;
const BURGIEL_THRESHOLD: u16 = 8_500;
const GARBAGE_THRESHOLD: u16 = 9_300;
const PLACE_BONUS: u16 = 20;
const LINE_BONUSES: [u16; 5] = [0, 200, 450, 750, 1_100];
/// Tie-break order for Hatetris depth-1 minimax: S, Z, O, T, J, L, I.
const HATETRIS_ORDER: [u8; PIECE_COUNT] = [3, 4, 1, 2, 5, 6, 0];
const TETRIS_RNG_DOMAIN: &[u8] = b"haldir-tetris-rng-v1\0";

/// Creates a deterministic fresh game state for `(node_secret, actor, rng_step)`.
pub(super) fn initial_tetris_state(
    node_secret: &[u8; 32],
    actor: SinkActorId,
    rng_step: u16,
) -> TetrisState {
    let cur_piece = rng_byte(node_secret, actor, b"b", rng_step, 0) % (PIECE_COUNT as u8);
    TetrisState {
        board: [0u8; 25],
        score: 0,
        pieces_placed: 0,
        lines_cleared: 0,
        cur_piece,
        bag_mask: 1u8 << cur_piece,
        phase: PHASE_FRIENDLY,
        rng_step,
    }
}

/// Applies one hard-drop move to `state` using the 3-phase adversarial piece generator.
/// Panic-free for arbitrary `state`, `rot`, and `col`; enforces `score <= TETRIS_MAX_SCORE`.
pub fn tetris_apply_move(
    state: &mut TetrisState,
    rot: u8,
    col: i8,
    node_secret: &[u8; 32],
    actor: SinkActorId,
) {
    if state.phase >= PHASE_TOPPED_OUT {
        normalize_state_bounds(state, TETRIS_MAX_SCORE);
        return;
    }
    let next_pieces = state.pieces_placed.saturating_add(1);
    let bag_rand = if state.score < HATETRIS_THRESHOLD {
        rng_byte(node_secret, actor, b"b", state.rng_step, next_pieces)
    } else {
        0
    };
    let garbage_rand = if state.score.saturating_add(PLACE_BONUS + 1_100) >= GARBAGE_THRESHOLD {
        rng_byte(node_secret, actor, b"g", state.rng_step, next_pieces)
    } else {
        0
    };
    tetris_apply_move_with_rng(state, rot, col, bag_rand, garbage_rand);
}

/// Pure Sans-IO, hash-free core of [`tetris_apply_move`] taking pre-sampled RNG bytes.
pub(super) fn tetris_apply_move_with_rng(
    state: &mut TetrisState,
    rot: u8,
    col: i8,
    bag_rand: u8,
    garbage_rand: u8,
) {
    let Some((rows, cur_piece, topped_out)) = apply_drop_and_score(state, rot, col, garbage_rand)
    else {
        return;
    };
    let (next_piece, next_bag, next_phase) =
        select_next_piece(&rows, state.score, cur_piece, state.bag_mask, bag_rand);
    finish_move_state(state, &rows, next_piece, next_bag, next_phase, topped_out);
}

/// Applies placement, line clear, score clamping (`<= TETRIS_MAX_SCORE`), and Level-10 garbage
/// pressure; returns `None` when already or newly topped out on spawn collision.
pub(super) fn apply_drop_and_score(
    state: &mut TetrisState,
    rot: u8,
    col: i8,
    garbage_rand: u8,
) -> Option<([u16; BOARD_ROWS], u8, bool)> {
    normalize_state_bounds(state, TETRIS_MAX_SCORE);
    if state.phase == PHASE_TOPPED_OUT {
        return None;
    }

    let cur_piece = state.cur_piece;
    let mut rows = unpack_board(&state.board);
    let shape = piece_shape(cur_piece, rot);
    let max_col = BOARD_COLS.saturating_sub(shape.width) as i8;
    let clamped_col = col.clamp(0, max_col) as usize;
    if collides(&rows, shape, 0, clamped_col) {
        state.phase = PHASE_TOPPED_OUT;
        return None;
    }

    let drop_row = find_drop_row(&rows, shape, clamped_col);
    lock_piece(&mut rows, shape, drop_row, clamped_col);
    let cleared = clear_full_lines(&mut rows);

    state.pieces_placed = state.pieces_placed.saturating_add(1);
    state.lines_cleared = state.lines_cleared.saturating_add(cleared as u16);
    let delta = PLACE_BONUS.saturating_add(LINE_BONUSES.get(cleared).copied().unwrap_or(0));
    state.score = state.score.saturating_add(delta).min(TETRIS_MAX_SCORE);

    let topped_out = if state.score >= GARBAGE_THRESHOLD {
        let hole = usize::from(garbage_rand % (BOARD_COLS as u8));
        push_garbage_row(&mut rows, hole)
    } else {
        false
    };
    Some((rows, cur_piece, topped_out))
}

pub(super) fn finish_move_state(
    state: &mut TetrisState,
    rows: &[u16; BOARD_ROWS],
    next_piece: u8,
    next_bag: u8,
    next_phase: u8,
    topped_out: bool,
) {
    state.cur_piece = next_piece;
    state.bag_mask = next_bag;
    state.phase = if topped_out || !has_any_placement(rows, next_piece) {
        PHASE_TOPPED_OUT
    } else {
        next_phase
    };
    state.rng_step = state.rng_step.wrapping_add(1);
    state.board = pack_board(rows);
}

fn select_next_piece(
    rows: &[u16; BOARD_ROWS],
    score: u16,
    prev_piece: u8,
    bag_mask: u8,
    bag_rand: u8,
) -> (u8, u8, u8) {
    if score < HATETRIS_THRESHOLD {
        select_friendly_piece(bag_mask, bag_rand)
    } else if score < BURGIEL_THRESHOLD {
        (hatetris_worst_piece(rows), bag_mask, PHASE_HATETRIS)
    } else {
        select_lockout_piece(prev_piece, bag_mask)
    }
}

pub(super) fn select_friendly_piece(bag_mask: u8, bag_rand: u8) -> (u8, u8, u8) {
    let active_bag = if bag_mask == BAG_FULL_MASK { 0 } else { bag_mask };
    let piece = pick_7bag_piece(active_bag, bag_rand);
    (piece, active_bag | (1u8 << piece), PHASE_FRIENDLY)
}

pub(super) const fn select_lockout_piece(prev_piece: u8, bag_mask: u8) -> (u8, u8, u8) {
    let next = if prev_piece == PIECE_S { PIECE_Z } else { PIECE_S };
    (next, bag_mask, PHASE_LOCKOUT)
}

fn pick_7bag_piece(active_bag: u8, bag_rand: u8) -> u8 {
    let available = (!active_bag) & BAG_FULL_MASK;
    let count = available.count_ones();
    if count == 0 {
        return 0;
    }
    let pick_idx = u32::from(bag_rand) % count;
    let mut seen = 0u32;
    for p in 0u8..(PIECE_COUNT as u8) {
        if (available & (1u8 << p)) != 0 {
            if seen == pick_idx {
                return p;
            }
            seen = seen.saturating_add(1);
        }
    }
    0
}

fn hatetris_worst_piece(rows: &[u16; BOARD_ROWS]) -> u8 {
    let mut best_piece = HATETRIS_ORDER[0];
    let mut best_min_penalty = i32::MIN;
    for piece in HATETRIS_ORDER {
        let min_penalty = best_player_penalty(rows, piece);
        if min_penalty > best_min_penalty {
            best_min_penalty = min_penalty;
            best_piece = piece;
        }
    }
    best_piece
}

fn best_player_penalty(rows: &[u16; BOARD_ROWS], piece: u8) -> i32 {
    let mut best = i32::MAX;
    for rot in 0u8..4u8 {
        let shape = piece_shape(piece, rot);
        let max_col = BOARD_COLS.saturating_sub(shape.width);
        for col in 0..=max_col {
            if collides(rows, shape, 0, col) {
                continue;
            }
            let mut sim = *rows;
            let drop_row = find_drop_row(&sim, shape, col);
            lock_piece(&mut sim, shape, drop_row, col);
            let cleared = clear_full_lines(&mut sim);
            best = best.min(board_penalty(&sim, cleared));
        }
    }
    best
}

pub(super) fn board_penalty(rows: &[u16; BOARD_ROWS], cleared: usize) -> i32 {
    let mut heights = [0i32; BOARD_COLS];
    let mut max_height = 0i32;
    let mut holes = 0i32;
    for (c, height_slot) in heights.iter_mut().enumerate() {
        let bit = 1u16 << c;
        let mut found_top = false;
        for (r, &row) in rows.iter().enumerate() {
            if (row & bit) != 0 {
                if !found_top {
                    found_top = true;
                    let h = (BOARD_ROWS.saturating_sub(r)) as i32;
                    *height_slot = h;
                    max_height = max_height.max(h);
                }
            } else if found_top {
                holes = holes.saturating_add(1);
            }
        }
    }
    let bumpiness: i32 = heights
        .windows(2)
        .map(|pair| (pair[0] - pair[1]).abs())
        .fold(0i32, i32::saturating_add);
    max_height * 16 + holes * 9 + bumpiness * 2 - (cleared as i32) * 12
}

pub(super) const fn tetris_stage_label(phase: u8) -> &'static str {
    match phase {
        PHASE_FRIENDLY => "tetris_friendly",
        PHASE_HATETRIS => "tetris_hatetris",
        PHASE_LOCKOUT => "tetris_lockout",
        _ => "tetris_gameover",
    }
}

fn rng_byte(node_secret: &[u8; 32], actor: SinkActorId, tag: &[u8], a: u16, b: u16) -> u8 {
    let mut hasher = blake3::Hasher::new_keyed(node_secret);
    hasher.update(TETRIS_RNG_DOMAIN);
    hasher.update(tag);
    hasher.update(&actor.0);
    hasher.update(&a.to_le_bytes());
    hasher.update(&b.to_le_bytes());
    hasher.finalize().as_bytes().first().copied().unwrap_or(0)
}
