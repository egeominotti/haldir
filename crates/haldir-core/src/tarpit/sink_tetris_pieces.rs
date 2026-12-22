use super::sink_state::TetrisState;

pub(super) const BOARD_COLS: usize = 10;
pub(super) const BOARD_ROWS: usize = 20;
pub(super) const FULL_ROW_MASK: u16 = (1u16 << BOARD_COLS) - 1;
pub(super) const PIECE_COUNT: usize = 7;
const PIECE_NAMES: [&str; PIECE_COUNT] = ["I", "O", "T", "S", "Z", "J", "L"];

#[derive(Clone, Copy)]
pub(super) struct Shape {
    masks: [u16; 4],
    pub(super) width: usize,
    height: usize,
}

const fn shape(m0: u16, m1: u16, m2: u16, m3: u16, width: usize, height: usize) -> Shape {
    Shape { masks: [m0, m1, m2, m3], width, height }
}

// Piece indices: 0=I, 1=O, 2=T, 3=S, 4=Z, 5=J, 6=L. Bit 0 is column 0 (leftmost).
const PIECES: [[Shape; 4]; PIECE_COUNT] = [
    [
        shape(0b1111, 0, 0, 0, 4, 1),
        shape(0b1, 0b1, 0b1, 0b1, 1, 4),
        shape(0b1111, 0, 0, 0, 4, 1),
        shape(0b1, 0b1, 0b1, 0b1, 1, 4),
    ],
    [
        shape(0b11, 0b11, 0, 0, 2, 2),
        shape(0b11, 0b11, 0, 0, 2, 2),
        shape(0b11, 0b11, 0, 0, 2, 2),
        shape(0b11, 0b11, 0, 0, 2, 2),
    ],
    [
        shape(0b010, 0b111, 0, 0, 3, 2),
        shape(0b01, 0b11, 0b01, 0, 2, 3),
        shape(0b111, 0b010, 0, 0, 3, 2),
        shape(0b10, 0b11, 0b10, 0, 2, 3),
    ],
    [
        shape(0b110, 0b011, 0, 0, 3, 2),
        shape(0b01, 0b11, 0b10, 0, 2, 3),
        shape(0b110, 0b011, 0, 0, 3, 2),
        shape(0b01, 0b11, 0b10, 0, 2, 3),
    ],
    [
        shape(0b011, 0b110, 0, 0, 3, 2),
        shape(0b10, 0b11, 0b01, 0, 2, 3),
        shape(0b011, 0b110, 0, 0, 3, 2),
        shape(0b10, 0b11, 0b01, 0, 2, 3),
    ],
    [
        shape(0b001, 0b111, 0, 0, 3, 2),
        shape(0b11, 0b01, 0b01, 0, 2, 3),
        shape(0b111, 0b100, 0, 0, 3, 2),
        shape(0b10, 0b10, 0b11, 0, 2, 3),
    ],
    [
        shape(0b100, 0b111, 0, 0, 3, 2),
        shape(0b01, 0b01, 0b11, 0, 2, 3),
        shape(0b111, 0b001, 0, 0, 3, 2),
        shape(0b11, 0b10, 0b10, 0, 2, 3),
    ],
];

pub(super) fn piece_shape(piece: u8, rot: u8) -> Shape {
    let rots = PIECES.get(usize::from(piece) % PIECE_COUNT).unwrap_or(&PIECES[0]);
    rots.get(usize::from(rot & 3)).copied().unwrap_or(rots[0])
}

pub(super) fn collides(rows: &[u16; BOARD_ROWS], shape: Shape, row: usize, col: usize) -> bool {
    if row.saturating_add(shape.height) > BOARD_ROWS || col.saturating_add(shape.width) > BOARD_COLS {
        return true;
    }
    for dy in 0..4 {
        if dy >= shape.height {
            break;
        }
        let mask = shape.masks[dy] << col;
        if rows.get(row.saturating_add(dy)).copied().unwrap_or(FULL_ROW_MASK) & mask != 0 {
            return true;
        }
    }
    false
}

pub(super) fn find_drop_row(rows: &[u16; BOARD_ROWS], shape: Shape, col: usize) -> usize {
    let mut r = 0usize;
    for _ in 0..BOARD_ROWS {
        if collides(rows, shape, r.saturating_add(1), col) {
            break;
        }
        r = r.saturating_add(1);
    }
    r
}

pub(super) fn lock_piece(rows: &mut [u16; BOARD_ROWS], shape: Shape, row: usize, col: usize) {
    for dy in 0..4 {
        if dy >= shape.height {
            break;
        }
        let mask = shape.masks[dy] << col;
        if let Some(cell_row) = rows.get_mut(row.saturating_add(dy)) {
            *cell_row |= mask;
        }
    }
}

pub(super) fn clear_full_lines(rows: &mut [u16; BOARD_ROWS]) -> usize {
    let mut write = BOARD_ROWS;
    let mut cleared = 0usize;
    for read in (0..BOARD_ROWS).rev() {
        let val = rows.get(read).copied().unwrap_or(0);
        if val == FULL_ROW_MASK {
            cleared = cleared.saturating_add(1);
        } else {
            write = write.saturating_sub(1);
            if let Some(dst) = rows.get_mut(write) {
                *dst = val;
            }
        }
    }
    for r in 0..BOARD_ROWS {
        if r < write && let Some(dst) = rows.get_mut(r) {
            *dst = 0;
        }
    }
    cleared
}

pub(super) fn push_garbage_row(rows: &mut [u16; BOARD_ROWS], hole_col: usize) -> bool {
    let overflow = rows.first().copied().unwrap_or(0) != 0;
    for r in 0..(BOARD_ROWS - 1) {
        let below = rows.get(r + 1).copied().unwrap_or(0);
        if let Some(dst) = rows.get_mut(r) {
            *dst = below;
        }
    }
    if let Some(bottom) = rows.get_mut(BOARD_ROWS - 1) {
        *bottom = FULL_ROW_MASK ^ (1u16 << (hole_col % BOARD_COLS));
    }
    overflow
}

pub(super) fn has_any_placement(rows: &[u16; BOARD_ROWS], piece: u8) -> bool {
    for rot in 0u8..4u8 {
        let shape = piece_shape(piece, rot);
        let max_col = BOARD_COLS.saturating_sub(shape.width);
        for col in 0..BOARD_COLS {
            if col > max_col {
                break;
            }
            if !collides(rows, shape, 0, col) {
                return true;
            }
        }
    }
    false
}

pub(super) fn unpack_board(board: &[u8; 25]) -> [u16; BOARD_ROWS] {
    let mut rows = [0u16; BOARD_ROWS];
    for (r, row) in rows.iter_mut().enumerate() {
        for c in 0..BOARD_COLS {
            let bit = r * BOARD_COLS + c;
            if board.get(bit / 8).copied().unwrap_or(0) & (1u8 << (bit % 8)) != 0 {
                *row |= 1u16 << c;
            }
        }
    }
    rows
}

pub(super) fn pack_board(rows: &[u16; BOARD_ROWS]) -> [u8; 25] {
    let mut board = [0u8; 25];
    for (r, &row) in rows.iter().enumerate() {
        for c in 0..BOARD_COLS {
            if (row & (1u16 << c)) != 0 {
                let bit = r * BOARD_COLS + c;
                if let Some(slot) = board.get_mut(bit / 8) {
                    *slot |= 1u8 << (bit % 8);
                }
            }
        }
    }
    board
}

pub(super) fn board_ascii_rows(board: &[u8; 25]) -> Vec<String> {
    let rows = unpack_board(board);
    let mut out = Vec::with_capacity(BOARD_ROWS);
    for row in rows {
        let mut line = String::with_capacity(BOARD_COLS);
        for c in 0..BOARD_COLS {
            line.push(if (row & (1u16 << c)) != 0 { '#' } else { '.' });
        }
        out.push(line);
    }
    out
}

pub(super) fn piece_name(piece: u8) -> &'static str {
    PIECE_NAMES.get(usize::from(piece) % PIECE_COUNT).copied().unwrap_or("I")
}

pub(super) fn normalize_state_bounds(state: &mut TetrisState, max_score: u16) {
    state.score = state.score.min(max_score);
    state.cur_piece %= PIECE_COUNT as u8;
    state.bag_mask &= 0x7F;
    state.phase = state.phase.min(3);
}
