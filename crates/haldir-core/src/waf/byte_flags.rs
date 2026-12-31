//! Single-pass byte-class bitmask shared by the syntactic WAF detectors.
//!
//! Computing one branchless OR-fold over the input lets SQLi, XSS, Shell, XXE, SSTI, and NoSQLi
//! skip redundant byte scans on clean inputs with zero behavioral difference.

pub(super) const F_SQUOTE: u16 = 1 << 0;
pub(super) const F_DQUOTE: u16 = 1 << 1;
pub(super) const F_LT: u16 = 1 << 2;
pub(super) const F_COLON: u16 = 1 << 3;
pub(super) const F_AMP: u16 = 1 << 4;
pub(super) const F_DOLLAR: u16 = 1 << 5;
pub(super) const F_BTICK: u16 = 1 << 6;
pub(super) const F_LBRACE: u16 = 1 << 7;
pub(super) const F_HASH: u16 = 1 << 8;
pub(super) const F_SHELL_SEP: u16 = 1 << 9;
pub(super) const F_EQ: u16 = 1 << 10;
pub(super) const F_DOT_LP: u16 = 1 << 11;
pub(super) const F_XSS_JS: u16 = 1 << 12;
pub(super) const F_SQL_SEP: u16 = 1 << 13;

const TABLE: [u16; 256] = build_table();

const fn build_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut f = 0u16;
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            f |= F_SQL_SEP;
        }
        match b {
            b'\'' => f |= F_SQUOTE | F_XSS_JS,
            b'"' => f |= F_DQUOTE | F_XSS_JS,
            b'<' => f |= F_LT | F_XSS_JS,
            b':' => f |= F_COLON,
            b'&' => f |= F_AMP,
            b'$' => f |= F_DOLLAR,
            b'`' => f |= F_BTICK,
            b'{' => f |= F_LBRACE,
            b'#' => f |= F_HASH,
            b';' => f |= F_SHELL_SEP | F_XSS_JS,
            b'|' | b'\n' => f |= F_SHELL_SEP,
            b'=' => f |= F_EQ | F_XSS_JS,
            b'.' => f |= F_DOT_LP,
            b'(' => f |= F_DOT_LP | F_XSS_JS,
            b'+' => f |= F_XSS_JS,
            _ => {}
        }
        table[i] = f;
        i += 1;
    }
    table
}

/// Returns the bitwise OR of all byte-class flags present in `input`.
#[inline]
pub(super) fn scan(input: &[u8]) -> u16 {
    let mut flags = 0u16;
    for &b in input {
        flags |= TABLE[usize::from(b)];
    }
    flags
}
