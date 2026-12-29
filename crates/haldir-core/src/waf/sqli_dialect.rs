//! What one database takes for a comment, another one runs. An input is read a second time in another
//! way only if it holds the characters about which they disagree.

use std::cell::Cell;

use super::sqli_lexer::find_block_comment_end;
use super::sqli_tokens::TokTag;

#[derive(Clone, Copy)]
pub(super) struct Dialect {
    /// MySQL and MariaDB: `1--1` is 1 minus -1, and only `-- ` starts a comment.
    dashes_need_blank: bool,
    /// PostgreSQL: `1#1` is a number.
    hash_is_operator: bool,
    conditional: Runs,
}

/// Which conditional comments the server runs.
#[derive(Clone, Copy)]
enum Runs {
    /// To most databases they are comments like any other.
    None,
    /// MySQL runs those up to its own version.
    Below(u32),
    /// MariaDB leaves out the versions that only MySQL has had, and runs `/*M! … */`.
    MariaDb,
}

/// `/*!50000 … */`, `/*! … */` or `/*M!100100 … */`.
#[derive(Clone, Copy)]
pub(super) struct Conditional {
    is_mariadb: bool,
    /// 0 if it has none.
    version: u32,
    /// Where its content starts.
    code_at: usize,
}

/// Every line comment that any database knows, and the code of every MySQL.
const COMMON: Dialect = Dialect { dashes_need_blank: false, hash_is_operator: false, conditional: Runs::Below(u32::MAX) };
const MYSQL: Dialect = Dialect { dashes_need_blank: true, ..COMMON };
const POSTGRES: Dialect = Dialect { hash_is_operator: true, conditional: Runs::None, ..COMMON };

/// What the readings so far have met of the things about which databases disagree. Nothing of it stands in
/// most inputs, or only in a string, and then one reading is enough.
#[derive(Default)]
pub(super) struct Disputed {
    dashes: Cell<bool>,
    hash: Cell<bool>,
    /// The newest version in a conditional comment of MySQL, if there is a conditional comment.
    newest: Cell<Option<u32>>,
}

/// The first finding of `scan` in the ways to read an input, of which there are at most six.
pub(super) fn in_each_dialect<T>(scan: impl Fn(Dialect, &Disputed) -> Option<T>) -> Option<T> {
    let met = Disputed::default();
    let scan = |dialect| scan(dialect, &met);
    scan(COMMON)
        .or_else(|| met.dashes.get().then(|| scan(MYSQL)).flatten())
        .or_else(|| {
            let older = Runs::Below(met.newest.get()?);
            scan(Dialect { conditional: Runs::None, ..COMMON })
                .or_else(|| [older, Runs::MariaDb].into_iter().find_map(|conditional| scan(Dialect { conditional, ..MYSQL })))
        })
        .or_else(|| met.hash.get().then(|| scan(POSTGRES)).flatten())
}

impl Dialect {
    /// Whether a comment that ends with the line starts at `i`.
    pub(super) fn starts_line_comment(self, input: &[u8], i: usize, met: &Disputed) -> bool {
        match input.get(i..) {
            Some([b'#', ..]) => {
                met.hash.set(true);
                !self.hash_is_operator
            }
            Some([b'-', b'-', rest @ ..]) => {
                let is_comment = |rest: &[u8]| rest.first().is_none_or(|b| b.is_ascii_whitespace() || b.is_ascii_control());
                if self.dashes_need_blank { return is_comment(rest); }
                let dashes = rest.iter().take_while(|b| **b == b'-').count();
                if !is_comment(rest.get(dashes..).unwrap_or(&[])) { met.dashes.set(true); }
                true
            }
            _ => false,
        }
    }

    /// Where the content of a conditional comment starts if the server runs it, or else where the comment ends.
    pub(super) fn enter(self, comment: Conditional, input: &[u8], met: &Disputed) -> Result<usize, usize> {
        let version = if comment.is_mariadb { 0 } else { comment.version };
        met.newest.set(met.newest.get().max(Some(version)));
        let runs = match self.conditional {
            Runs::None => false,
            Runs::Below(version) => !comment.is_mariadb && comment.version < version,
            Runs::MariaDb => comment.is_mariadb || !matches!(comment.version, 50_700..=99_999),
        };
        if runs { return Ok(comment.code_at); }
        let is_ordinary = matches!(self.conditional, Runs::None) || comment.is_mariadb;
        Err(if is_ordinary { find_block_comment_end(input, comment.code_at) } else { comment.end(input) })
    }

    /// PostgreSQL has `pg_sleep` and no `sleep`, but changelogs have `add an alias to sleep (#3897)`.
    pub(super) const fn has(self, tag: TokTag) -> bool {
        !self.hash_is_operator || !matches!(tag, TokTag::SleepFunc | TokTag::BenchFunc)
    }
}

impl Conditional {
    pub(super) fn at(input: &[u8], i: usize) -> Option<Self> {
        let (is_mariadb, digits_at) = match input.get(i..)? {
            [b'/', b'*', b'!', ..] => (false, i + 3),
            [b'/', b'*', b'M', b'!', ..] => (true, i + 4),
            _ => return None,
        };
        let digits = input.get(digits_at..)?.iter().take_while(|b| b.is_ascii_digit());
        let count = digits.clone().count();
        // Five digits or six. With fewer it is no version.
        let version = if count < 5 { 0 } else { digits.take(6).fold(0, |version, b| version * 10 + u32::from(b - b'0')) };
        Some(Self { is_mariadb, version, code_at: digits_at + count })
    }

    /// The end for a MySQL that is too old for it. Ordinary comments may stand in it.
    fn end(self, input: &[u8]) -> usize {
        let mut i = self.code_at;
        loop {
            match input.get(i..) {
                Some([b'*', b'/', ..]) => return i + 2,
                Some([b'/', b'*', ..]) => i = find_block_comment_end(input, i + 2),
                Some([_, ..]) => i += 1,
                _ => return input.len(),
            }
        }
    }
}
