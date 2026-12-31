//! What the SQL grammar sees of an input: its last tokens.

const RING_CAP: usize = 32;
const RING_OVERLAP: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SqlTok {
    String, Number, Ident, Keyword, Union, Select, LogicOp, CompOp,
    Comment, Semicolon, LParen, RParen, Func, Comma, Var,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TokTag {
    None, Xor, Caret, All, StackedVerb, Waitfor, Delay, Into, Outfile,
    TableObj, From, Set, BoolLit, Not, HighRiskFunc, SleepFunc, BenchFunc, GluedParen, Terminator, Year,
    /// A number that equals the one on the other side of the comparison.
    SameNumber,
    /// A string that reads as the name of a field in a search: `"Story Points" > 3`.
    FieldName,
    Order, By, Case, When, AskingFunc,
    /// A word behind another one and a dot: `id` in `users.id`.
    Member,
    /// `like`, which is a word of texts as well.
    Like,
}

pub(super) struct TokenRing {
    toks: [SqlTok; RING_CAP],
    tags: [TokTag; RING_CAP],
    pub(super) len: usize,
    /// The scan started inside a quoted value.
    pub(super) quoted: bool,
    /// Only operands have left the ring, so the input still reads as one expression.
    pub(super) lead: bool,
    /// The token in front of index 0 once the ring has left the start of the input.
    pub(super) dropped: Option<SqlTok>,
    /// A stacked query that still lacked its closing comment has left the ring.
    pub(super) open_stack: bool,
    /// So has a `union`, with nothing but parentheses behind it.
    pub(super) open_union: bool,
    /// At least one token/tag required by `match_sqli_tokens` has entered the ring.
    pub(super) has_trigger: bool,
    /// The last token is a string that lacks its closing quote.
    pub(super) ends_open: bool,
    /// The comment at the end is `/* with words */`, as in a program.
    pub(super) has_remark: bool,
    /// The first `^` behind the quote joins it to a complete value.
    pub(super) caret_joins: bool,
}

pub(super) fn number_tag(digits: Option<&[u8]>) -> TokTag {
    match digits {
        Some([b'1', b'8' | b'9', _, _] | [b'2', b'0', _, _]) => TokTag::Year,
        _ => TokTag::None,
    }
}

/// Whether `input` is nothing but words and years, without another number, comma, paren, or comment.
pub(super) fn is_only_words(input: &[u8]) -> bool {
    let is_word = |word: &[u8]| word.iter().all(|b| !b.is_ascii() || b.is_ascii_alphabetic()) || number_tag(Some(word)) == TokTag::Year;
    input.split(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'.')).all(is_word)
}

impl TokenRing {
    pub(super) fn new(quoted: bool) -> Self {
        let (toks, tags) = ([SqlTok::Ident; RING_CAP], [TokTag::None; RING_CAP]);
        Self { toks, tags, len: 0, quoted, lead: true, dropped: None, open_stack: false, open_union: false, has_trigger: false, ends_open: false, has_remark: false, caret_joins: false }
    }

    pub(super) fn push(&mut self, tok: SqlTok, tag: TokTag) {
        if tok == SqlTok::Comment && self.len > 0 && self.toks.get(self.len - 1) == Some(&SqlTok::Comment) {
            return;
        }
        self.has_trigger |= matches!(tok, SqlTok::Union | SqlTok::Select | SqlTok::LogicOp)
            || matches!(
                tag,
                TokTag::HighRiskFunc
                    | TokTag::SleepFunc
                    | TokTag::BenchFunc
                    | TokTag::Waitfor
                    | TokTag::Into
                    | TokTag::Order
                    | TokTag::Case
                    | TokTag::StackedVerb
            );
        if let (Some(ts), Some(gs)) = (self.toks.get_mut(self.len), self.tags.get_mut(self.len)) {
            *ts = tok;
            *gs = tag;
            self.len = self.len.saturating_add(1);
        }
    }

    pub(super) fn slide_tail(&mut self) {
        let start = self.len.saturating_sub(RING_OVERLAP);
        self.lead = self.lead && (0..start).all(|k| self.is_operand(k));
        self.dropped = self.prev(start);
        let kept = self.len.saturating_sub(start);
        for dst in 0..kept {
            if let (Some(&t), Some(&g)) = (self.toks.get(start + dst), self.tags.get(start + dst))
                && let (Some(ts), Some(gs)) = (self.toks.get_mut(dst), self.tags.get_mut(dst))
            {
                *ts = t;
                *gs = g;
            }
        }
        self.len = kept;
    }

    pub(super) fn tok(&self, idx: usize) -> Option<SqlTok> {
        if idx < self.len { self.toks.get(idx).copied() } else { None }
    }

    pub(super) fn tag(&self, idx: usize) -> TokTag {
        if idx < self.len { self.tags.get(idx).copied().unwrap_or(TokTag::None) } else { TokTag::None }
    }

    /// The next slide drops `idx`, so a rule about it cannot wait for more tokens.
    pub(super) const fn is_leaving(&self, idx: usize) -> bool {
        self.len == RING_CAP && idx < RING_CAP - RING_OVERLAP
    }

    /// The last two tokens are a number and a comparison.
    pub(super) fn compares_a_number(&self) -> bool {
        self.len >= 2 && self.tok(self.len - 1) == Some(SqlTok::CompOp) && self.tok(self.len - 2) == Some(SqlTok::Number)
    }

    pub(super) const fn is_full(&self) -> bool {
        self.len == RING_CAP
    }

    /// The token before `idx`; `None` only at the start of the input.
    pub(super) fn prev(&self, idx: usize) -> Option<SqlTok> {
        idx.checked_sub(1).map_or(self.dropped, |p| self.tok(p))
    }

    /// Values and what joins them, not words. A comparison counts only after a quote break,
    /// because `3 < 5 and 7 > 2` is ordinary text.
    pub(super) fn is_operand(&self, idx: usize) -> bool {
        match self.tok(idx) {
            Some(SqlTok::String | SqlTok::Number | SqlTok::Var | SqlTok::LParen | SqlTok::RParen) => true,
            Some(SqlTok::LogicOp) => self.tag(idx) != TokTag::Caret,
            Some(SqlTok::CompOp) => self.quoted,
            _ => false,
        }
    }
}
