use super::{sqli_grammar::match_sqli_tokens, xss_shell_lexer::eq_ci};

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
    TableObj, From, Set, BoolLit, Not, HighRiskFunc, SleepFunc, BenchFunc, GluedParen, Terminator,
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
}

impl TokenRing {
    const fn new(quoted: bool) -> Self {
        let (toks, tags) = ([SqlTok::Ident; RING_CAP], [TokTag::None; RING_CAP]);
        Self { toks, tags, len: 0, quoted, lead: true, dropped: None, open_stack: false }
    }

    fn push(&mut self, tok: SqlTok, tag: TokTag) {
        if tok == SqlTok::Comment && self.len > 0 && self.toks.get(self.len - 1) == Some(&SqlTok::Comment) {
            return;
        }
        if let (Some(ts), Some(gs)) = (self.toks.get_mut(self.len), self.tags.get_mut(self.len)) {
            *ts = tok;
            *gs = tag;
            self.len = self.len.saturating_add(1);
        }
    }

    fn slide_tail(&mut self) {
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

/// Detects high-precision grammatical SQL injection across raw and quote-break parse contexts.
pub(super) fn detect_syntactic_sqli(input: &[u8]) -> Option<&'static str> {
    if input.len() < 4 { return None; }
    scan_context(input, None)
        .or_else(|| input.contains(&b'\'').then(|| scan_context(input, Some(b'\''))).flatten())
        .or_else(|| input.contains(&b'"').then(|| scan_context(input, Some(b'"'))).flatten())
}

fn scan_context(input: &[u8], initial_quote: Option<u8>) -> Option<&'static str> {
    let mut ring = TokenRing::new(initial_quote.is_some());
    let (mut i, mut in_mysql_cond) = (0usize, false);

    if let Some(q) = initial_quote {
        i = consume_quoted_body(input, 0, q);
        ring.push(SqlTok::String, TokTag::None);
    }

    while i < input.len() {
        let Some(&b) = input.get(i) else { break };
        if b.is_ascii_whitespace() { i += 1; continue; }
        if in_mysql_cond && b == b'*' && input.get(i + 1) == Some(&b'/') {
            in_mysql_cond = false;
            i += 2;
            continue;
        }
        let (tok, tag, next_i) = if b == b'/' && input.get(i + 1) == Some(&b'*') {
            if input.get(i + 2) == Some(&b'!') {
                i += 3;
                while input.get(i).is_some_and(u8::is_ascii_digit) { i += 1; }
                in_mysql_cond = true;
                continue;
            }
            let end = find_block_comment_end(input, i + 2);
            let trailing = input.get(end..).unwrap_or(&[]).iter().all(u8::is_ascii_whitespace);
            (trailing.then_some(SqlTok::Comment), TokTag::Terminator, end)
        } else if (b == b'-' && input.get(i + 1) == Some(&b'-')) || b == b'#' {
            let end = skip_to_eol(input, i + 1);
            (Some(SqlTok::Comment), comment_tag(input, i, end), end)
        } else {
            lex_one(input, i)
        };
        i = next_i.max(i + 1);
        if let Some(t) = tok {
            if ring.len == RING_CAP {
                if let Some(fp) = match_sqli_tokens(&mut ring) {
                    return Some(fp);
                }
                ring.slide_tail();
            }
            ring.push(t, tag);
        }
    }
    match_sqli_tokens(&mut ring)
}

/// Tells a comment that cuts off the rest of a statement (`users-- -`, `users-- wXyZ` as sqlmap
/// writes it) from a dash or hash in text (`list -- see below`, `order #4`) and from a line of
/// its own (`---`, a mail signature).
fn comment_tag(input: &[u8], start: usize, end: usize) -> TokTag {
    let before = input.get(..start).unwrap_or(&[]).iter().rev().find(|c| !matches!(c, b' ' | b'\t'));
    let body = input.get(start + 1..end).unwrap_or(&[]);
    let words = body.iter().filter(|c| c.is_ascii_alphanumeric() || !c.is_ascii()).count();
    // `users-- wXyZ`: no space in front of the dashes, then one word.
    let tagged = !start.checked_sub(1).and_then(|p| input.get(p)).is_some_and(u8::is_ascii_whitespace)
        && matches!(body, [b'-', b' ' | b'\t', tail @ ..] if !tail.trim_ascii().iter().any(u8::is_ascii_whitespace));
    if (words <= usize::from(body.starts_with(b"-")) || tagged) && before.is_some_and(|c| *c != b'\n') { TokTag::Terminator } else { TokTag::None }
}

fn lex_one(input: &[u8], i: usize) -> (Option<SqlTok>, TokTag, usize) {
    let Some(&b) = input.get(i) else { return (None, TokTag::None, i) };
    match b {
        b'\'' | b'"' => (Some(SqlTok::String), TokTag::None, consume_quoted_body(input, i + 1, b)),
        b'`' => {
            let mut j = i + 1;
            while let Some(&c) = input.get(j) { j += 1; if c == b'`' { break; } }
            (Some(SqlTok::Ident), TokTag::None, j)
        }
        b';' => (Some(SqlTok::Semicolon), TokTag::None, i + 1),
        b'(' => {
            let glued = i > 0 && input.get(i - 1).is_some_and(u8::is_ascii_alphanumeric);
            (Some(SqlTok::LParen), if glued { TokTag::GluedParen } else { TokTag::None }, i + 1)
        }
        b')' => (Some(SqlTok::RParen), TokTag::None, i + 1),
        b',' => (Some(SqlTok::Comma), TokTag::None, i + 1),
        b'^' => (Some(SqlTok::LogicOp), TokTag::Caret, i + 1),
        b'&' if input.get(i + 1) == Some(&b'&') => (Some(SqlTok::LogicOp), TokTag::None, i + 2),
        b'|' if input.get(i + 1) == Some(&b'|') => (Some(SqlTok::LogicOp), TokTag::None, i + 2),
        b'=' => (Some(SqlTok::CompOp), TokTag::None, i + 1),
        b'!' if input.get(i + 1) == Some(&b'=') => (Some(SqlTok::CompOp), TokTag::None, i + 2),
        b'<' if input.get(i + 1) == Some(&b'=') && input.get(i + 2) == Some(&b'>') => (Some(SqlTok::CompOp), TokTag::None, i + 3),
        b'<' if matches!(input.get(i + 1), Some(b'=' | b'>')) => (Some(SqlTok::CompOp), TokTag::None, i + 2),
        b'>' if input.get(i + 1) == Some(&b'=') => (Some(SqlTok::CompOp), TokTag::None, i + 2),
        b'<' | b'>' => (Some(SqlTok::CompOp), TokTag::None, i + 1),
        b'@' => lex_var(input, i),
        b'0'..=b'9' => (Some(SqlTok::Number), TokTag::None, consume_number(input, i)),
        b'a'..=b'z' | b'A'..=b'Z' | b'_' => lex_word(input, i),
        _ => (None, TokTag::None, i + 1),
    }
}

fn lex_var(input: &[u8], i: usize) -> (Option<SqlTok>, TokTag, usize) {
    let mut j = i + 1;
    if input.get(j) == Some(&b'@') { j += 1; }
    let start = j;
    while input.get(j).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') { j += 1; }
    if j > start && !i.checked_sub(1).and_then(|p| input.get(p)).is_some_and(u8::is_ascii_alphanumeric) {
        (Some(SqlTok::Var), TokTag::None, j)
    } else {
        (None, TokTag::None, i + 1)
    }
}

fn lex_word(input: &[u8], i: usize) -> (Option<SqlTok>, TokTag, usize) {
    let mut j = i + 1;
    while input.get(j).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(*c, b'_' | b'$')) { j += 1; }
    let word = input.get(i..j).unwrap_or(&[]);
    let (tok, tag) = classify_word(word);
    if tok != SqlTok::Ident {
        return (Some(tok), tag, j);
    }
    let mut k = j;
    while input.get(k).is_some_and(u8::is_ascii_whitespace) { k += 1; }
    if input.get(k) == Some(&b'(') {
        let ftag = if [b"pg_sleep".as_slice(), b"extractvalue", b"updatexml", b"load_file"]
            .iter()
            .any(|p| eq_ci(word, p))
        {
            TokTag::HighRiskFunc
        } else if eq_ci(word, b"sleep") {
            TokTag::SleepFunc
        } else if eq_ci(word, b"benchmark") {
            TokTag::BenchFunc
        } else {
            TokTag::None
        };
        return (Some(SqlTok::Func), ftag, j);
    }
    (Some(tok), tag, j)
}

fn classify_word(w: &[u8]) -> (SqlTok, TokTag) {
    if eq_ci(w, b"union") { return (SqlTok::Union, TokTag::None); }
    if eq_ci(w, b"select") { return (SqlTok::Select, TokTag::None); }
    if eq_ci(w, b"and") || eq_ci(w, b"or") { return (SqlTok::LogicOp, TokTag::None); }
    if eq_ci(w, b"xor") { return (SqlTok::LogicOp, TokTag::Xor); }
    if eq_ci(w, b"like") || eq_ci(w, b"rlike") || eq_ci(w, b"regexp") { return (SqlTok::CompOp, TokTag::None); }
    if eq_ci(w, b"all") || eq_ci(w, b"distinct") { return (SqlTok::Keyword, TokTag::All); }
    if eq_ci(w, b"waitfor") { return (SqlTok::Keyword, TokTag::Waitfor); }
    if eq_ci(w, b"delay") { return (SqlTok::Keyword, TokTag::Delay); }
    if eq_ci(w, b"into") { return (SqlTok::Keyword, TokTag::Into); }
    if eq_ci(w, b"outfile") || eq_ci(w, b"dumpfile") { return (SqlTok::Keyword, TokTag::Outfile); }
    if eq_ci(w, b"from") { return (SqlTok::Keyword, TokTag::From); }
    if eq_ci(w, b"set") { return (SqlTok::Keyword, TokTag::Set); }
    if eq_ci(w, b"not") { return (SqlTok::Keyword, TokTag::Not); }
    if eq_ci(w, b"true") || eq_ci(w, b"false") || eq_ci(w, b"null") { return (SqlTok::Keyword, TokTag::BoolLit); }
    if [b"table".as_slice(), b"database", b"schema", b"index"].iter().any(|p| eq_ci(w, p)) {
        return (SqlTok::Keyword, TokTag::TableObj);
    }
    if [b"drop".as_slice(), b"insert", b"update", b"delete", b"exec", b"execute", b"declare", b"truncate"]
        .iter()
        .any(|p| eq_ci(w, p))
    {
        return (SqlTok::Keyword, TokTag::StackedVerb);
    }
    (SqlTok::Ident, TokTag::None)
}

fn consume_quoted_body(input: &[u8], mut i: usize, quote: u8) -> usize {
    while let Some(&c) = input.get(i) {
        if quote == b'"' && c == b'\\' && input.get(i + 1).is_some() { i += 2; continue; }
        if c == quote {
            if input.get(i + 1) == Some(&quote) { i += 2; continue; }
            return i + 1;
        }
        i += 1;
    }
    i
}

fn consume_number(input: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    if input.get(i) == Some(&b'0') && matches!(input.get(j), Some(b'x' | b'X' | b'b' | b'B')) {
        j += 1;
        while input.get(j).is_some_and(u8::is_ascii_hexdigit) { j += 1; }
        return j;
    }
    while input.get(j).is_some_and(|c| c.is_ascii_digit() || *c == b'.') { j += 1; }
    if matches!(input.get(j), Some(b'e' | b'E')) {
        let exp = j + 1 + usize::from(matches!(input.get(j + 1), Some(b'+' | b'-')));
        if input.get(exp).is_some_and(u8::is_ascii_digit) {
            j = exp;
            while input.get(j).is_some_and(u8::is_ascii_digit) { j += 1; }
        }
    }
    j
}

fn find_block_comment_end(input: &[u8], i: usize) -> usize {
    let body = input.get(i..).unwrap_or(&[]);
    body.windows(2).position(|w| w == b"*/").map_or(input.len(), |p| i + p + 2)
}

fn skip_to_eol(input: &[u8], mut i: usize) -> usize {
    while let Some(&c) = input.get(i) { i += 1; if c == b'\n' { break; } }
    i
}
