use super::sqli_grammar::match_sqli_tokens;

const RING_CAP: usize = 32;
const RING_OVERLAP: usize = 8;
const MAX_LEXED_TOKENS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SqlTok {
    String, Number, Ident, Keyword, Union, Select, LogicOp, CompOp,
    Comment, Semicolon, LParen, RParen, Func, Comma, Var,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TokTag {
    None, Xor, All, StackedVerb, Waitfor, Delay, Into, Outfile,
    TableObj, From, Set, BoolLit, Not, HighRiskFunc, SleepFunc,
}

pub(super) struct TokenRing {
    toks: [SqlTok; RING_CAP],
    tags: [TokTag; RING_CAP],
    pub(super) len: usize,
}

impl TokenRing {
    const fn new() -> Self {
        Self { toks: [SqlTok::Ident; RING_CAP], tags: [TokTag::None; RING_CAP], len: 0 }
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
}

/// Detects high-precision grammatical SQL injection across raw and quote-break parse contexts.
pub(super) fn detect_syntactic_sqli(input: &[u8]) -> Option<&'static str> {
    if input.len() < 4 { return None; }
    scan_context(input, None)
        .or_else(|| input.contains(&b'\'').then(|| scan_context(input, Some(b'\''))).flatten())
        .or_else(|| input.contains(&b'"').then(|| scan_context(input, Some(b'"'))).flatten())
}

fn scan_context(input: &[u8], initial_quote: Option<u8>) -> Option<&'static str> {
    let mut ring = TokenRing::new();
    let (mut i, mut total_toks) = (0usize, 0usize);
    let (mut in_mysql_cond, mut first_chunk) = (false, true);
    let quote_broken = initial_quote.is_some();

    if let Some(q) = initial_quote {
        i = consume_quoted_body(input, 0, q);
        ring.push(SqlTok::String, TokTag::None);
        total_toks = 1;
    }

    while i < input.len() && total_toks < MAX_LEXED_TOKENS {
        let Some(&b) = input.get(i) else { break };
        if b.is_ascii_whitespace() { i += 1; continue; }
        if b == b'/' && input.get(i + 1) == Some(&b'*') {
            if input.get(i + 2) == Some(&b'!') {
                i += 3;
                while input.get(i).is_some_and(u8::is_ascii_digit) { i += 1; }
                in_mysql_cond = true;
                continue;
            }
            i = find_block_comment_end(input, i + 2);
            if !input.get(i..).is_some_and(|r| r.iter().any(|c| !c.is_ascii_whitespace())) {
                ring.push(SqlTok::Comment, TokTag::None);
                total_toks += 1;
            }
            continue;
        }
        if in_mysql_cond && b == b'*' && input.get(i + 1) == Some(&b'/') {
            in_mysql_cond = false;
            i += 2;
            continue;
        }
        if (b == b'-' && input.get(i + 1) == Some(&b'-')) || b == b'#' {
            i = skip_to_eol(input, i + 1);
            ring.push(SqlTok::Comment, TokTag::None);
            total_toks += 1;
            continue;
        }

        let (tok, tag, next_i) = lex_one(input, i);
        i = next_i.max(i + 1);
        if let Some(t) = tok {
            if ring.len == RING_CAP {
                if let Some(fp) = match_sqli_tokens(&ring, quote_broken && first_chunk) {
                    return Some(fp);
                }
                ring.slide_tail();
                first_chunk = false;
            }
            ring.push(t, tag);
            total_toks += 1;
        }
    }
    match_sqli_tokens(&ring, quote_broken && first_chunk)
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
        b'(' => (Some(SqlTok::LParen), TokTag::None, i + 1),
        b')' => (Some(SqlTok::RParen), TokTag::None, i + 1),
        b',' => (Some(SqlTok::Comma), TokTag::None, i + 1),
        b'^' => (Some(SqlTok::LogicOp), TokTag::Xor, i + 1),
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
        let ftag = if [b"pg_sleep".as_slice(), b"benchmark", b"extractvalue", b"updatexml", b"load_file"]
            .iter()
            .any(|p| eq_ci(word, p))
        {
            TokTag::HighRiskFunc
        } else if eq_ci(word, b"sleep") {
            TokTag::SleepFunc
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
    j
}

fn find_block_comment_end(input: &[u8], mut i: usize) -> usize {
    while i + 1 < input.len() {
        if input.get(i) == Some(&b'*') && input.get(i + 1) == Some(&b'/') { return i + 2; }
        i += 1;
    }
    input.len()
}

fn skip_to_eol(input: &[u8], mut i: usize) -> usize {
    while let Some(&c) = input.get(i) { i += 1; if c == b'\n' { break; } }
    i
}

fn eq_ci(a: &[u8], lower_lit: &[u8]) -> bool {
    a.len() == lower_lit.len() && a.iter().zip(lower_lit).all(|(x, y)| x.to_ascii_lowercase() == *y)
}
