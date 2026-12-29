//! Reads what stands behind a broken quote or a number as the parts of an SQL expression.

use crate::waf::sqli_dialect::{Conditional, Dialect, Disputed};
use crate::waf::sqli_lexer::{closing_quote, find_block_comment_end, skip_to_eol};
use super::vocabulary::is_one_of;
use crate::waf::xss_shell_lexer::eq_ci;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Part<'a> {
    Number(&'a [u8]),
    /// A string with its quotes, also `x'41'` and `$$a$$`.
    Text(&'a [u8]),
    /// A string that the input does not close, without its quote.
    OpenText(u8, &'a [u8]),
    /// A word, also `u.id`, `@@version` and `` `id` ``.
    Word(&'a [u8]),
    /// One or more characters of operators.
    Symbol(&'a [u8]),
    /// `is_glued` to the word in front, `is_round` unless it is `[`.
    Open { is_glued: bool, is_round: bool },
    Close,
    Comma,
    Semicolon,
    /// The input ends. The comment that cuts off the rest of the statement, if there is one.
    End(Option<Cut<'a>>),
    /// Nothing that an expression has.
    Stray,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Cut<'a> {
    pub(super) comment: &'a [u8],
    /// No blank stands in front of it.
    pub(super) is_glued: bool,
    /// The only line break stands in front of it.
    pub(super) is_own_line: bool,
}

pub(super) struct Parts<'a> {
    pub(super) input: &'a [u8],
    pub(super) at: usize,
    pub(super) dialect: Dialect,
    pub(super) met: &'a Disputed,
}

/// Words that a string may touch: `date'2020-01-01'`, `x'41'`, `_utf8'a'`.
const STRING_PREFIXES: &[&[u8]] = &[
    b"x", b"b", b"n", b"e", b"date", b"time", b"timestamp", b"interval", b"like", b"glob", b"is", b"or", b"and", b"not", b"in", b"binary",
    b"ilike", b"rlike", b"regexp", b"between", b"when", b"then", b"else", b"escape", b"div", b"mod", b"xor", b"to",
];

/// `1or 1`, `1e0limit 1`
const BEHIND_A_NUMBER: &[&[u8]] = &[
    b"or", b"and", b"xor", b"is", b"in", b"like", b"union", b"between", b"limit", b"order", b"group", b"having", b"for", b"lock", b"procedure",
];

const fn is_operator(b: u8) -> bool {
    matches!(b, b'=' | b'<' | b'>' | b'!' | b'~' | b'*' | b'+' | b'-' | b'/' | b'%' | b'^' | b'&' | b'|' | b'@' | b'#' | b'?' | b':')
}

impl<'a> Parts<'a> {
    fn from(&self, at: usize) -> &'a [u8] { self.input.get(at..).unwrap_or(&[]) }

    fn slice(&self, start: usize, end: usize) -> &'a [u8] { self.input.get(start..end).unwrap_or(&[]) }

    fn is_blank(&self, at: usize) -> bool {
        match self.input.get(at) {
            // In a table of one byte for each character, MySQL takes it for a blank. In UTF-8 it never stands alone.
            Some(0xA0) => at.checked_sub(1).and_then(|p| self.input.get(p)).is_none_or(|p| p.is_ascii() || *p == 0xA0),
            Some(b) => *b <= b' ',
            None => false,
        }
    }

    /// Goes to the next part. A comment up to the end of the input is what cuts off the rest.
    fn skip_blanks(&mut self) -> Option<Cut<'a>> {
        let start = self.at;
        loop {
            while self.is_blank(self.at) { self.at += 1; }
            let comment_at = self.at;
            let is_line = self.dialect.starts_line_comment(self.input, self.at, self.met);
            match self.from(self.at) {
                // The end of a conditional comment, or of one in another.
                [b'*', b'/', ..] => { self.at += 2; continue; }
                [b'/', b'*', ..] => {
                    self.at = match Conditional::at(self.input, self.at).map(|comment| self.dialect.enter(comment, self.input, self.met)) {
                        Some(Ok(code_at)) => { self.at = code_at; continue; }
                        Some(Err(end)) => end,
                        None => find_block_comment_end(self.input, self.at + 2),
                    };
                    if self.slice(comment_at, self.at).ends_with(b"*/") && self.at >= comment_at + 4 { continue; }
                }
                _ if is_line => self.at = skip_to_eol(self.input, self.at + 1),
                _ => return None,
            }
            if self.from(self.at).iter().all(u8::is_ascii_whitespace) {
                let comment = self.slice(comment_at, self.at);
                self.at = self.input.len();
                let is_own_line = self.slice(start, comment_at).contains(&b'\n') && !self.slice(0, start).contains(&b'\n');
                return Some(Cut { comment, is_glued: comment_at == start, is_own_line });
            }
        }
    }

    pub(super) fn next(&mut self) -> Part<'a> {
        let before = self.at;
        if let Some(cut) = self.skip_blanks() { return Part::End(Some(cut)); }
        let start = self.at;
        let Some(&b) = self.input.get(start) else { return Part::End(None) };
        self.at += 1;
        match b {
            b'\'' | b'"' => self.string(start, start),
            b'0'..=b'9' => self.number(start),
            b'.' if self.input.get(self.at).is_some_and(u8::is_ascii_digit) => self.number(start),
            // `(u).id`
            b'.' => { self.at = start; self.members(start) }
            b'(' | b'[' => Part::Open { is_glued: before == start, is_round: b == b'(' },
            b')' | b']' => Part::Close,
            b',' => Part::Comma,
            b';' => Part::Semicolon,
            b'$' => self.dollar_string(start),
            b'{' => self.escape(start),
            b'`' => match self.from(self.at).iter().position(|c| *c == b'`') {
                Some(len) => { self.at += len + 1; self.members(start) }
                None => Part::Stray,
            },
            b'@' if self.input.get(self.at).is_some_and(|c| *c == b'@' || c.is_ascii_alphabetic()) => {
                if self.input.get(self.at) == Some(&b'@') { self.at += 1; }
                self.word(start)
            }
            _ if is_operator(b) => self.symbol(start),
            _ if b.is_ascii_alphabetic() || b == b'_' || !b.is_ascii() => self.word(start),
            _ => Part::Stray,
        }
    }

    /// The string whose quote is at `quote_at`, with the prefix from `start`.
    fn string(&mut self, start: usize, quote_at: usize) -> Part<'a> {
        let Some(&quote) = self.input.get(quote_at) else { return Part::Stray };
        let Some(mut end) = closing_quote(self.input, quote_at + 1, quote) else {
            self.at = self.input.len();
            return Part::OpenText(quote, self.from(quote_at + 1));
        };
        // `'a\'b'` is one string to MySQL, `'\'` one to others.
        while self.slice(quote_at + 1, end - 1).ends_with(b"\\") && self.input.get(end).is_some_and(u8::is_ascii_alphanumeric) {
            let Some(next) = closing_quote(self.input, end, quote) else { break };
            end = next;
        }
        self.at = end;
        // `"u"."id"`
        if quote == b'"' && self.input.get(end) == Some(&b'.') { return self.members(start); }
        Part::Text(self.slice(start, end))
    }

    /// `{d'2020-01-01'}`, `{ts '…'}`
    fn escape(&mut self, start: usize) -> Part<'a> {
        while self.input.get(self.at).is_some_and(|b| b.is_ascii_alphabetic() || *b == b' ') { self.at += 1; }
        let is_string = matches!(self.input.get(self.at), Some(b'\'' | b'"')) && self.at < start + 6;
        if !is_string || !matches!(self.string(start, self.at), Part::Text(_)) || self.input.get(self.at) != Some(&b'}') { return Part::Stray; }
        self.at += 1;
        Part::Text(self.slice(start, self.at))
    }

    fn dollar_string(&mut self, start: usize) -> Part<'a> {
        let Some(tag) = self.from(start + 1).iter().position(|b| *b == b'$') else { return Part::Stray };
        let tag = self.slice(start, start + tag + 2);
        if !tag.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'$' | b'_')) { return Part::Stray; }
        let content = start + tag.len();
        match self.from(content).windows(tag.len()).position(|w| w == tag) {
            Some(len) => { self.at = content + len + tag.len(); Part::Text(self.slice(start, self.at)) }
            None => Part::Stray,
        }
    }

    fn number(&mut self, start: usize) -> Part<'a> {
        // `127.0.0.1`
        if self.from(start).iter().take_while(|b| b.is_ascii_digit() || **b == b'.').filter(|b| **b == b'.').count() > 1 { return Part::Stray; }
        let is_hex = matches!(self.from(start), [b'0', b'x' | b'X' | b'b' | b'B', c, ..] if c.is_ascii_hexdigit());
        if is_hex {
            self.at += 1;
            while self.input.get(self.at).is_some_and(u8::is_ascii_hexdigit) { self.at += 1; }
        } else {
            while self.input.get(self.at).is_some_and(|b| b.is_ascii_digit() || *b == b'.') { self.at += 1; }
            if let [b'e' | b'E', rest @ ..] = self.from(self.at) {
                let sign = usize::from(matches!(rest.first(), Some(b'+' | b'-')));
                let digits = rest.get(sign..).unwrap_or(&[]).iter().take_while(|b| b.is_ascii_digit()).count();
                if digits > 0 { self.at += 1 + sign + digits; }
            }
        }
        // `60s` and `3D`, but `1or 1`.
        let letters = self.from(self.at).iter().take_while(|b| b.is_ascii_alphabetic() || (!b.is_ascii() && **b != 0xA0)).count();
        let word = self.slice(self.at, self.at + letters);
        if letters > 0 && !is_one_of(word, BEHIND_A_NUMBER) { return Part::Stray; }
        Part::Number(self.slice(start, self.at))
    }

    fn word(&mut self, start: usize) -> Part<'a> {
        while self.input.get(self.at).is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || (!b.is_ascii() && !self.is_blank(self.at))) { self.at += 1; }
        let word = self.slice(start, self.at);
        match self.from(self.at) {
            [b'\'' | b'"', ..] if word.starts_with(b"_") || (word.len() < 10 && is_one_of(word, STRING_PREFIXES)) => {
                // `or'a'` is a word and a string, `x'41'` a string.
                if word.len() == 1 || word.starts_with(b"_") { self.string(start, self.at) } else { Part::Word(word) }
            }
            [b'\'', ..] => Part::Stray,
            // `operator(pg_catalog.=)`
            [b'(', rest @ ..] if eq_ci(word, b"operator") => match rest.iter().take(64).position(|b| *b == b')') {
                Some(len) => { self.at += len + 2; Part::Symbol(b"=") }
                None => Part::Stray,
            },
            [b'&', b'\'', ..] if eq_ci(word, b"u") => self.string(start, self.at + 1),
            _ => self.members(start),
        }
    }

    /// `u.id`, `u.*`
    fn members(&mut self, start: usize) -> Part<'a> {
        while let [b'.', next, ..] = self.from(self.at) {
            let close = match next {
                b'`' | b'"' => self.from(self.at + 2).iter().position(|b| b == next).map(|len| len + 3),
                b'*' => Some(2),
                b if b.is_ascii_alphabetic() || *b == b'_' => {
                    Some(1 + self.from(self.at + 1).iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'_').count())
                }
                _ => None,
            };
            let Some(len) = close else { return Part::Stray };
            self.at += len;
        }
        if self.at == start { return Part::Stray; }
        Part::Word(self.slice(start, self.at))
    }

    fn symbol(&mut self, start: usize) -> Part<'a> {
        while let Some(&b) = self.input.get(self.at) {
            let is_comment = self.from(self.at).starts_with(b"/*") || self.dialect.starts_line_comment(self.input, self.at, self.met);
            // `=@a` is an operator and a variable.
            let is_variable = b == b'@' && self.slice(start, self.at) != b"^" && matches!(self.input.get(self.at + 1), Some(c) if *c == b'@' || c.is_ascii_alphabetic());
            if !is_operator(b) || is_comment || is_variable { break; }
            self.at += 1;
        }
        Part::Symbol(self.slice(start, self.at))
    }
}
