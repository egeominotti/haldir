//! What scanners and people ask a database first. None of it is written in text.

use super::sqli_tokens::{SqlTok, TokTag, TokenRing};
use super::xss_shell_lexer::eq_ci;

pub(super) fn match_probe(r: &TokenRing, i: usize) -> Option<&'static str> {
    if r.tok(i) == Some(SqlTok::LogicOp) && r.tag(i) != TokTag::Caret && compares_equal_numbers(r, i + 1) {
        return Some("sqli:boolean_tautology");
    }
    if r.tok(i) == Some(SqlTok::LParen) && (is_nested_query(r, i) || is_case(r, i + 1)) {
        return Some("sqli:nested_query");
    }
    if r.tag(i) == TokTag::Order && r.tag(i + 1) == TokTag::By && cuts_off_after_numbers(r, i + 2) {
        return Some("sqli:column_count");
    }
    None
}

/// `price AND 8859=8859`, whatever comes before.
fn compares_equal_numbers(r: &TokenRing, mut i: usize) -> bool {
    while r.tok(i) == Some(SqlTok::LParen) || r.tag(i) == TokTag::Not { i += 1; }
    r.tok(i) == Some(SqlTok::Number) && r.tok(i + 1) == Some(SqlTok::CompOp) && r.tag(i + 2) == TokTag::SameNumber
}

/// `ascii(substring((select …`, `(select version())`, `(select (case when …`, but not
/// `Shirt (select size(s))` or `(select 3 from the list)`.
fn is_nested_query(r: &TokenRing, open: usize) -> bool {
    if r.tok(open + 1) != Some(SqlTok::Select) { return false; }
    if open.checked_sub(1).is_some_and(|p| r.tag(p) == TokTag::GluedParen) { return true; }
    let mut i = open + 2;
    while r.tok(i) == Some(SqlTok::LParen) { i += 1; }
    is_case(r, i)
        || (r.tok(i) == Some(SqlTok::Func)
            && r.tag(i + 1) == TokTag::GluedParen
            && matches!(r.tok(i + 2), Some(SqlTok::RParen | SqlTok::LParen | SqlTok::Number | SqlTok::Var | SqlTok::String | SqlTok::Select)))
}

fn is_case(r: &TokenRing, i: usize) -> bool {
    r.tag(i) == TokTag::Case && r.tag(i + 1) == TokTag::When
}

/// `order by 10-- -` tells how many columns a query has.
fn cuts_off_after_numbers(r: &TokenRing, mut i: usize) -> bool {
    while r.tok(i) == Some(SqlTok::Number) && r.tok(i + 1) == Some(SqlTok::Comma) { i += 2; }
    r.tok(i) == Some(SqlTok::Number) && r.tag(i + 1) == TokTag::Terminator
}

/// What is asked for letter by letter, or sleeps.
const ASKING_CALLS: &[&[u8]] = &[
    b"ascii", b"ord", b"if", b"ifnull", b"length", b"char_length", b"substr", b"substring", b"mid", b"left", b"right", b"strcmp",
    b"database", b"schema", b"version", b"user", b"exists", b"count", b"sleep", b"benchmark", b"updatexml", b"extractvalue", b"exp",
    b"floor", b"hex", b"bin", b"char", b"concat", b"instr", b"locate", b"load_file", b"greatest", b"least", b"json_keys",
];

fn is_one_of(word: &[u8], names: &[&[u8]]) -> bool {
    names.iter().any(|name| eq_ci(word, name))
}

pub(super) fn is_asking_call(word: &[u8]) -> bool {
    is_one_of(word, ASKING_CALLS)
}

/// `length(database())` or `substring(password,1,1)` behind `1 and`, but not `2 or user(s)`.
pub(super) fn asks_with_call(r: &TokenRing, call: usize) -> bool {
    r.tag(call) == TokTag::AskingFunc
        && r.tag(call + 1) == TokTag::GluedParen
        && match r.tok(call + 2) {
            Some(SqlTok::Ident | SqlTok::Keyword) => {
                // `database(` is a keyword with a parenthesis.
                matches!(r.tok(call + 3), Some(SqlTok::Comma | SqlTok::LParen)) || (r.tok(call + 3) == Some(SqlTok::RParen) && r.tok(call + 4) == Some(SqlTok::CompOp))
            }
            argument => argument.is_some(),
        }
}

/// `^1#`, `^(length(database())>5)` or `^'a'` behind a quote. In a password like `x"^9Kd` the value
/// goes on with characters that no value has.
pub(super) fn caret_joins_a_value(behind_quote: &[u8], quote: u8) -> bool {
    let skip = |text: &[u8], of: &[u8]| text.iter().position(|b| !b.is_ascii_whitespace() && !of.contains(b)).unwrap_or(text.len());
    let text = behind_quote.get(skip(behind_quote, b")")..).unwrap_or(&[]);
    let Some((b'^', text)) = text.split_first() else { return false };
    let text = text.get(skip(text, b"(-")..).unwrap_or(&[]);
    if let Some(string) = text.strip_prefix(&[quote]) {
        let content = string.split(|b| *b == quote).next().unwrap_or(string);
        return content.iter().all(|b| b.is_ascii_alphanumeric() || b.is_ascii_whitespace());
    }
    let end = text.iter().position(|b| !b.is_ascii_alphanumeric() && *b != b'_').unwrap_or(text.len());
    let (word, rest) = text.split_at(end);
    if is_one_of(word, &[b"select", b"case"]) || (rest.first() == Some(&b'(') && is_one_of(word, ASKING_CALLS)) { return true; }
    let next = rest.get(skip(rest, b")")..).unwrap_or(&[]);
    let is_joined = matches!(next, [] | [b'^' | b'#', ..] | [b'=', b'0'..=b'9' | b'\'' | b'"', ..]) || next.starts_with(b"--") || next.starts_with(b"/*");
    let keyword = next.split(|b| !b.is_ascii_alphabetic()).next().unwrap_or(next);
    !word.is_empty()
        && word.iter().all(u8::is_ascii_digit)
        && (is_joined || is_one_of(keyword, &[b"and", b"or", b"xor", b"union", b"like", b"limit", b"order", b"in", b"div"]))
}

/// `admin'-- -`: the only quote ends the value, and the rest of the query is cut off. In
/// `the dogs'--and the cats'--food` words follow, and in front of the quote of a password there are
/// characters that no name and no number has.
pub(super) fn ends_in_comment(input: &[u8]) -> bool {
    b"'\"".iter().any(|quote| {
        let mut parts = input.splitn(2, |b| b == quote);
        let (Some(value), Some(rest)) = (parts.next(), parts.next()) else { return false };
        let is_name = |b: &u8| b.is_ascii_alphanumeric() || !b.is_ascii() || matches!(b, b' ' | b'_' | b'-' | b'.' | b'@' | b'%');
        if rest.contains(quote) || !value.iter().all(is_name) { return false; }
        let start = rest.iter().position(|b| !b.is_ascii_whitespace() && *b != b')').unwrap_or(rest.len());
        match rest.get(start..) {
            Some([b'-', b'-', tail @ ..]) => tail.iter().all(|b| matches!(b, b'-' | b'+') || b.is_ascii_whitespace()),
            // `5' #` and `55" #` are sizes.
            Some([b'#', tail @ ..]) => tail.trim_ascii().is_empty() && !input.first().is_some_and(u8::is_ascii_digit),
            Some(b"/*") => true,
            _ => false,
        }
    })
}

/// `"Story Points" > 3`: trackers put the name of a field in double quotes if it has several words. On
/// the other side is a number, a word or another string, because `"a b" = "a b"` is always true.
pub(super) fn is_field_name(input: &[u8], start: usize, end: usize) -> bool {
    let string = input.get(start..end).unwrap_or(&[]);
    let Some(name) = string.strip_prefix(b"\"").and_then(|s| s.strip_suffix(b"\"")) else { return false };
    let starts_word = |b: &u8| b.is_ascii_alphabetic() || !b.is_ascii();
    let is_name = |b: &u8| b.is_ascii_alphanumeric() || !b.is_ascii() || matches!(b, b' ' | b'_' | b'-' | b'[' | b']');
    if !name.iter().all(is_name) || name.split(|b| *b == b' ').filter(|word| word.first().is_some_and(starts_word)).count() < 2 {
        return false;
    }
    let behind = input.get(end..).unwrap_or(&[]).trim_ascii_start();
    let operator = behind.iter().position(|b| !matches!(b, b'=' | b'<' | b'>' | b'!')).unwrap_or(behind.len());
    let value = behind.get(operator..).unwrap_or(&[]).trim_ascii_start();
    let is_same = value.get(..string.len()).is_some_and(|other| other.eq_ignore_ascii_case(string));
    operator > 0 && !is_same && value.first().is_some_and(|b| *b == b'"' || b.is_ascii_alphanumeric())
}
