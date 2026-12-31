use super::byte_flags::{F_DQUOTE, F_SQUOTE};
use super::sqli_dialect::{Conditional, Dialect, Disputed, in_each_dialect};
use super::sqli_grammar::match_sqli_tokens;
use super::sqli_probes::{caret_joins_a_value, ends_in_comment, is_asking_call, is_field_name};
use super::sqli_shape::{cut_off_expression, may_start_number};
use super::sqli_tokens::{SqlTok, TokTag, TokenRing, number_tag};
use super::sqli_words::{counts_rows, is_method, qualifier};
use super::xss_shell_lexer::eq_ci;

/// Detects high-precision grammatical SQL injection across raw and quote-break parse contexts.
pub(super) fn detect_syntactic_sqli(input: &[u8], flags: u16) -> Option<&'static str> {
    if input.len() < 4 { return None; }
    let (has_single, has_double) = (flags & F_SQUOTE != 0, flags & F_DQUOTE != 0);
    if (has_single || has_double) && ends_in_comment(input) { return Some("sqli:cut_off_query"); }
    in_each_dialect(|dialect, met| {
        let scan = |initial_quote| scan_context(input, dialect, met, initial_quote);
        scan(None)
            .or_else(|| has_single.then(|| scan(Some(b'\''))).flatten())
            .or_else(|| has_double.then(|| scan(Some(b'"'))).flatten())
    })
    .or_else(|| (has_single || has_double || may_start_number(input)).then(|| cut_off_expression(input)).flatten())
}

fn scan_context(input: &[u8], dialect: Dialect, met: &Disputed, initial_quote: Option<u8>) -> Option<&'static str> {
    let mut ring = TokenRing::new(initial_quote.is_some());
    let (mut i, mut in_conditional) = (0usize, false);
    let (mut last_number, mut word): (&[u8], &[u8]) = (&[], &[]);

    if let Some(q) = initial_quote {
        i = closing_quote(input, 0, q).unwrap_or(input.len());
        ring.push(SqlTok::String, TokTag::None);
        ring.caret_joins = caret_joins_a_value(input.get(i..).unwrap_or(&[]), q);
    }

    while i < input.len() {
        let Some(&b) = input.get(i) else { break };
        if b.is_ascii_whitespace() { i += 1; continue; }
        if in_conditional && b == b'*' && input.get(i + 1) == Some(&b'/') {
            in_conditional = false;
            i += 2;
            continue;
        }
        let (tok, tag, next_i) = if b == b'/' && input.get(i + 1) == Some(&b'*') {
            let entered = Conditional::at(input, i).map(|comment| dialect.enter(comment, input, met));
            let end = match entered {
                Some(Ok(code_at)) => {
                    (i, in_conditional) = (code_at, true);
                    continue;
                }
                Some(Err(end)) => end,
                None => find_block_comment_end(input, i + 2),
            };
            let trailing = input.get(end..).unwrap_or(&[]).iter().all(u8::is_ascii_whitespace);
            (trailing.then_some(SqlTok::Comment), TokTag::Terminator, end)
        } else if dialect.starts_line_comment(input, i, met) {
            let end = skip_to_eol(input, i + 1);
            (Some(SqlTok::Comment), comment_tag(input, i, end), end)
        } else {
            lex_one(input, i)
        };
        // In `/Sing%20and%20Like%20It`, read as it was sent, the numbers belong to the encoding.
        let is_encoded = i.checked_sub(1).and_then(|p| input.get(p)) == Some(&b'%');
        word = input.get(i..next_i).filter(|_| !is_encoded).unwrap_or(&[]);
        i = next_i.max(i + 1);
        if let Some(t) = tok {
            let tag = if t == SqlTok::Number && ring.compares_a_number() && !word.is_empty() && word == last_number { TokTag::SameNumber } else { tag };
            let tag = if dialect.has(tag) { tag } else { TokTag::None };
            if t == SqlTok::Number { last_number = word; }
            if ring.is_full() {
                if let Some(fp) = match_sqli_tokens(&mut ring, input) {
                    return Some(fp);
                }
                ring.slide_tail();
            }
            ring.push(t, tag);
        }
    }
    look_at_end(&mut ring, input, word, initial_quote);
    match_sqli_tokens(&mut ring, input)
}

/// Tells a comment that cuts off the rest of a statement (`users-- -`, `users-- wXyZ` as sqlmap
/// writes it) from a dash or hash in text (`list -- see below`, `order #4`) and from a line of
/// its own (`---`, a mail signature).
fn comment_tag(input: &[u8], start: usize, end: usize) -> TokTag {
    // Where `--` needs a blank, the comment starts with the last two dashes of `---`, and the text in front of all.
    let dashes = input.get(..=start).filter(|text| text.ends_with(b"-")).map_or(0, |text| text.iter().rev().take_while(|c| **c == b'-').count());
    let start = start + 1 - dashes.max(1);
    let before = input.get(..start).unwrap_or(&[]).iter().rev().find(|c| !matches!(c, b' ' | b'\t'));
    let body = input.get(start + 1..end).unwrap_or(&[]);
    let words = body.iter().filter(|c| c.is_ascii_alphanumeric() || !c.is_ascii()).count();
    // `users-- wXyZ`: no space in front of the dashes, then one word.
    let tagged = !start.checked_sub(1).and_then(|p| input.get(p)).is_some_and(u8::is_ascii_whitespace)
        && matches!(body, [b'-', b' ' | b'\t', tail @ ..] if !tail.trim_ascii().iter().any(u8::is_ascii_whitespace));
    // Behind a `|` stands the cell of a table, because no statement ends there.
    if (words <= usize::from(body.starts_with(b"-")) || tagged) && before.is_some_and(|c| !matches!(c, b'\n' | b'|')) { TokTag::Terminator } else { TokTag::None }
}

fn lex_one(input: &[u8], i: usize) -> (Option<SqlTok>, TokTag, usize) {
    let Some(&b) = input.get(i) else { return (None, TokTag::None, i) };
    match b {
        b'\'' | b'"' => {
            let j = closing_quote(input, i + 1, b).unwrap_or(input.len());
            (Some(SqlTok::String), if is_field_name(input, i, j) { TokTag::FieldName } else { TokTag::None }, j)
        }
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
        b'0'..=b'9' => {
            let j = consume_number(input, i);
            let tag = number_tag(input.get(i..j));
            (Some(SqlTok::Number), if tag == TokTag::Year && counts_rows(input, i) { TokTag::None } else { tag }, j)
        }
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
    if tok != SqlTok::Ident || tag != TokTag::None {
        return (Some(tok), tag, j);
    }
    if is_database_package(word, input.get(j..).unwrap_or(&[])) {
        return (Some(SqlTok::Func), TokTag::HighRiskFunc, j);
    }
    let qualifier = qualifier(input, i);
    let mut k = j;
    while input.get(k).is_some_and(u8::is_ascii_whitespace) { k += 1; }
    if input.get(k) == Some(&b'(') {
        let ftag = if [b"pg_sleep".as_slice(), b"extractvalue", b"updatexml", b"load_file"]
            .iter()
            .any(|p| eq_ci(word, p))
        {
            TokTag::HighRiskFunc
        } else if is_method(word, qualifier) {
            TokTag::None
        } else if eq_ci(word, b"sleep") {
            TokTag::SleepFunc
        } else if eq_ci(word, b"benchmark") {
            TokTag::BenchFunc
        } else if is_asking_call(word) {
            TokTag::AskingFunc
        } else {
            TokTag::None
        };
        return (Some(SqlTok::Func), ftag, j);
    }
    (Some(tok), if qualifier.is_some() { TokTag::Member } else { tag }, j)
}

/// `dbms_pipe.receive_message(…)` in Oracle and `xp_cmdshell '…'` in SQL Server.
fn is_database_package(word: &[u8], after: &[u8]) -> bool {
    let Some(&first) = word.first() else { return false };
    if word.len() < 8 || !matches!(first | 0x20, b'd' | b'u' | b'x') {
        return false;
    }
    let is = |names: &[&[u8]]| names.iter().any(|n| eq_ci(word, n));
    (after.first() == Some(&b'.') && is(&[b"dbms_pipe", b"dbms_lock", b"dbms_ldap", b"utl_inaddr", b"utl_http"]))
        || (after.trim_ascii_start().first() == Some(&b'\'') && is(&[b"xp_cmdshell", b"xp_dirtree"]))
}

fn classify_word(w: &[u8]) -> (SqlTok, TokTag) {
    let Some(&first) = w.first() else { return (SqlTok::Ident, TokTag::None) };
    match (w.len(), first | 0x20) {
        (2, b'b') if eq_ci(w, b"by") => (SqlTok::Ident, TokTag::By),
        (2, b'o') if eq_ci(w, b"or") => (SqlTok::LogicOp, TokTag::None),
        (3, b'a') if eq_ci(w, b"and") => (SqlTok::LogicOp, TokTag::None),
        (3, b'a') if eq_ci(w, b"all") => (SqlTok::Keyword, TokTag::All),
        (3, b'n') if eq_ci(w, b"not") => (SqlTok::Keyword, TokTag::Not),
        (3, b's') if eq_ci(w, b"set") => (SqlTok::Keyword, TokTag::Set),
        (3, b'x') if eq_ci(w, b"xor") => (SqlTok::LogicOp, TokTag::Xor),
        (4, b'c') if eq_ci(w, b"case") => (SqlTok::Ident, TokTag::Case),
        (4, b'd') if eq_ci(w, b"drop") => (SqlTok::Keyword, TokTag::StackedVerb),
        (4, b'e') if eq_ci(w, b"exec") => (SqlTok::Keyword, TokTag::StackedVerb),
        (4, b'f') if eq_ci(w, b"from") => (SqlTok::Keyword, TokTag::From),
        (4, b'i') if eq_ci(w, b"into") => (SqlTok::Keyword, TokTag::Into),
        (4, b'l') if eq_ci(w, b"like") => (SqlTok::CompOp, TokTag::Like),
        (4, b'n') if eq_ci(w, b"null") => (SqlTok::Keyword, TokTag::BoolLit),
        (4, b't') if eq_ci(w, b"true") => (SqlTok::Keyword, TokTag::BoolLit),
        (4, b'w') if eq_ci(w, b"when") => (SqlTok::Ident, TokTag::When),
        (5, b'd') if eq_ci(w, b"delay") => (SqlTok::Keyword, TokTag::Delay),
        (5, b'f') if eq_ci(w, b"false") => (SqlTok::Keyword, TokTag::BoolLit),
        (5, b'g') if eq_ci(w, b"group") => (SqlTok::Ident, TokTag::Order),
        (5, b'i') if eq_ci(w, b"index") => (SqlTok::Keyword, TokTag::TableObj),
        (5, b'o') if eq_ci(w, b"order") => (SqlTok::Ident, TokTag::Order),
        (5, b'r') if eq_ci(w, b"rlike") => (SqlTok::CompOp, TokTag::None),
        (5, b't') if eq_ci(w, b"table") => (SqlTok::Keyword, TokTag::TableObj),
        (5, b'u') if eq_ci(w, b"union") => (SqlTok::Union, TokTag::None),
        (6, b'd') if eq_ci(w, b"delete") => (SqlTok::Keyword, TokTag::StackedVerb),
        (6, b'i') if eq_ci(w, b"insert") => (SqlTok::Keyword, TokTag::StackedVerb),
        (6, b'r') if eq_ci(w, b"regexp") => (SqlTok::CompOp, TokTag::None),
        (6, b's') if eq_ci(w, b"select") => (SqlTok::Select, TokTag::None),
        (6, b's') if eq_ci(w, b"schema") => (SqlTok::Keyword, TokTag::TableObj),
        (6, b'u') if eq_ci(w, b"update") => (SqlTok::Keyword, TokTag::StackedVerb),
        (7, b'd') if eq_ci(w, b"declare") => (SqlTok::Keyword, TokTag::StackedVerb),
        (7, b'e') if eq_ci(w, b"execute") => (SqlTok::Keyword, TokTag::StackedVerb),
        (7, b'o') if eq_ci(w, b"outfile") => (SqlTok::Keyword, TokTag::Outfile),
        (7, b'w') if eq_ci(w, b"waitfor") => (SqlTok::Keyword, TokTag::Waitfor),
        (8, b'd') if eq_ci(w, b"distinct") => (SqlTok::Keyword, TokTag::All),
        (8, b'd') if eq_ci(w, b"dumpfile") => (SqlTok::Keyword, TokTag::Outfile),
        (8, b'd') if eq_ci(w, b"database") => (SqlTok::Keyword, TokTag::TableObj),
        (8, b't') if eq_ci(w, b"truncate") => (SqlTok::Keyword, TokTag::StackedVerb),
        _ => (SqlTok::Ident, TokTag::None),
    }
}

/// Notes what `last`, the end of the input, says about the whole. Inlined, it slows down the loop over the tokens.
#[inline(never)]
fn look_at_end(ring: &mut TokenRing, input: &[u8], last: &[u8], initial_quote: Option<u8>) {
    ring.ends_open = initial_quote.is_some_and(|quote| last.first() == Some(&quote) && leaves_open(ring, input, last, quote));
    ring.has_remark = last.starts_with(b"/*") && last.iter().any(u8::is_ascii_alphabetic);
}

/// Whether the input ends in a value whose closing quote is missing. `the dogs' and cats like 'em` has none, nor
/// has `$sql .= "' or name='" . $name`, a program in which other quotes enclose the whole.
fn leaves_open(ring: &TokenRing, input: &[u8], string: &[u8], quote: u8) -> bool {
    if closing_quote(string, 1, quote).is_some() { return false; }
    let other = if quote == b'"' { b'\'' } else { b'"' };
    let value = closing_quote(input, 0, quote).and_then(|end| input.get(..end - 1)).unwrap_or(&[]);
    if string.get(1) == Some(&other) && value.last() == Some(&other) { return false; }
    let before = |n: usize| ring.len.checked_sub(n).map(|k| ring.tag(k));
    before(2) != Some(TokTag::Like) || before(3) == Some(TokTag::Not) || string.iter().any(|b| matches!(b, b'%' | b'_'))
}

/// Where the string goes on behind its closing quote.
pub(super) fn closing_quote(input: &[u8], mut i: usize, quote: u8) -> Option<usize> {
    while let Some(&c) = input.get(i) {
        if quote == b'"' && c == b'\\' && input.get(i + 1).is_some() { i += 2; continue; }
        if c == quote {
            if input.get(i + 1) == Some(&quote) { i += 2; continue; }
            return Some(i + 1);
        }
        i += 1;
    }
    None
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

pub(super) fn find_block_comment_end(input: &[u8], i: usize) -> usize {
    let body = input.get(i..).unwrap_or(&[]);
    body.windows(2).position(|w| w == b"*/").map_or(input.len(), |p| i + p + 2)
}

pub(super) fn skip_to_eol(input: &[u8], mut i: usize) -> usize {
    while let Some(&c) = input.get(i) { i += 1; if c == b'\n' { break; } }
    i
}
