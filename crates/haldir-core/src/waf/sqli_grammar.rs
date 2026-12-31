use super::sqli_probes::{asks_with_call, match_probe};
use super::sqli_stacked::matches_stacked_query;
use super::sqli_tokens::{SqlTok, TokTag, TokenRing, is_only_words};

/// Evaluates grammatical SQLi fingerprints over a bounded `[SqlTok; 32]` token ring.
pub(super) fn match_sqli_tokens(r: &mut TokenRing, input: &[u8]) -> Option<&'static str> {
    if !r.has_trigger {
        return None;
    }
    let quote_broken = r.quoted && r.dropped.is_none();
    if r.open_stack && (0..r.len).any(|k| r.tag(k) == TokTag::Terminator) {
        return Some("sqli:stacked_query");
    }
    if r.open_union {
        match r.tok(skip_to_select(r, 0)) {
            Some(SqlTok::Select) => return Some("sqli:union_select"),
            next => r.open_union = next.is_none(),
        }
    }
    for i in 0..r.len {
        let Some(tok) = r.tok(i) else { continue };
        let tag = r.tag(i);
        if tok == SqlTok::Union {
            let next = skip_to_select(r, i + 1);
            if r.tok(next) == Some(SqlTok::Select) && !is_union_in_text(r, i, input) {
                return Some("sqli:union_select");
            }
            r.open_union |= r.tok(next).is_none() && r.is_leaving(i);
        }
        if tok == SqlTok::Func && tag == TokTag::HighRiskFunc {
            return Some("sqli:time_error_func");
        }
        if (tag == TokTag::SleepFunc && is_sleep_call(r, i)) || (tag == TokTag::BenchFunc && is_benchmark_call(r, i)) {
            return Some("sqli:time_error_func");
        }
        if tag == TokTag::Waitfor && r.tag(skip_comments(r, i + 1)) == TokTag::Delay {
            return Some("sqli:time_error_func");
        }
        if tag == TokTag::Into && r.tag(skip_comments(r, i + 1)) == TokTag::Outfile {
            return Some("sqli:time_error_func");
        }
        if tok == SqlTok::Semicolon && matches_stacked_query(r, i, quote_broken) {
            return Some("sqli:stacked_query");
        }
        if let Some(found) = match_probe(r, i) { return Some(found); }
    }
    if matches_boolean_tautology(r, quote_broken) {
        return Some("sqli:boolean_tautology");
    }
    None
}

/// `European Union Select Committee 2016`: only words from start to end. A database takes no column without
/// a `from`, and what does without one (a number, a call, a variable) is no word. A year is part of the title
/// only behind another word of it.
fn is_union_in_text(r: &TokenRing, union: usize, input: &[u8]) -> bool {
    let is_word = |k: usize| r.tok(k) == Some(SqlTok::Ident);
    !r.quoted && r.dropped.is_none() && !r.is_full()
        && is_word(0)
        && (0..r.len).all(|k| k == union || k == union + 1 || is_word(k) || (r.tag(k) == TokTag::Year && k > union + 2))
        && is_only_words(input)
}

/// What follows `union`: `all` or `distinct`, and any number of parentheses.
fn skip_to_select(r: &TokenRing, mut i: usize) -> usize {
    while matches!(r.tok(i), Some(SqlTok::Comment | SqlTok::LParen)) || r.tag(i) == TokTag::All { i += 1; }
    i
}

/// A call written like code: `(` touches the name and no word stands in front. In text a space
/// comes first: `exercise and sleep (at least 7 hours)`.
fn is_glued_call(r: &TokenRing, func: usize) -> bool {
    r.tag(func + 1) == TokTag::GluedParen
        && r.prev(func).is_some_and(|p| !matches!(p, SqlTok::Ident | SqlTok::Keyword))
}

fn is_sleep_call(r: &TokenRing, func: usize) -> bool {
    let sql_prev = r.prev(func).is_some_and(|p| {
        matches!(
            p,
            SqlTok::LogicOp
                | SqlTok::Select
                | SqlTok::Semicolon
                | SqlTok::LParen
                | SqlTok::Comma
                | SqlTok::CompOp
        )
    });
    let mut arg = func + 1;
    while r.tok(arg) == Some(SqlTok::LParen) { arg += 1; }
    match r.tok(arg) {
        // `and sleep(id)` and `1-sleep(5 div 1)`, but not `retry().sleep(delay)`.
        _ if sql_prev && is_glued_call(r, func) => true,
        Some(SqlTok::Number) if is_glued_call(r, func) => true,
        // `The Big Sleep (1946)`
        _ if r.tag(arg) == TokTag::Year && r.tag(func + 1) != TokTag::GluedParen
            && r.tok(arg + 1) == Some(SqlTok::RParen)
            && matches!(r.prev(func), None | Some(SqlTok::Ident)) => false,
        // An argument that is longer than the ring is no text either.
        None => r.is_leaving(func),
        Some(SqlTok::Number) => {
            while r.tok(arg) == Some(SqlTok::Number) { arg += 1; }
            match r.tok(arg) {
                Some(SqlTok::RParen | SqlTok::CompOp | SqlTok::Comment) => true,
                None => r.is_leaving(func),
                _ => r.tag(arg) == TokTag::Caret,
            }
        }
        Some(SqlTok::Func) => true,
        Some(SqlTok::Select | SqlTok::Var | SqlTok::String) => sql_prev,
        _ => false,
    }
}

/// Matches `benchmark(count, expr)` but not `benchmark (2024)` or `benchmark (10,000 requests)`.
fn is_benchmark_call(r: &TokenRing, func: usize) -> bool {
    let glued_call = is_glued_call(r, func);
    let (mut depth, mut operands) = (0usize, false);
    for k in func + 1..r.len {
        match r.tok(k) {
            Some(SqlTok::LParen) => depth += 1,
            Some(SqlTok::RParen) if depth <= 1 => return false,
            Some(SqlTok::RParen) => depth -= 1,
            Some(SqlTok::Comma) => {
                return glued_call || match r.tok(k + 1) {
                    None => r.is_leaving(func),
                    Some(SqlTok::Ident | SqlTok::Keyword) => false,
                    // `then benchmark(9999999,1)`
                    Some(SqlTok::Number) => {
                        r.tag(func + 1) == TokTag::GluedParen && r.tok(k + 2) == Some(SqlTok::RParen)
                    }
                    _ => true,
                };
            }
            Some(SqlTok::Ident | SqlTok::Keyword) if !glued_call => return false,
            // `benchmark(benchmark(` is no argument yet.
            Some(SqlTok::Func) => {}
            _ => operands = true,
        }
    }
    operands && r.is_leaving(func)
}

fn matches_boolean_tautology(r: &TokenRing, quote_broken: bool) -> bool {
    // While only operands came before, the input still reads as one expression (`1-0 or 1=1`).
    let mut lead = r.lead;
    for start in 0..r.len {
        let allowed = match r.tok(start) {
            Some(SqlTok::String) => lead || !quote_broken,
            Some(SqlTok::Number) => lead,
            _ => false,
        };
        if allowed && tautology_after(r, start, quote_broken) {
            return true;
        }
        lead = lead && r.is_operand(start);
    }
    false
}

fn tautology_after(r: &TokenRing, start: usize, quote_broken: bool) -> bool {
    let mut idx = start + 1;
    while r.tok(idx) == Some(SqlTok::RParen) {
        idx += 1;
    }
    idx = skip_comments(r, idx);
    if r.tok(idx) != Some(SqlTok::LogicOp) {
        return false;
    }
    // After other operands, `5+4^2=21` is arithmetic and `2-3 or 4 -- as you like` is text.
    let strict = r.prev(start).is_some() && (quote_broken || r.tok(start) == Some(SqlTok::Number));
    if r.tag(idx) == TokTag::Caret && (strict || (quote_broken && !r.caret_joins)) { return false; }
    let is_xor = matches!(r.tag(idx), TokTag::Xor | TokTag::Caret);
    let mut lhs = skip_comments(r, idx + 1);
    let mut opened = false;
    while r.tok(lhs) == Some(SqlTok::LParen) || r.tag(lhs) == TokTag::Not {
        opened |= r.tok(lhs) == Some(SqlTok::LParen);
        lhs = skip_comments(r, lhs + 1);
    }
    // Without the parenthesis it is text: `Click "Settings" and select "Privacy"`.
    if (opened && r.tok(lhs) == Some(SqlTok::Select)) || asks_with_call(r, lhs) {
        return true;
    }
    // `2^3=8` is arithmetic as well.
    if !quote_broken && r.tag(idx) == TokTag::Caret && r.tok(lhs) == Some(SqlTok::Number) { return false; }
    if quote_broken && is_xor && !strict && is_atom(r, lhs) {
        return true;
    }
    // `status = "In Progress" AND "Story Points" > 3`: a comparison went before, and no quote is broken.
    let in_search = !quote_broken && !opened && r.tag(lhs) == TokTag::FieldName
        && r.tok(start) == Some(SqlTok::String)
        && matches!(r.prev(start), Some(SqlTok::CompOp | SqlTok::Comma | SqlTok::LParen));
    if is_atom(r, lhs) && !in_search {
        let mut op = lhs + 1;
        // `or 2+872-872-1=0+0+0+1`
        while r.tok(op) == Some(SqlTok::RParen) || (r.tok(lhs) == Some(SqlTok::Number) && r.tok(op) == Some(SqlTok::Number)) {
            op += 1;
        }
        if r.tok(op) == Some(SqlTok::CompOp) {
            let mut rhs = skip_comments(r, op + 1);
            while r.tok(rhs) == Some(SqlTok::LParen) || r.tag(rhs) == TokTag::Not {
                rhs = skip_comments(r, rhs + 1);
            }
            if is_atom(r, rhs) {
                return true;
            }
        }
        if r.tok(op) == Some(SqlTok::Comment) && r.tok(lhs) != Some(SqlTok::String) {
            // Behind plain numbers it can be a remark: `3 or 4 -- whichever you have in stock`.
            return (quote_broken && !strict) || r.tag(op) == TokTag::Terminator;
        }
    }
    if quote_broken { return cuts_off_after_columns(r, lhs, strict); }
    r.tok(start) == Some(SqlTok::Number) && r.tag(idx) != TokTag::Caret && !r.has_remark && cuts_off_after_columns(r, lhs, true)
}

/// `admin' or username='admin'-- -` and `x' or u.id>0 limit 1#`: whatever is compared, the rest of the
/// query is cut off, or its quote closes the last string: `x' or name='x`. Behind a number (`1 or id>0#`) only
/// a comment directly behind the comparison tells.
fn cuts_off_after_columns(r: &TokenRing, mut column: usize, strict: bool) -> bool {
    loop {
        while matches!(r.tok(column), Some(SqlTok::LParen | SqlTok::Comment)) || r.tag(column) == TokTag::Not { column += 1; }
        if r.tok(column) != Some(SqlTok::Ident) { return false; }
        let mut op = skip_comments(r, column + 1);
        while matches!(r.tag(op), TokTag::Member | TokTag::Not) { op += 1; }
        if r.tok(op) != Some(SqlTok::CompOp) { return false; }
        let mut end = skip_comments(r, op + 1);
        while r.tok(end) == Some(SqlTok::LParen) { end += 1; }
        if r.ends_open && end + 1 == r.len { return true; }
        let is_column = r.tok(end) == Some(SqlTok::Ident);
        if !is_column && !is_atom(r, end) { return false; }
        end += 1;
        while r.tok(end) == Some(SqlTok::RParen) { end += 1; }
        if r.tag(end) == TokTag::Terminator || (!strict && r.tok(end) == Some(SqlTok::Comment)) { return true; }
        if r.quoted && !is_column && (end..r.len).any(|k| r.tag(k) == TokTag::Terminator) { return true; }
        end = skip_comments(r, end);
        if r.tok(end) != Some(SqlTok::LogicOp) { return false; }
        column = end + 1;
    }
}

pub(super) fn skip_comments(r: &TokenRing, mut i: usize) -> usize {
    while r.tok(i) == Some(SqlTok::Comment) {
        i += 1;
    }
    i
}

fn is_atom(r: &TokenRing, idx: usize) -> bool {
    matches!(
        r.tok(idx),
        Some(SqlTok::String | SqlTok::Number | SqlTok::Var | SqlTok::Func)
    ) || r.tag(idx) == TokTag::BoolLit
}
