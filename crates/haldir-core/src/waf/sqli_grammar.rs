use super::sqli_lexer::{SqlTok, TokTag, TokenRing};

/// Evaluates grammatical SQLi fingerprints over a bounded `[SqlTok; 32]` token ring.
pub(super) fn match_sqli_tokens(r: &TokenRing, quote_broken: bool) -> Option<&'static str> {
    for i in 0..r.len {
        let Some(tok) = r.tok(i) else { continue };
        let tag = r.tag(i);
        if tok == SqlTok::Union {
            let mut j = skip_comments(r, i + 1);
            if r.tag(j) == TokTag::All {
                j = skip_comments(r, j + 1);
            }
            if r.tok(j) == Some(SqlTok::LParen) {
                j = skip_comments(r, j + 1);
            }
            if r.tok(j) == Some(SqlTok::Select) {
                return Some("sqli:union_select");
            }
        }
        if tok == SqlTok::Func && tag == TokTag::HighRiskFunc {
            return Some("sqli:time_error_func");
        }
        if tok == SqlTok::Func && tag == TokTag::SleepFunc {
            let sql_prev = i.checked_sub(1).and_then(|p| r.tok(p)).is_some_and(|p| {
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
            let num_arg = r.tok(i + 1) == Some(SqlTok::LParen)
                && matches!(r.tok(i + 2), Some(SqlTok::Number | SqlTok::Func));
            if sql_prev || num_arg {
                return Some("sqli:time_error_func");
            }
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
    }
    if matches_boolean_tautology(r, quote_broken) {
        return Some("sqli:boolean_tautology");
    }
    None
}

fn matches_stacked_query(r: &TokenRing, semi: usize, quote_broken: bool) -> bool {
    let next = skip_comments(r, semi + 1);
    let is_verb = r.tok(next) == Some(SqlTok::Select)
        || matches!(r.tag(next), TokTag::StackedVerb | TokTag::Waitfor);
    if !is_verb {
        return false;
    }
    if quote_broken && (semi == 1 || (semi == 2 && r.tok(1) == Some(SqlTok::RParen))) {
        return true;
    }
    let after = skip_comments(r, next + 1);
    if r.tok(next) == Some(SqlTok::Select) {
        return matches!(
            r.tok(after),
            Some(SqlTok::Number | SqlTok::Func | SqlTok::Var | SqlTok::String)
        ) || (after..r.len).any(|k| r.tag(k) == TokTag::From);
    }
    matches!(
        r.tag(after),
        TokTag::TableObj | TokTag::Into | TokTag::From | TokTag::Delay
    ) || r.tok(after) == Some(SqlTok::Var)
        || (r.tok(after) == Some(SqlTok::Ident) && r.tag(after + 1) == TokTag::Set)
}

fn matches_boolean_tautology(r: &TokenRing, quote_broken: bool) -> bool {
    for start in 0..r.len {
        let Some(first) = r.tok(start) else { continue };
        let allowed = if quote_broken {
            start == 0 && first == SqlTok::String
        } else {
            first == SqlTok::String || (start == 0 && first == SqlTok::Number)
        };
        if !allowed {
            continue;
        }
        if tautology_after(r, start, quote_broken) {
            return true;
        }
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
    let is_xor = r.tag(idx) == TokTag::Xor;
    let mut lhs = skip_comments(r, idx + 1);
    while r.tok(lhs) == Some(SqlTok::LParen) || r.tag(lhs) == TokTag::Not {
        lhs = skip_comments(r, lhs + 1);
    }
    if r.tok(lhs) == Some(SqlTok::Select) {
        return true;
    }
    if quote_broken && is_xor && is_atom(r, lhs) {
        return true;
    }
    if is_atom(r, lhs) {
        let mut op = lhs + 1;
        while r.tok(op) == Some(SqlTok::RParen) {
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
            return true;
        }
    }
    quote_broken
        && r.tok(lhs) == Some(SqlTok::Ident)
        && r.tok(lhs + 1) == Some(SqlTok::CompOp)
        && r.tok(lhs + 2) == Some(SqlTok::Ident)
        && r.tok(lhs + 3) == Some(SqlTok::Comment)
}

fn skip_comments(r: &TokenRing, mut i: usize) -> usize {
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
