//! A second statement behind a `;`, and how it is told from the next clause of a text.

use super::sqli_grammar::skip_comments;
use super::sqli_tokens::{SqlTok, TokTag, TokenRing};

pub(super) fn matches_stacked_query(r: &mut TokenRing, semi: usize, quote_broken: bool) -> bool {
    let next = skip_comments(r, semi + 1);
    let is_select = r.tok(next) == Some(SqlTok::Select);
    if !is_select && !matches!(r.tag(next), TokTag::StackedVerb | TokTag::Waitfor) {
        return false;
    }
    if quote_broken && (semi == 1 || (semi == 2 && r.tok(1) == Some(SqlTok::RParen))) {
        return true;
    }
    let after = skip_comments(r, next + 1);
    let is_query = if is_select {
        // `count(*)` and `version()` are no text, `select item(s) from the list` is.
        if r.tag(after + 1) == TokTag::GluedParen && r.tok(after + 2) == Some(SqlTok::RParen) { return true; }
        match r.tok(after) {
            Some(SqlTok::String) if is_label(r, after) => {
                // What makes it a query can still come.
                r.open_stack |= r.is_leaving(semi);
                false
            }
            Some(SqlTok::Number | SqlTok::Func | SqlTok::Var | SqlTok::String) => true,
            _ => (after..r.len).any(|k| r.tag(k) == TokTag::From),
        }
    } else {
        // `drop table`, `waitfor delay` and `declare @x` are no text, whatever comes before.
        if matches!(r.tag(after), TokTag::TableObj | TokTag::Delay) || r.tok(after) == Some(SqlTok::Var) {
            return true;
        }
        matches!(r.tag(after), TokTag::Into | TokTag::From)
            || (r.tok(after) == Some(SqlTok::Ident) && r.tag(after + 1) == TokTag::Set)
    };
    if !is_query || !follows_word(r, semi) { return is_query; }
    // A query injected after a bare column name also has to comment out the rest of the statement.
    if (after..r.len).any(|k| r.tag(k) == TokTag::Terminator) { return true; }
    r.open_stack |= r.is_leaving(semi);
    false
}

/// `true` when `;` ends a clause of text: `Open the app;` or `Open the app (2024);`. A call
/// (`max(price);`) and a `)` that closes the expression around an injected value are SQL.
fn follows_word(r: &TokenRing, semi: usize) -> bool {
    let is_word = |t: Option<SqlTok>| {
        matches!(t, Some(SqlTok::Ident | SqlTok::Keyword | SqlTok::Select | SqlTok::Union | SqlTok::Func))
    };
    if r.prev(semi) != Some(SqlTok::RParen) { return is_word(r.prev(semi)); }
    let mut depth = 0usize;
    for k in (0..semi).rev() {
        match r.tok(k) {
            Some(SqlTok::RParen) => depth += 1,
            Some(SqlTok::LParen) => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth == 0 { return r.tag(k) != TokTag::GluedParen && is_word(r.prev(k)); }
    }
    // Nothing opened it (`1);`), or that has left the ring: then a word in front of it tells.
    !r.lead
}

/// `Go to step 2; select "Bank transfer" and confirm`: a menu, a button or a choice. In a query, a comma,
/// an operator, a call, a comment or a table follows.
fn is_label(r: &TokenRing, string: usize) -> bool {
    let is_text = matches!(
        r.tok(string + 1),
        None | Some(SqlTok::Ident | SqlTok::Keyword | SqlTok::LogicOp | SqlTok::CompOp | SqlTok::Semicolon | SqlTok::RParen)
    );
    is_text && !(string + 1..r.len).any(|k| {
        matches!(r.tok(k), Some(SqlTok::Var | SqlTok::Union | SqlTok::Select))
            || matches!(r.tag(k), TokTag::From | TokTag::Terminator)
            || (r.tok(k) == Some(SqlTok::Func) && r.tag(k + 1) == TokTag::GluedParen)
    })
}
