//! `x' or 1 is not null-- -`: the input breaks out of a quote or stands behind a number, a logical operator and
//! any expression follow, and the rest of the statement is cut off. Conditions that are true cannot be listed, so
//! this asks for the shape. Two plain words side by side are no expression, and end most texts at once.

mod expression;
mod parts;
mod vocabulary;

use self::expression::Expression;
use self::parts::{Cut, Part, Parts};
use super::sqli_dialect::in_each_dialect;
use super::sqli_lexer::closing_quote;

/// How much of an expression only stands in code.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Weight {
    /// Nothing but words, as in `id` or `id is id`.
    Words,
    /// Numbers, strings and arithmetic, which texts have as well.
    Values,
    /// What no text has: `=`, `is null`, `in (1,2)`, `glob`, `length(`.
    Code,
}

pub(super) fn may_start_number(input: &[u8]) -> bool {
    input.first().is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'0'..=b'9' | b'(' | b'-' | b'+' | b'.'))
}

/// Reads the input as the end of a string, and as a number.
#[cold]
pub(super) fn cut_off_expression(input: &[u8]) -> Option<&'static str> {
    let starts_number = input.iter().find(|b| !(b.is_ascii_whitespace() || matches!(b, b'(' | b'-' | b'+'))).is_some_and(|b| b.is_ascii_digit() || *b == b'.');
    let behind = b"'\"".map(|quote| closing_quote(input, 0, quote).map(|at| (at, quote)));
    in_each_dialect(|dialect, met| {
        let is_found = (starts_number && follows_number(Parts { input, at: 0, dialect, met }))
            || behind.iter().flatten().any(|&(at, quote)| follows_quote(Parts { input, at, dialect, met }, input.get(..at - 1).unwrap_or(&[]), quote));
        is_found.then_some("sqli:boolean_tautology")
    })
}

fn follows_quote(mut parts: Parts, value: &[u8], quote: u8) -> bool {
    let is_text = ends_like_text(value, parts.input.get(value.len() + 1..).unwrap_or(&[]));
    // `nothin' or nothing --`, `l' or la --`
    let is_word = value != b"x" && value.iter().any(|b| b.is_ascii_alphabetic() || !b.is_ascii());
    let mut expression = Expression::behind_an_operand();
    loop {
        let part = parts.next();
        match part {
            Part::End(cut) => {
                if !expression.is_complete() { return false; }
                // MySQL runs what stands in front of the `;` before it looks at the rest.
                let Some(cut) = cut else {
                    return expression.is_statement() && expression.starts_with_logic && match expression.weight() {
                        Weight::Code => true,
                        Weight::Values => !is_text,
                        Weight::Words => false,
                    };
                };
                let is_plain = words_in(cut) == 0;
                let is_end = expression.has_limit || expression.has_range || is_no_dash(cut);
                // `--x`
                let is_tag = words_in(cut) == 1 && !cut.comment.get(if cut.comment.starts_with(b"#") { 1 } else { 2 }).is_some_and(u8::is_ascii_whitespace);
                return match expression.weight() {
                    Weight::Code => expression.starts_with_logic || is_plain,
                    Weight::Values => !is_text || (is_plain && (is_end || expression.is_statement())),
                    Weight::Words => expression.starts_with_logic && ((is_plain && (is_end || !(is_text || is_word))) || (is_tag && !(is_text || is_word))),
                };
            }
            // The quote of the application closes it.
            Part::OpenText(open, content) => return open == quote && !is_program(value, content, quote) && expression.takes_open_text(content, is_text),
            part => if !expression.push(part) { return false; },
        }
    }
}

fn follows_number(mut parts: Parts) -> bool {
    let mut expression = Expression::empty();
    loop {
        match parts.next() {
            Part::End(None) => return expression.is_complete() && expression.is_sure(),
            Part::End(Some(cut)) => {
                // `or 1--x`, but not `1 or 2--maybe`.
                let is_tag = cut.is_glued && cut.comment.trim_ascii_end().len() <= 4;
                // `1 or 2` with a heading or a signature under it.
                let is_rule = cut.is_own_line && !is_no_dash(cut) && cut.comment.iter().all(|b| *b == b'-' || b.is_ascii_whitespace());
                let is_remark = is_rule || words_in(cut) > usize::from(is_tag);
                let is_end = expression.has_limit || expression.has_range || is_no_dash(cut);
                return expression.is_complete() && (expression.is_sure() || (!is_remark && match expression.weight() {
                    Weight::Code => true,
                    Weight::Values => !expression.has_names || is_end || expression.is_statement(),
                    Weight::Words => is_end,
                }));
            }
            Part::OpenText(..) => return false,
            part => if !expression.push(part) { return false; },
        }
    }
}

fn words_in(cut: Cut) -> usize {
    cut.comment.split(|b| b.is_ascii_whitespace()).filter(|word| word.iter().any(|b| b.is_ascii_alphanumeric() || !b.is_ascii())).count()
}

/// `-- -`, `--+`, `/*` and `; --` stand in no text, `--` and `#` do.
fn is_no_dash(cut: Cut) -> bool {
    let comment = cut.comment.trim_ascii();
    comment.starts_with(b"/*") || matches!(comment, [b'-', b'-', b'+' | 1..=8, ..] | [b'-', b'-', b' ' | b'\t', b'-' | b'+', ..])
}

/// Whether the quote is more likely an apostrophe or a unit: `the dogs' or cats`, `55" or bigger`, `nothin' or`,
/// `médaille d'or`.
fn ends_like_text(value: &[u8], behind: &[u8]) -> bool {
    let word = value.rsplit(|b| b.is_ascii_whitespace() || *b == b'\'').next().unwrap_or(value);
    let is_letter = |b: &u8| b.is_ascii_alphabetic() || !b.is_ascii();
    let is_word = word.len() > 1 && word.iter().all(is_letter);
    let is_size = !word.is_empty() && value.len() > 1 && word.iter().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b','));
    let is_elided = matches!(word, [.., b'd' | b'D' | b'l' | b'L']) && word.len() == 1 && behind.first().is_some_and(is_letter);
    is_elided || is_size || (is_word && matches!(word.last(), Some(b's' | b'S' | b'x' | b'z'))) || value.trim_ascii_start().iter().any(u8::is_ascii_whitespace)
}

/// `$sql .= "' or name='" . $name`: other quotes enclose the whole.
fn is_program(value: &[u8], content: &[u8], quote: u8) -> bool {
    let other = if quote == b'"' { b'\'' } else { b'"' };
    content.first() == Some(&other) && value.last() == Some(&other)
}
