//! What the words in front of a word or a number say about it.

use super::xss_shell_lexer::eq_ci;

/// Where databases keep functions. Whatever else stands in front of a dot is an object or a module.
const SCHEMAS: &[&[u8]] = &[
    b"sys", b"pg", b"pg_catalog", b"public", b"mysql", b"dbo", b"master", b"information_schema", b"performance_schema",
];

/// How far in front of a number one of these words, and the blanks behind it, may stand.
const MAX_GAP_BYTES: usize = 24;

const COUNTING: &[&[u8]] = &[b"limit", b"offset", b"top", b"where", b"having", b"div", b"mod"];

/// `time` in front of `.sleep`, but not the `1` of `1.sleep`.
pub(super) fn qualifier(input: &[u8], word_at: usize) -> Option<&[u8]> {
    let name = last_word(input.get(..word_at)?.strip_suffix(b".")?);
    name.first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_').then_some(name)
}

/// `time.sleep(5)` and `Thread.sleep(1000)` belong to a program.
pub(super) fn is_method(word: &[u8], qualifier: Option<&[u8]>) -> bool {
    (eq_ci(word, b"sleep") || eq_ci(word, b"benchmark")) && qualifier.is_some_and(|name| !SCHEMAS.iter().any(|schema| eq_ci(name, schema)))
}

/// `limit 2016` is no year.
pub(super) fn counts_rows(input: &[u8], number_at: usize) -> bool {
    let before = input.get(..number_at).unwrap_or(&[]);
    // Few bytes are enough for these words. With `2016$2016$…` each number would go back to the start.
    let near = before.get(before.len().saturating_sub(MAX_GAP_BYTES)..).unwrap_or(before).trim_ascii_end();
    let word = last_word(near);
    COUNTING.iter().any(|name| eq_ci(word, name))
}

fn last_word(text: &[u8]) -> &[u8] {
    let len = text.iter().rev().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')).count();
    text.get(text.len() - len..).unwrap_or(&[])
}
