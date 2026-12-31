use super::byte_flags::{F_DOLLAR, F_LBRACE};
use super::xxe_ssti_nosqli::NOSQL_OPERATORS;

/// Detects inline JSON-encoded NoSQL operator payloads inside string/query values
/// (e.g. `{"$ne": null}`, `{"$regex": ".*"}`, `{"$where": "sleep(5000)"}`).
///
/// A GraphQL query declares its variables in the same form, `query P($first: Int!, $where: W)`.
/// They stand between round brackets and have a type for a value.
pub(super) fn detect_syntactic_nosqli_value(input: &[u8], flags: u16) -> Option<&'static str> {
    if input.len() < 7 || (flags & (F_DOLLAR | F_LBRACE)) != (F_DOLLAR | F_LBRACE) {
        return None;
    }
    // One bit for each open bracket, the innermost one last, set if it is round.
    let mut open = 0u64;
    for (pos, &b) in input.iter().enumerate() {
        match b {
            b'(' => open = open << 1 | 1,
            b'{' | b'[' => open <<= 1,
            b')' | b'}' | b']' => open >>= 1,
            b'$' if is_operator_key(input, pos, open & 1 == 1) => return Some("nosqli:json_operator"),
            _ => {}
        }
    }
    None
}

/// Whether an operator in the place of a key starts at `pos`, with or without quotes.
fn is_operator_key(input: &[u8], pos: usize, in_round_brackets: bool) -> bool {
    let text = input.get(pos..).unwrap_or(&[]);
    let len = 1 + text.iter().skip(1).take_while(|b| b.is_ascii_alphabetic()).count();
    let Some((name, after)) = text.split_at_checked(len) else { return false };
    if !NOSQL_OPERATORS.contains(&name) {
        return false;
    }
    let after = after.trim_ascii_start();
    match (pos.checked_sub(1).and_then(|p| input.get(p)), after) {
        (Some(b'"' | b'\''), [b'"' | b'\'', rest @ ..]) => rest.trim_ascii_start().starts_with(b":"),
        (Some(b'{' | b',' | b' ' | b'\t' | b'\n' | b'\r' | 0x0c), [b':', value @ ..]) => {
            // `$mod:ident` is a macro of Rust.
            !(in_round_brackets && is_graphql_type(value)) && name != b"$mod"
        }
        _ => false,
    }
}

/// `Int!`, `[ID!]!` or `ProductWhereInput = {…}`, but not a literal or an expression of JavaScript.
fn is_graphql_type(value: &[u8]) -> bool {
    let is_name = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let start = value.iter().position(|b| !b.is_ascii_whitespace() && *b != b'[').unwrap_or(value.len());
    let value = value.get(start..).unwrap_or(&[]);
    let (name, after) = value.split_at(value.iter().position(|b| !is_name(b)).unwrap_or(value.len()));
    let literals: [&[u8]; 6] = [b"null", b"true", b"false", b"undefined", b"NaN", b"Infinity"];
    name.first().is_some_and(|b| !b.is_ascii_digit())
        && !literals.contains(&name)
        && matches!(
            after.trim_ascii_start().first(),
            // A backslash starts an escaped line break in JSON that is read as text.
            None | Some(b'!' | b']' | b',' | b')' | b'=' | b'$' | b'@' | b'#' | b'\\')
        )
}
