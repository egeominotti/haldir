//! Request paths as an audit log may show them: enough to judge an event, no secrets.

use super::{MAX_DECODE_PASSES, MAX_PATH_BYTES, percent_decode_once};
use crate::canary::STATELESS_TOKEN_B64_LEN;

/// Longest path [`audit_safe_path`] returns, in bytes.
pub const MAX_AUDIT_PATH_BYTES: usize = 256;

/// Replaces every part of a path that may hold a token or personal data.
pub const AUDIT_PATH_REDACTED: &str = "[redacted]";

const TRUNCATED: &str = "...";

/// Renders an untrusted request path (or absolute URL) for an audit log.
///
/// - drops scheme, host, userinfo, query string and fragment
/// - replaces `name=value` values, `;` parameters and segments that look like a token, an e-mail
///   address or a long number with [`AUDIT_PATH_REDACTED`], looking through nested
///   percent-encoding; a segment that cannot be decoded is replaced too
/// - replaces control, whitespace and other non-printable characters with `_`
/// - returns at most [`MAX_AUDIT_PATH_BYTES`] bytes, ending in `...` when something was cut
///
/// The token rules are heuristics: short codes and plain names in a path stay readable.
pub fn audit_safe_path(raw: &str) -> String {
    let no_query = raw.split(['?', '#']).next().unwrap_or_default();
    let path = match no_query.split_once("://") {
        Some((scheme, rest)) if !scheme.contains('/') => rest.find('/').map_or("/", |i| &rest[i..]),
        _ => no_query,
    };
    let (path, mut truncated) = if path.len() > MAX_PATH_BYTES {
        let head = &path[..path.floor_char_boundary(MAX_PATH_BYTES)];
        // The last segment may be half a token that no longer looks like one.
        (head.rfind('/').map_or("", |i| &head[..=i]), true)
    } else {
        (path, false)
    };

    let mut out = String::new();
    for (idx, segment) in path.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        push_segment(&mut out, segment);
        if out.len() > MAX_AUDIT_PATH_BYTES {
            truncated = true;
            break;
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    if truncated {
        let keep = out.len().min(MAX_AUDIT_PATH_BYTES - TRUNCATED.len());
        out.truncate(out.floor_char_boundary(keep));
        out.push_str(TRUNCATED);
    }
    out
}

fn push_segment(out: &mut String, segment: &str) {
    let (name, delimiter, has_value) = match segment.find(['=', ';']) {
        Some(i) => (&segment[..i], &segment[i..=i], i + 1 < segment.len()),
        None => (segment, "", false),
    };
    if is_sensitive(name) {
        out.push_str(AUDIT_PATH_REDACTED);
        return;
    }
    let printable = |c: char| c.is_ascii_graphic() || (!c.is_ascii() && c.is_alphanumeric());
    out.extend(name.chars().map(|c| if printable(c) { c } else { '_' }));
    out.push_str(delimiter);
    if has_value {
        out.push_str(AUDIT_PATH_REDACTED);
    }
}

fn is_sensitive(segment: &str) -> bool {
    let decoded;
    let bytes = if segment.contains('%') {
        match fully_decode(segment) {
            Some(plain) => decoded = plain,
            None => return true,
        }
        decoded.as_slice()
    } else {
        segment.as_bytes()
    };
    bytes.iter().any(|b| matches!(b, b'@' | b'=' | b';' | b'?' | b'#'))
        || bytes.split(|b| !b.is_ascii_alphanumeric()).any(looks_like_token)
        || bytes.split(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))).any(looks_like_base64url)
}

fn fully_decode(segment: &str) -> Option<Vec<u8>> {
    let mut current = segment.as_bytes().to_vec();
    for _ in 0..MAX_DECODE_PASSES {
        let (next, changed) = percent_decode_once(&current).ok()?;
        if !changed {
            return Some(current);
        }
        current = next;
    }
    None
}

/// `word` is one alphanumeric run, so slugs (`red-shoes-42`) are judged word by word.
fn looks_like_token(word: &[u8]) -> bool {
    let digits = word.iter().filter(|b| b.is_ascii_digit()).count();
    let count_pairs = |pred: fn(u8, u8) -> bool| {
        word.iter().zip(word.iter().skip(1)).filter(|&(&a, &b)| pred(a, b)).count()
    };
    match word.len() {
        24.. => true,
        len if digits == len => len >= 9,
        len if digits > 0 => {
            len >= 16
                || (len >= 8 && count_pairs(|a, b| a.is_ascii_digit() != b.is_ascii_digit()) >= 2)
        }
        len => len >= 12 && count_pairs(|a, b| a.is_ascii_lowercase() && b.is_ascii_uppercase()) >= 4,
    }
}

/// Random base64url mixes upper case, lower case and digits in most neighbouring pairs, also when
/// `-` and `_` cut it into short words. The capital that starts a word (`Red-Shoes`) is not a mix.
/// Five in a million random texts of 34 characters have fewer of these pairs than asked for here. What is exactly as long as
/// a canary token needs only two: of 1.2 billion tokens three stay readable, and 10 more names in 100,000 are hidden.
fn looks_like_base64url(run: &[u8]) -> bool {
    let class = |b: u8| match b {
        b'0'..=b'9' => 1u8,
        b'A'..=b'Z' => 2,
        b'a'..=b'z' => 3,
        _ => 0,
    };
    let (mut mixed, mut before, mut last) = (0usize, 0u8, 0u8);
    for current in run.iter().map(|&b| class(b)) {
        let starts_word = before == 0 && last == 2 && current == 3;
        if last != 0 && current != 0 && last != current && !starts_word {
            mixed = mixed.saturating_add(1);
        }
        (before, last) = (last, current);
    }
    run.len() >= 20 && mixed.saturating_mul(6) >= run.len() || run.len() == STATELESS_TOKEN_B64_LEN && mixed >= 2
}
