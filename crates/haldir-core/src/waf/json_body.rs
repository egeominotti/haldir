//! Bodies and single values in JSON. Read as plain text, the escapes of their strings hide a payload.

use super::binary_body::{inspect_text, is_binary, is_control};
use super::decode::{STACK_DECODE_BYTES, visit_json_strings};
use super::path_text::is_plain;
use super::xxe_ssti_nosqli::is_nosql_operator_key;
use super::{WafFinding, WafFindingKind, detect_in_text, inspect_slice};
use crate::policy::WafConfig;

pub(super) fn inspect_json_body(
    cfg: &WafConfig,
    body: &[u8],
    limit: usize,
    location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    // Compressed data under this label is no JSON.
    let is_json = !is_binary(body) || starts_like_json(body);
    let found = inspect_json_strings(cfg, if is_json { body } else { &[] }, location, stack, scratch);
    if found.is_some() || serde_json::from_slice::<serde::de::IgnoredAny>(body).is_ok() {
        return found;
    }
    // Cut off by `limit`, or only labelled as JSON: a payload may also stand outside the strings.
    inspect_text(cfg, body, limit, location, stack, scratch)
}

/// Reads the strings of a body that is JSON although its label does not say so. A control character
/// ends every JSON document, so of data in front of which JSON stands only that is read.
pub(super) fn inspect_unlabelled_json(
    cfg: &WafConfig,
    body: &[u8],
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    let document = body.split(|b| is_control(*b)).next().filter(|text| starts_like_json(text))?;
    inspect_json_strings(cfg, document, "body", stack, scratch)
}

/// Whether a body under the label of a picture or an archive may be JSON all the same: its first character
/// opens an object or an array, in any coding of the text. `None` if that has not come yet. Many backends
/// parse JSON without a look at the label.
pub fn opens_json(start: &[u8]) -> Option<bool> {
    let is_in_front = |b: &u8| b.is_ascii_whitespace() || matches!(b, 0 | 0xef | 0xbb | 0xbf | 0xfe | 0xff);
    start.iter().find(|b| !is_in_front(b)).map(|b| matches!(b, b'{' | b'['))
}

/// Reads such a body only if it goes on like JSON. RTF starts with `{` as well.
pub(super) fn inspect_mislabelled_json(
    cfg: &WafConfig,
    body: &[u8],
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    let text = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body).trim_ascii_start();
    let is_json = match text.split_first() {
        Some((b'{', inside)) => inside.trim_ascii_start().starts_with(b"\""),
        Some((b'[', inside)) => matches!(inside.trim_ascii_start(), [b'"' | b'[' | b'{' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n', ..]),
        _ => false,
    };
    if is_json { inspect_unlabelled_json(cfg, body, stack, scratch) } else { None }
}

/// Runs the detectors on the strings of a value that is JSON itself: `variables` in the address of a
/// GraphQL query, `payload` of a webhook, a cookie. Without a backslash the value hides nothing.
pub(super) fn detect_in_json_value(cfg: &WafConfig, value: &[u8]) -> Option<(WafFindingKind, &'static str)> {
    if !starts_like_json(value) || !value.contains(&b'\\') {
        return None;
    }
    visit_json_strings(value, |s, is_key| {
        let operator = if is_key { operator_key(cfg, s) } else { None };
        operator.or_else(|| if is_key && is_plain(s) { None } else { detect_in_text(cfg, s, false) })
    })
}

fn operator_key(cfg: &WafConfig, key: &[u8]) -> Option<(WafFindingKind, &'static str)> {
    let is_operator = std::str::from_utf8(key).is_ok_and(is_nosql_operator_key);
    (cfg.syntactic_nosqli && is_operator).then_some((WafFindingKind::SyntacticNosqli, "nosqli:json_operator"))
}

/// A document that holds a string starts with one of these, and a JSON parser accepts nothing else.
fn starts_like_json(body: &[u8]) -> bool {
    let text = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body).trim_ascii_start();
    matches!(text, [b'{' | b'[' | b'"', ..])
}

fn inspect_json_strings(
    cfg: &WafConfig,
    body: &[u8],
    location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    visit_json_strings(body, |s, is_key| {
        if is_key && let Some((kind, fingerprint)) = operator_key(cfg, s) {
            return Some(WafFinding { kind, fingerprint, location });
        }
        // An application that puts the names of its columns together takes them from here.
        if is_key && is_plain(s) { None } else { inspect_slice(cfg, s, false, body.len(), location, stack, scratch) }
    })
}
