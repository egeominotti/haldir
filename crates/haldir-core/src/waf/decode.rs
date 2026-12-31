use crate::canonical::MAX_DECODE_PASSES;

pub(super) const STACK_DECODE_BYTES: usize = 512;
/// How far a query, one cookie or another header value is read, as far as the largest body prefix.
pub const MAX_FIELD_SCAN_BYTES: usize = 65_536;
const MAX_PERCENT_PASSES: usize = 3;

/// Decodes up to 3 percent-encoding passes (and `+` -> space on pass 1 if enabled) into a
/// bounded stack or reusable heap buffer. Borrows `raw` zero-copy when no decoding is needed.
///
/// This is only the last form of a value. A scan for payloads needs [`visit_percent_forms`].
pub(super) fn decode_percent_3pass<'a>(
    raw: &'a [u8],
    plus_as_space: bool,
    max_bytes: usize,
    stack: &'a mut [u8; STACK_DECODE_BYTES],
    scratch: &'a mut Vec<u8>,
) -> &'a [u8] {
    let prefix = raw.get(..raw.len().min(max_bytes)).unwrap_or(raw);
    if !prefix.iter().any(|&b| b == b'%' || (plus_as_space && b == b'+')) {
        return prefix;
    }
    let buf = copy_to_buffer(prefix, stack, scratch);
    let mut len = buf.len();
    for pass in 0..MAX_PERCENT_PASSES {
        let Some(slice) = buf.get_mut(..len) else { break };
        let (next_len, changed) = decode_pass_in_place(slice, pass == 0 && plus_as_space);
        len = next_len;
        if !changed || !buf.get(..len).is_some_and(|s| s.contains(&b'%')) {
            break;
        }
    }
    buf.get(..len).unwrap_or(&[])
}

/// Calls `visit` with each form of `raw` that a backend may work on: as sent, and after each of up
/// to 3 passes of percent-decoding. A `form_encoded` value starts with the first pass, which every
/// backend does, and which also turns `+` into a space.
///
/// The last form alone is not enough: `1%23 union select 2` is `1 % 23 UNION ...` to a database, and
/// decoded once too often it is a number and a comment.
pub(super) fn visit_percent_forms<T>(
    raw: &[u8],
    form_encoded: bool,
    max_bytes: usize,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
    mut visit: impl FnMut(&[u8]) -> Option<T>,
) -> Option<T> {
    let prefix = raw.get(..raw.len().min(max_bytes)).unwrap_or(raw);
    if !has_escape(prefix) && !(form_encoded && prefix.contains(&b'+')) {
        return visit(prefix);
    }
    // JSON is often sent as a form by mistake, and read as it is. An encoded form has none of these.
    let is_encoded_form = form_encoded && !prefix.iter().any(|b| matches!(b, b' ' | b'"' | b'<' | b'>'));
    if !is_encoded_form && let Some(found) = visit(prefix) {
        return Some(found);
    }
    let buf = copy_to_buffer(prefix, stack, scratch);
    let mut len = buf.len();
    for pass in 1..=MAX_PERCENT_PASSES {
        (len, _) = decode_pass_in_place(buf.get_mut(..len)?, pass == 1 && form_encoded);
        let form = buf.get(..len)?;
        let is_last = pass == MAX_PERCENT_PASSES || !has_escape(form);
        let found = visit(form);
        if found.is_some() || is_last {
            return found;
        }
    }
    None
}

fn has_escape(text: &[u8]) -> bool {
    text.contains(&b'%') && text.windows(3).any(|w| matches!(w, [b'%', high, low] if high.is_ascii_hexdigit() && low.is_ascii_hexdigit()))
}

fn copy_to_buffer<'a>(
    prefix: &[u8],
    stack: &'a mut [u8; STACK_DECODE_BYTES],
    scratch: &'a mut Vec<u8>,
) -> &'a mut [u8] {
    if let Some(dst) = stack.get_mut(..prefix.len()) {
        dst.copy_from_slice(prefix);
        return dst;
    }
    scratch.clear();
    scratch.extend_from_slice(prefix);
    scratch.as_mut_slice()
}

fn decode_pass_in_place(buf: &mut [u8], plus_as_space: bool) -> (usize, bool) {
    let (mut i, mut out, mut changed) = (0usize, 0usize, false);
    while i < buf.len() {
        let Some(b) = buf.get(i).copied() else { break };
        let decoded = if b == b'%'
            && let (Some(h), Some(l)) = (buf.get(i + 1).copied(), buf.get(i + 2).copied())
            && let (Some(hi), Some(lo)) = (hex_nibble(h), hex_nibble(l))
        {
            changed = true;
            i = i.saturating_add(3);
            (hi << 4) | lo
        } else {
            i = i.saturating_add(1);
            if plus_as_space && b == b'+' { b' ' } else { b }
        };
        if let Some(slot) = buf.get_mut(out) {
            *slot = decoded;
            out = out.saturating_add(1);
        }
    }
    (out, changed)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Visits every string of a JSON text with its escapes decoded, and whether it is an object key.
///
/// One linear pass over the literals instead of a parsed tree: it also reads documents that are cut
/// off or deeply nested, both values of a repeated key, and any number of nodes.
pub(super) fn visit_json_strings<T, F>(body: &[u8], mut visit: F) -> Option<T>
where
    F: FnMut(&[u8], bool) -> Option<T>,
{
    let mut text = Vec::new();
    let mut rest = body;
    while let Some(open) = rest.iter().position(|&b| b == b'"') {
        rest = decode_json_string(rest.get(open + 1..).unwrap_or(&[]), &mut text);
        let is_key = rest.trim_ascii_start().first() == Some(&b':');
        if let Some(found) = visit(&text, is_key) {
            return Some(found);
        }
    }
    None
}

/// Decodes the JSON string that starts at `rest` into `text` and returns what follows its closing
/// quote. Malformed escapes are kept as they are, and a missing closing quote is no error.
fn decode_json_string<'a>(mut rest: &'a [u8], text: &mut Vec<u8>) -> &'a [u8] {
    text.clear();
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        if b == b'"' {
            break;
        }
        if b != b'\\' {
            text.push(b);
            continue;
        }
        let Some((&escape, tail)) = rest.split_first() else { break };
        if let Some(unit) = json_unicode_escape(rest) {
            rest = rest.get(5..).unwrap_or(&[]);
            let low = rest.strip_prefix(b"\\").and_then(json_unicode_escape);
            let low = low.filter(|l| (0xd800..0xdc00).contains(&unit) && (0xdc00..0xe000).contains(l));
            if low.is_some() {
                rest = rest.get(6..).unwrap_or(&[]);
            }
            for ch in char::decode_utf16([Some(unit), low].into_iter().flatten()) {
                let ch = ch.unwrap_or(char::REPLACEMENT_CHARACTER);
                text.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
            }
            continue;
        }
        rest = tail;
        text.push(match escape {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'b' => 0x08,
            b'f' => 0x0c,
            other => other,
        });
    }
    rest
}

/// The UTF-16 unit of the `uXXXX` at the start of `s`.
fn json_unicode_escape(s: &[u8]) -> Option<u16> {
    let hex = s.strip_prefix(b"u")?.get(..4)?;
    hex.iter().try_fold(0u16, |unit, &b| Some((unit << 4) | u16::from(hex_nibble(b)?)))
}

/// Splits an RFC 6265 `Cookie` header into values while rejoining injected `; ...` fragments
/// that do not begin a valid `<cookie-name>=` pair (zero FP on normal cookies, catches `;` attacks).
pub(super) fn visit_cookie_values<T, F>(raw: &str, mut visit: F) -> Option<T>
where
    F: FnMut(&[u8]) -> Option<T>,
{
    let (mut borrowed, mut owned, mut use_owned) = (None::<&str>, String::new(), false);
    for seg in raw.split(';') {
        let trimmed = seg.trim_start_matches([' ', '\t']);
        let pair = trimmed.split_once('=').filter(|(k, _)| {
            !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        });
        if let Some((_, v)) = pair {
            if use_owned {
                if let Some(found) = visit(owned.as_bytes()) { return Some(found); }
                owned.clear();
                use_owned = false;
            } else if let Some(b) = borrowed.take() && let Some(found) = visit(b.as_bytes()) {
                return Some(found);
            }
            let end = v.floor_char_boundary(v.len().min(MAX_FIELD_SCAN_BYTES));
            borrowed = Some(&v[..end]);
        } else if !use_owned && borrowed.is_none() {
            let end = seg.floor_char_boundary(seg.len().min(MAX_FIELD_SCAN_BYTES));
            borrowed = Some(&seg[..end]);
        } else {
            if !use_owned {
                if let Some(b) = borrowed.take() { owned.push_str(b); }
                use_owned = true;
            }
            if owned.len() < MAX_FIELD_SCAN_BYTES { owned.push(';'); }
            let rem = MAX_FIELD_SCAN_BYTES.saturating_sub(owned.len());
            owned.push_str(&seg[..seg.floor_char_boundary(seg.len().min(rem))]);
        }
    }
    if use_owned { visit(owned.as_bytes()) } else { borrowed.and_then(|b| visit(b.as_bytes())) }
}

pub(super) fn content_type<'a>(headers: &'a [(&'a str, &'a str)]) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| *v)
}

pub(super) fn content_type_mime<'a>(headers: &'a [(&'a str, &'a str)]) -> Option<&'a str> {
    content_type(headers).map(|v| v.split(';').next().unwrap_or(v).trim())
}

pub(super) fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.get(s.len() - suffix.len()..).is_some_and(|t| t.eq_ignore_ascii_case(suffix))
}

pub(super) fn has_raw_or_encoded_backslash(raw: &str) -> bool {
    raw.as_bytes().contains(&b'\\') || contains_encoded_backslash(raw)
}

fn contains_encoded_backslash(raw: &str) -> bool {
    let b = raw.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c != b'%' { continue; }
        let (mut p, mut n) = (i.saturating_add(1), 0u8);
        while n < 4 && b.get(p..p.saturating_add(2)) == Some(b"25") { p = p.saturating_add(2); n += 1; }
        let s1 = if b.get(p) == Some(&b'5') { 1usize }
            else if n > 0 && b.get(p..p.saturating_add(3)) == Some(b"%35") { 3 } else { continue };
        let q = p.saturating_add(s1);
        if b.get(q).is_some_and(|x| x.eq_ignore_ascii_case(&b'c'))
            || (n > 0 && b.get(q..q.saturating_add(3)).is_some_and(|s| s.eq_ignore_ascii_case(b"%63") || s.eq_ignore_ascii_case(b"%43")))
        { return true; }
    }
    false
}

pub use super::binary_body::is_binary_mime;

fn any_path_form(raw_path: &str, check: impl Fn(&[u8]) -> bool) -> bool {
    if check(raw_path.as_bytes()) { return true; }
    if !raw_path.contains('%') { return false; }
    let (mut stack, mut scratch) = ([0u8; STACK_DECODE_BYTES], Vec::new());
    let path = copy_to_buffer(raw_path.as_bytes(), &mut stack, &mut scratch);
    let mut len = path.len();
    for _ in 0..MAX_DECODE_PASSES {
        let Some(form) = path.get_mut(..len) else { return false };
        let (next, changed) = decode_pass_in_place(form, false);
        len = next;
        if path.get(..len).is_some_and(&check) { return true; }
        if !changed { return false; }
    }
    false
}

/// Whether a segment of the path is `.` or `..` at any level of decoding. Servers decode it one to several
/// times before they resolve these, or never, so nobody can tell which path the application gets.
///
/// Servlet containers drop `;params` from each segment before that: `..;` goes up there and `;x` is an empty
/// segment, while elsewhere both are plain names.
pub(super) fn has_dot_segment(raw_path: &str) -> bool {
    any_path_form(raw_path, |path| {
        path.split(|&b| b == b'/').any(|segment| {
            let end = segment.iter().position(|&b| b == b';');
            let name = segment.get(..end.unwrap_or(segment.len())).unwrap_or(segment);
            matches!(name, b"." | b"..") || (end.is_some() && name.is_empty())
        })
    })
}

/// Whether the path contains a percent-encoded `/` (`%2f`/`%2F`) across up to `MAX_DECODE_PASSES` passes.
pub(super) fn has_encoded_slash(raw_path: &str) -> bool {
    raw_path.contains('%')
        && any_path_form(raw_path, |path| path.windows(3).any(|w| w.eq_ignore_ascii_case(b"%2f")))
}
