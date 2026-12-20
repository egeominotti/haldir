pub(super) const STACK_DECODE_BYTES: usize = 512;
pub(super) const MAX_FIELD_SCAN_BYTES: usize = 8192;
const MAX_PERCENT_PASSES: usize = 3;
const MAX_JSON_NODES: usize = 2048;

/// Decodes up to 3 percent-encoding passes (and `+` -> space on pass 1 if enabled) into a
/// bounded stack or reusable heap buffer. Borrows `raw` zero-copy when no decoding is needed.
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
    let buf: &mut [u8] = if prefix.len() <= STACK_DECODE_BYTES {
        let len = prefix.len();
        if let Some(dst) = stack.get_mut(..len) {
            dst.copy_from_slice(prefix);
        }
        stack.get_mut(..len).unwrap_or(&mut [])
    } else {
        scratch.clear();
        scratch.extend_from_slice(prefix);
        scratch.as_mut_slice()
    };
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

/// Iteratively visits all object keys and string leaves inside a parsed JSON tree
/// (bounded to 2048 nodes). `visit_key` runs on every object key before descending.
pub(super) fn walk_json_keys_and_strings<T, FK, FS>(
    root: &serde_json::Value,
    mut visit_key: FK,
    mut visit_str: FS,
) -> Option<T>
where
    FK: FnMut(&str) -> Option<T>,
    FS: FnMut(&str) -> Option<T>,
{
    let mut work = vec![root];
    let mut visited = 0usize;
    while let Some(node) = work.pop() {
        if visited >= MAX_JSON_NODES {
            break;
        }
        visited = visited.saturating_add(1);
        match node {
            serde_json::Value::String(s) => {
                if let Some(found) = visit_str(s) {
                    return Some(found);
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr.iter().rev() {
                    if work.len() < MAX_JSON_NODES {
                        work.push(item);
                    }
                }
            }
            serde_json::Value::Object(map) => {
                for (key, val) in map {
                    if let Some(found) = visit_key(key) {
                        return Some(found);
                    }
                    if work.len() < MAX_JSON_NODES {
                        work.push(val);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Splits an RFC 6265 `Cookie` header into values while rejoining injected `; ...` fragments
/// that do not begin a valid `<cookie-name>=` pair (zero FP on normal cookies, catches `;` attacks).
pub(super) fn visit_cookie_values<T, F>(raw: &str, mut visit: F) -> Option<T>
where
    F: FnMut(&[u8]) -> Option<T>,
{
    let mut cur = String::new();
    let mut active = false;
    for seg in raw.split(';') {
        let trimmed = seg.trim_start_matches([' ', '\t']);
        let is_pair = trimmed.split_once('=').is_some_and(|(k, _)| {
            !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        });
        if is_pair {
            if active && let Some(found) = visit(cur.as_bytes()) {
                return Some(found);
            }
            cur.clear();
            if let Some((_, v)) = trimmed.split_once('=') {
                let end = v.floor_char_boundary(v.len().min(MAX_FIELD_SCAN_BYTES));
                cur.push_str(&v[..end]);
            }
            active = true;
        } else {
            if active && cur.len() < MAX_FIELD_SCAN_BYTES {
                cur.push(';');
            }
            let rem = MAX_FIELD_SCAN_BYTES.saturating_sub(cur.len());
            let end = seg.floor_char_boundary(seg.len().min(rem));
            cur.push_str(&seg[..end]);
            active = true;
        }
    }
    if active { visit(cur.as_bytes()) } else { None }
}

pub(super) fn content_type_mime<'a>(headers: &'a [(&'a str, &'a str)]) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.split(';').next().unwrap_or(v).trim())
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

pub(super) fn is_binary_mime(mime: &str) -> bool {
    let b = mime.as_bytes();
    let starts_ci = |p: &[u8]| b.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
    let is_svg = b.windows(3).any(|w| w.eq_ignore_ascii_case(b"svg"));
    (starts_ci(b"image/") && !is_svg)
        || starts_ci(b"audio/")
        || starts_ci(b"video/")
        || starts_ci(b"font/")
        || mime.eq_ignore_ascii_case("application/octet-stream")
        || mime.eq_ignore_ascii_case("application/pdf")
        || mime.eq_ignore_ascii_case("application/zip")
        || mime.eq_ignore_ascii_case("application/gzip")
}
