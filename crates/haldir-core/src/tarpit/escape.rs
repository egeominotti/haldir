use std::borrow::Cow;

use super::html_entities::decode_html_entities_lenient_lower;

const MAX_ESCAPE_PASSES: usize = 4;

pub(super) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_safe_decoded_ascii(ch: char) -> bool {
    ch.is_ascii() && (!ch.is_ascii_control() || matches!(ch, '\n' | '\r' | '\t'))
}

fn decode_escape_at(bytes: &[u8], idx: usize) -> Option<(char, usize)> {
    let next = bytes.get(idx.saturating_add(1))?;
    if *next == b'/' {
        return Some(('/', 2));
    }
    if *next == b'\\' {
        return Some(('\\', 2));
    }
    if *next == b'x' {
        let (h0, h1) = (
            bytes.get(idx.saturating_add(2))?,
            bytes.get(idx.saturating_add(3))?,
        );
        let ch = char::from((hex_nibble(*h0)? << 4) | hex_nibble(*h1)?);
        return is_safe_decoded_ascii(ch).then_some((ch.to_ascii_lowercase(), 4));
    }
    if *next == b'u' {
        if bytes.get(idx.saturating_add(2)) == Some(&b'{') {
            return decode_braced_unicode_escape(bytes, idx);
        }
        let (n0, n1, n2, n3) = (
            hex_nibble(*bytes.get(idx.saturating_add(2))?)?,
            hex_nibble(*bytes.get(idx.saturating_add(3))?)?,
            hex_nibble(*bytes.get(idx.saturating_add(4))?)?,
            hex_nibble(*bytes.get(idx.saturating_add(5))?)?,
        );
        let code =
            (u16::from(n0) << 12) | (u16::from(n1) << 8) | (u16::from(n2) << 4) | u16::from(n3);
        let ch = char::from_u32(u32::from(code))?;
        return is_safe_decoded_ascii(ch).then_some((ch.to_ascii_lowercase(), 6));
    }
    None
}

fn decode_braced_unicode_escape(bytes: &[u8], idx: usize) -> Option<(char, usize)> {
    let start = idx.saturating_add(3);
    let tail = bytes.get(start..)?;
    let hex_len = tail.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    if hex_len == 0 || tail.get(hex_len) != Some(&b'}') {
        return None;
    }
    let hex = tail.get(..hex_len)?;
    let zeros = hex.iter().take_while(|&&b| b == b'0').count();
    let sig = hex.get(zeros..)?;
    if sig.len() > 6 {
        return None;
    }
    let mut code = 0u32;
    for &b in sig {
        code = (code << 4) | u32::from(hex_nibble(b)?);
    }
    let ch = char::from_u32(code)?;
    let consumed = 3usize.saturating_add(hex_len).saturating_add(1);
    is_safe_decoded_ascii(ch).then_some((ch.to_ascii_lowercase(), consumed))
}

fn decode_escapes_once(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    let mut idx = 0usize;

    while let Some(&b) = bytes.get(idx) {
        if b != b'\\' {
            if let Some(tail) = input.get(idx..)
                && let Some(rel) = tail.find('\\')
            {
                idx = idx.saturating_add(rel);
                continue;
            }
            break;
        }
        if let Some((ch, consumed)) = decode_escape_at(bytes, idx) {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            if let Some(span) = input.get(copied..idx) {
                buf.push_str(span);
            }
            buf.push(ch);
            idx = idx.saturating_add(consumed);
            copied = idx;
        } else {
            idx = idx.saturating_add(1);
        }
    }

    if let Some(buf) = out.as_mut()
        && let Some(tail) = input.get(copied..)
    {
        buf.push_str(tail);
    }
    out
}

/// HTML names for a blank or for URL and shell punctuation, lowercased like the input.
const BLANK_ENTITIES: [(&str, char); 15] = [
    ("&tab;", '\t'), ("&newline;", '\n'), ("&period;", '.'), ("&commat;", '@'),
    ("&percnt;", '%'), ("&lowbar;", '_'), ("&underbar;", '_'), ("&lpar;", '('),
    ("&num;", '#'), ("&quest;", '?'), ("&lsqb;", '['), ("&lbrack;", '['),
    ("&vert;", '|'), ("&verbar;", '|'), ("&verticalline;", '|'),
];

/// What the text at a `\` or `&` stands for if it is a blank, and how many bytes it takes.
fn blank_at(tail: &str) -> (Option<char>, usize) {
    match tail.as_bytes() {
        [b'\\', b't', ..] => (Some('\t'), 2),
        [b'\\', b'n', ..] => (Some('\n'), 2),
        [b'\\', b'r', ..] => (Some('\r'), 2),
        // An escaped backslash: the letter after it is a letter.
        [b'\\', b'\\', ..] => (None, 2),
        [b'&', ..] => BLANK_ENTITIES
            .iter()
            .find(|(name, _)| tail.starts_with(name))
            .map_or((None, 1), |&(name, ch)| (Some(ch), name.len())),
        _ => (None, 1),
    }
}

#[inline]
fn find_byte_esc(bytes: &[u8], needle: u8) -> Option<usize> {
    #[cfg(not(kani))]
    { memchr::memchr(needle, bytes) }
    #[cfg(kani)]
    { bytes.iter().position(|&b| b == needle) }
}

#[inline]
fn find_bs_or_amp(bytes: &[u8]) -> Option<usize> {
    #[cfg(not(kani))]
    { memchr::memchr2(b'\\', b'&', bytes) }
    #[cfg(kani)]
    { bytes.iter().position(|&b| b == b'\\' || b == b'&') }
}

/// Decodes `\t`, `\n`, `\r` and [`BLANK_ENTITIES`]. The result is checked in addition to the text
/// it came from, so decoding a blank can add a finding but never hide one.
fn decode_blanks_from(
    input: &str,
    next_bs: Option<usize>,
    next_amp: Option<usize>,
) -> Option<String> {
    let first = match (next_bs, next_amp) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => return None,
    };
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let (mut copied, mut idx) = (0usize, first);
    loop {
        let (decoded, len) = blank_at(input.get(idx..).unwrap_or(""));
        let next = idx.saturating_add(len);
        if let Some(ch) = decoded {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(input.get(copied..idx).unwrap_or(""));
            buf.push(ch);
            copied = next;
        }
        let Some(rel) = find_bs_or_amp(bytes.get(next..).unwrap_or(&[])) else { break };
        idx = next.saturating_add(rel);
    }
    if let Some(buf) = out.as_mut() {
        buf.push_str(input.get(copied..).unwrap_or(""));
    }
    out
}

pub(super) fn check_normalized_views<E>(
    lower: &str,
    mut check: impl FnMut(&str) -> Result<(), E>,
) -> Result<(), E> {
    let bytes = lower.as_bytes();
    let (bs0, amp0) = (find_byte_esc(bytes, b'\\'), find_byte_esc(bytes, b'&'));
    if bs0.is_none() && amp0.is_none() {
        return Ok(());
    }
    if let Some(blanks) = decode_blanks_from(lower, bs0, amp0) {
        check(&blanks)?;
    }
    let (mut has_bs, mut has_amp) = (bs0.is_some(), amp0.is_some());
    let mut current = Cow::Borrowed(lower);
    for _ in 0..MAX_ESCAPE_PASSES {
        let mut pass_changed = false;
        if has_amp
            && let Some(decoded) = decode_html_entities_lenient_lower(&current)
        {
            let db = decoded.as_bytes();
            let (d_bs, d_amp) = (find_byte_esc(db, b'\\'), find_byte_esc(db, b'&'));
            check(&decoded)?;
            if let Some(blanks) = decode_blanks_from(&decoded, d_bs, d_amp) {
                check(&blanks)?;
            }
            has_bs = d_bs.is_some();
            has_amp = d_amp.is_some();
            pass_changed = true;
            current = Cow::Owned(decoded);
        }
        if has_bs
            && let Some(next) = decode_escapes_once(&current)
        {
            let nb = next.as_bytes();
            let (n_bs, n_amp) = (find_byte_esc(nb, b'\\'), find_byte_esc(nb, b'&'));
            check(&next)?;
            if let Some(blanks) = decode_blanks_from(&next, n_bs, n_amp) {
                check(&blanks)?;
            }
            has_bs = n_bs.is_some();
            has_amp = n_amp.is_some();
            pass_changed = true;
            current = Cow::Owned(next);
        }
        if !pass_changed {
            break;
        }
    }
    Ok(())
}

#[cfg(kani)]
pub(super) fn normalize_escapes(lower: &str) -> Option<String> {
    let mut last: Option<String> = None;
    let _ = check_normalized_views::<std::convert::Infallible>(lower, |view| {
        last = Some(view.to_owned());
        Ok(())
    });
    last
}
