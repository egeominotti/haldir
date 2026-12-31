use std::borrow::Cow;
use std::ops::Range;

use super::xss_shell_lexer::{eq_ci, match_scheme_ignoring_ctrl, scan_uri_schemes};

const MAX_INNER_VALUE_BYTES: usize = 512;

const DOM_EVENTS: &[&[u8]] = &[
    b"onload", b"onerror", b"onclick", b"ondblclick", b"onmousedown", b"onmouseup",
    b"onmouseover", b"onmousemove", b"onmouseout", b"onmouseenter", b"onmouseleave",
    b"onkeydown", b"onkeyup", b"onkeypress", b"onfocus", b"onfocusin", b"onfocusout",
    b"onblur", b"onchange", b"oninput", b"onsubmit", b"onreset", b"onselect", b"onscroll",
    b"onresize", b"onunload", b"onbeforeunload", b"onhashchange", b"onpopstate", b"ontoggle",
    b"onbeforetoggle", b"onstart", b"onfinish", b"onbounce", b"onshow", b"onbegin", b"onend",
    b"onrepeat", b"onanimationstart", b"onanimationend", b"ontransitionend", b"onpointerdown",
    b"onpointerup", b"onpointerover", b"onpointerenter", b"onpointermove", b"ontouchstart",
    b"ontouchend", b"ondrag", b"ondragstart", b"ondragover", b"ondrop", b"oncopy", b"oncut",
    b"onpaste", b"oncontextmenu", b"onwheel", b"onplay", b"onpause", b"onended", b"oncanplay",
    b"onloadeddata", b"onloadedmetadata", b"oninvalid", b"onmessage", b"onpageshow",
];

/// Attributes whose value a browser follows as a URL.
const URL_ATTRS: &[&[u8]] = &[
    b"href", b"xlink:href", b"src", b"action", b"formaction", b"data", b"to", b"values",
];

/// Named character references for the characters of a scheme and of a call.
const CHAR_REFS: &[(&[u8], u8)] = &[
    (b"colon;", b':'), (b"Tab;", b'\t'), (b"NewLine;", b'\n'), (b"lpar;", b'('), (b"grave;", b'`'),
    (b"DiacriticalGrave;", b'`'), (b"equals;", b'='), (b"lsqb;", b'['), (b"lbrack;", b'['),
];

/// Finds dangerous tags and attributes in time that grows with the length of the input only. A
/// plain `<iframe>` is one of them if `any_frame`.
pub(super) fn scan_html_tags(input: &[u8], any_frame: bool) -> Option<&'static str> {
    let mut read = ReadAttributes::default();
    let mut i = 0usize;
    while i < input.len() {
        if input.get(i) != Some(&b'<') { i += 1; continue; }
        let mut j = i + 1;
        let is_closing = input.get(j) == Some(&b'/');
        if is_closing { j += 1; }
        let start = j;
        while input.get(j).is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b'/' | b'>' | b'<')) { j += 1; }
        let tag = input.get(start..j).unwrap_or(&[]);
        let delim = input.get(j).copied();
        i = j.max(i + 1);
        if !tag.first().is_some_and(u8::is_ascii_alphabetic)
            || !matches!(delim, Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0x0c))
        {
            continue;
        }
        if eq_ci(tag, b"script") { return Some("xss:script_tag"); }
        if is_closing { continue; }
        if any_frame && eq_ci(tag, b"iframe") { return Some("xss:iframe_tag"); }
        if let Some(found) = scan_tag_attributes(input, j, &mut read, false) {
            return Some(found);
        }
    }
    None
}

/// Finds a payload that needs no tag, because the page puts the input into an attribute of its own:
/// `" onfocus=alert(1) autofocus="`. The first quote of either kind closes that attribute.
pub(super) fn scan_attribute_breakout(input: &[u8]) -> Option<&'static str> {
    b"\"'".iter().find_map(|quote| {
        let behind = input.iter().position(|c| c == quote)? + 1;
        scan_tag_attributes(input, behind, &mut ReadAttributes::default(), true)
    })
}

/// Finds a scheme that starts the input and is written with character references, for the page that puts it
/// into a link: `javascript&colon;alert(1)`.
pub(super) fn scan_encoded_scheme(input: &[u8]) -> Option<&'static str> {
    let start = input.get(..MAX_INNER_VALUE_BYTES).unwrap_or(input);
    if !start.contains(&b'&') { return None; }
    let value = decode_char_refs(start);
    if !starts_with_script_scheme(&value) { return None; }
    // A scheme that only appears after decoding character references is never benign prose.
    if !starts_with_script_scheme(start) {
        return Some("xss:uri_scheme");
    }
    scan_uri_schemes(&value)
}

/// What earlier tags of the same input have read. A tag in a value of another one is read as well,
/// because the page around the input can close that value first (`<a b="<img src=x onerror=…>`).
#[derive(Default)]
struct ReadAttributes {
    /// One bit for each byte: whether an attribute that starts there has been read.
    starts: Vec<u64>,
    /// The last value without quotes, from its first byte to its end.
    unquoted: Range<usize>,
}

impl ReadAttributes {
    /// Marks the attribute at `pos` as read and returns `true` if it was not before.
    fn is_new(&mut self, pos: usize, input_len: usize) -> bool {
        if self.starts.is_empty() { self.starts.resize(input_len / 64 + 1, 0); }
        let bit = 1u64 << (pos % 64);
        self.starts.get_mut(pos / 64).is_some_and(|word| {
            let is_new = *word & bit == 0;
            *word |= bit;
            is_new
        })
    }
}

/// Reads attributes from `i` the way a browser does: only the closing quote ends a quoted value, and
/// an `=` where a name is expected starts the name. Returns the fingerprint of the first dangerous one.
/// In `maybe_text`, where no tag is open, a handler has to contain code.
fn scan_tag_attributes(input: &[u8], mut i: usize, read: &mut ReadAttributes, maybe_text: bool) -> Option<&'static str> {
    let end_of = |from: usize, ends: &dyn Fn(u8) -> bool| {
        input.get(from..).and_then(|rest| rest.iter().position(|&c| ends(c))).map_or(input.len(), |n| from + n)
    };
    loop {
        i = end_of(i, &|c| !c.is_ascii_whitespace() && c != b'/');
        // From an attribute that another tag has reached, everything is read the same way again.
        if matches!(input.get(i), None | Some(b'>')) || !read.is_new(i, input.len()) {
            return None;
        }
        let start = i;
        i = end_of(i + 1, &|c| c.is_ascii_whitespace() || matches!(c, b'/' | b'>' | b'='));
        // A quote in a name can close a value of the page around this input: `<b "onerror=…`.
        let name = input.get(start..i).unwrap_or(&[]);
        let attr = name.rsplit(|c| matches!(c, b'\'' | b'"')).next().unwrap_or(name);
        i = end_of(i, &|c| !c.is_ascii_whitespace());
        if input.get(i) != Some(&b'=') { continue; }
        let is_event = attr.get(..2).is_some_and(|p| eq_ci(p, b"on"));
        if is_event && !maybe_text && DOM_EVENTS.iter().any(|&ev| eq_ci(attr, ev)) {
            return Some("xss:event_handler");
        }
        i = end_of(i + 1, &|c| !c.is_ascii_whitespace());
        let is_url = URL_ATTRS.iter().any(|&a| eq_ci(attr, a));
        let value = if let Some(&quote) = input.get(i).filter(|&&c| c == b'\'' || c == b'"') {
            let from = i + 1;
            i = end_of(from, &|c| c == quote);
            let value = input.get(from..i).unwrap_or(&[]);
            i = (i + 1).min(input.len());
            value
        } else if read.unquoted.contains(&i) {
            // The end of a longer value, which had no scheme in it. Only its start has a new meaning.
            let value = input.get(i..read.unquoted.end).unwrap_or(&[]);
            i = read.unquoted.end;
            if is_event && is_unlisted_handler(attr, value) { return Some("xss:event_handler"); }
            if !is_event && !is_url { continue; }
            value.get(..MAX_INNER_VALUE_BYTES).unwrap_or(value)
        } else {
            let from = i;
            i = end_of(from, &|c| c.is_ascii_whitespace() || c == b'>');
            read.unquoted = from..i;
            input.get(from..i).unwrap_or(&[])
        };
        let value = decode_char_refs(value);
        if is_event && is_unlisted_handler(attr, &value) {
            return Some("xss:event_handler");
        }
        if (is_url && starts_with_script_scheme(&value)) || scan_uri_schemes(&value).is_some() {
            return Some("xss:uri_scheme");
        }
    }
}

/// An `on…` name outside `DOM_EVENTS` may be plain data (`<device online="true">`), so its value
/// has to contain what a handler needs to call or assign something.
fn is_unlisted_handler(attr: &[u8], value: &[u8]) -> bool {
    attr.len() >= 5
        && attr.get(..2).is_some_and(|p| eq_ci(p, b"on"))
        && attr.iter().all(u8::is_ascii_alphabetic)
        && value.iter().any(|c| matches!(c, b'(' | b'`' | b'=' | b'['))
}

fn starts_with_script_scheme(value: &[u8]) -> bool {
    let start = value.iter().position(|&c| c > b' ').unwrap_or(0);
    [b"javascript:".as_slice(), b"vbscript:"]
        .iter()
        .any(|s| match_scheme_ignoring_ctrl(value, start, s).is_some())
}

/// Decodes the character references that can hide a scheme or a call in an attribute value.
fn decode_char_refs(value: &[u8]) -> Cow<'_, [u8]> {
    if !value.contains(&b'&') { return Cow::Borrowed(value); }
    let mut out = Vec::with_capacity(value.len());
    let mut rest = value;
    while let Some((&b, tail)) = rest.split_first() {
        let (byte, next) = if b == b'&' { char_ref(tail).unwrap_or((b, tail)) } else { (b, tail) };
        out.push(byte);
        rest = next;
    }
    Cow::Owned(out)
}

/// Parses the reference after `&` and returns its byte and the remaining input.
fn char_ref(s: &[u8]) -> Option<(u8, &[u8])> {
    if let Some(number) = s.strip_prefix(b"#") {
        let (digits, radix) = match number { [b'x' | b'X', hex @ ..] => (hex, 16), _ => (number, 10) };
        let len = digits.iter().take_while(|c| char::from(**c).is_digit(radix)).count();
        let (digits, rest) = digits.split_at_checked(len).filter(|_| len > 0)?;
        let code = digits.iter().filter_map(|c| char::from(*c).to_digit(radix))
            .fold(0u32, |acc, d| acc.saturating_mul(radix).saturating_add(d));
        return Some((u8::try_from(code).ok()?, rest.strip_prefix(b";").unwrap_or(rest)));
    }
    CHAR_REFS.iter().find_map(|&(name, byte)| Some((byte, s.strip_prefix(name)?)))
}
