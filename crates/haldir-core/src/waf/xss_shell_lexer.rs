use std::borrow::Cow;

const MAX_TAG_SCAN_BYTES: usize = 512;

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

/// Pure Sans-IO structural HTML/JS XSS detector (zero regex, 0% FP on prose/math/JSON).
pub(super) fn detect_syntactic_xss(input: &[u8]) -> Option<&'static str> {
    if input.len() < 6 { return None; }
    scan_html_tags(input)
        .or_else(|| scan_uri_schemes(input))
        .or_else(|| scan_js_sink_breakout(input))
}

fn scan_html_tags(input: &[u8]) -> Option<&'static str> {
    // Reading only tags outside the last one read to their real end keeps the scan linear.
    let mut read_to = 0usize;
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
        if tag.is_empty()
            || !tag.first().is_some_and(u8::is_ascii_alphabetic)
            || !matches!(delim, Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0x0c))
        {
            i = j.max(i + 1);
            continue;
        }
        if eq_ci(tag, b"script") { return Some("xss:script_tag"); }
        if !is_closing && eq_ci(tag, b"iframe") { return Some("xss:iframe_tag"); }
        if !is_closing && delim != Some(b'>') {
            let end = if j >= read_to { input.len() } else { (j + MAX_TAG_SCAN_BYTES).min(input.len()) };
            match scan_tag_attributes(input.get(j..end).unwrap_or(&[])) {
                Err(fp) => return Some(fp),
                Ok(len) => read_to = read_to.max(j + len),
            }
        }
        i = j;
    }
    None
}

/// Reads attributes the way a browser does: only the closing quote ends a quoted value, and an
/// `=` where a name is expected starts the name. Returns the length of the attributes, or the
/// fingerprint of the first dangerous one.
fn scan_tag_attributes(slice: &[u8]) -> Result<usize, &'static str> {
    let mut i = 0usize;
    while let Some(&b) = slice.get(i) {
        if b == b'>' { break; }
        if b.is_ascii_whitespace() || b == b'/' { i += 1; continue; }
        let start = i;
        i += 1;
        while slice.get(i).is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b'/' | b'>' | b'=')) { i += 1; }
        // A quote in a name can close a value of the page around this input: `<b "onerror=…`.
        let name = slice.get(start..i).unwrap_or(&[]);
        let attr = name.rsplit(|c| matches!(c, b'\'' | b'"')).next().unwrap_or(name);
        while slice.get(i).is_some_and(u8::is_ascii_whitespace) { i += 1; }
        if slice.get(i) != Some(&b'=') { continue; }
        if DOM_EVENTS.iter().any(|&ev| eq_ci(attr, ev)) {
            return Err("xss:event_handler");
        }
        i += 1;
        while slice.get(i).is_some_and(u8::is_ascii_whitespace) { i += 1; }
        let (val_start, val_end) = if let Some(&q) = slice.get(i).filter(|&&c| c == b'\'' || c == b'"') {
            i += 1;
            let s = i;
            while slice.get(i).is_some_and(|&c| c != q) { i += 1; }
            let e = i;
            if slice.get(i) == Some(&q) { i += 1; }
            (s, e)
        } else {
            let s = i;
            while slice.get(i).is_some_and(|&c| !c.is_ascii_whitespace() && c != b'>') { i += 1; }
            (s, i)
        };
        let value = decode_char_refs(slice.get(val_start..val_end).unwrap_or(&[]));
        if is_unlisted_handler(attr, &value) {
            return Err("xss:event_handler");
        }
        if (URL_ATTRS.iter().any(|&a| eq_ci(attr, a)) && starts_with_script_scheme(&value))
            || scan_uri_schemes(&value).is_some()
        {
            return Err("xss:uri_scheme");
        }
    }
    Ok(i)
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

fn scan_uri_schemes(input: &[u8]) -> Option<&'static str> {
    // End of the text already searched for code, and whether code was found there.
    let mut searched: Option<(usize, bool)> = None;
    for i in 0..input.len() {
        let Some(&b) = input.get(i) else { break };
        if !matches!(b.to_ascii_lowercase(), b'j' | b'v' | b'd')
            || (i > 0 && input.get(i - 1).is_some_and(u8::is_ascii_alphanumeric))
        {
            continue;
        }
        if let Some(after) = match_scheme_ignoring_ctrl(input, i, b"javascript:")
            .or_else(|| match_scheme_ignoring_ctrl(input, i, b"vbscript:"))
        {
            if input.get(after).is_some_and(|c| !c.is_ascii_whitespace()) {
                return Some("xss:uri_scheme");
            }
            // `JavaScript: The Good Parts (2008)` is a title, `javascript: alert(1)` is code.
            let (end, code) = searched.filter(|s| s.0 > after).unwrap_or_else(|| find_glued_code(input, after));
            searched = Some((end, code));
            let quote = i.checked_sub(1).and_then(|p| input.get(p)).filter(|c| matches!(c, b'\'' | b'"'));
            let closed = quote.is_some_and(|q| input.get(after..end).is_some_and(|t| t.contains(q)));
            if code && !closed {
                return Some("xss:uri_scheme");
            }
        }
        if match_scheme_ignoring_ctrl(input, i, b"data:text/html").is_some() {
            return Some("xss:uri_scheme");
        }
    }
    None
}

/// Looks for the first call, index or assignment that touches a name (`alert(`, `a=`) and stops
/// where text would: at the end of a sentence or line, or at a tag. Returns the position and
/// whether it is code. Text puts a space before `(`; `&page=2` is the next parameter of a URL.
fn find_glued_code(input: &[u8], from: usize) -> (usize, bool) {
    let is_name = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$');
    let (mut name_start, mut in_backticks, mut in_comment) = (from, false, false);
    let mut last = b' ';
    for i in from..input.len() {
        let Some(&c) = input.get(i) else { break };
        let prev = i.checked_sub(1).and_then(|p| input.get(p).copied()).unwrap_or(b' ');
        if is_name(c) {
            if !is_name(prev) { name_start = i; }
            last = c;
            continue;
        }
        let next = input.get(i + 1).copied().unwrap_or(b' ');
        let glued = is_name(prev) || matches!(prev, b')' | b']');
        let parameter = name_start > 0 && matches!(input.get(name_start - 1), Some(b'&' | b'?'));
        in_backticks ^= c == b'`';
        in_comment |= c == b'/' && matches!(next, b'/' | b'*');
        match c {
            b'(' | b'[' if glued => return (i, true),
            b'`' if glued && in_backticks => return (i, true),
            b'=' if glued && !parameter => return (i, true),
            // `window. alert(1)` and `0;<newline>alert(1)` go on.
            b'.' if glued && next.is_ascii_whitespace() && !input.get(i + 2).is_some_and(u8::is_ascii_lowercase) => return (i, false),
            b'\n' if name_start > from && !in_comment && last != b';' => return (i, false),
            b'<' if next.is_ascii_alphabetic() || next == b'/' => return (i, false),
            _ => {}
        }
        if !c.is_ascii_whitespace() { last = c; }
    }
    (input.len(), false)
}

fn match_scheme_ignoring_ctrl(input: &[u8], mut i: usize, needle: &[u8]) -> Option<usize> {
    let mut n = 0usize;
    while n < needle.len() {
        let &b = input.get(i)?;
        if b < 0x20 { i += 1; continue; }
        if b.to_ascii_lowercase() != *needle.get(n)? { return None; }
        i += 1;
        n += 1;
    }
    Some(i)
}

fn scan_js_sink_breakout(input: &[u8]) -> Option<&'static str> {
    const SINKS: &[&[u8]] = &[b"document.cookie", b"window.location", b"fromcharcode(", b"eval("];
    if !input.iter().any(|&b| matches!(b, b';' | b'\'' | b'"' | b'<' | b'(' | b'=' | b'+')) {
        return None;
    }
    for &sink in SINKS {
        if let Some(pos) = find_ci_subslice(input, sink) {
            let prev = pos.checked_sub(1).and_then(|p| input.get(p).copied());
            if prev.is_some_and(|c| c.is_ascii_alphanumeric()) { continue; }
            if sink == b"eval(" && !matches!(prev, Some(b';' | b'\'' | b'"' | b'(' | b'=' | b'+' | b'-' | b',' | b':')) {
                continue;
            }
            return Some("xss:js_sink");
        }
    }
    None
}

pub(super) fn find_ci_subslice(haystack: &[u8], lower_needle: &[u8]) -> Option<usize> {
    if lower_needle.is_empty() || haystack.len() < lower_needle.len() { return None; }
    (0..=haystack.len() - lower_needle.len())
        .find(|&i| haystack.get(i..i + lower_needle.len()).is_some_and(|w| eq_ci(w, lower_needle)))
}

pub(super) fn eq_ci(a: &[u8], lower_lit: &[u8]) -> bool {
    a.len() == lower_lit.len() && a.iter().zip(lower_lit).all(|(x, y)| x.to_ascii_lowercase() == *y)
}
