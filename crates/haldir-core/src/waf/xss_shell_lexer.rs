use super::byte_flags::{F_AMP, F_COLON, F_DOT_LP, F_DQUOTE, F_LT, F_SQUOTE, F_XSS_JS};
use super::xss_string::scan_string_breakout;
use super::xss_tags::{scan_attribute_breakout, scan_encoded_scheme, scan_html_tags};

/// Pure Sans-IO structural HTML/JS XSS detector (zero regex, 0% FP on prose/math/JSON).
pub(super) fn detect_syntactic_xss(input: &[u8], flags: u16) -> Option<&'static str> {
    if input.len() < 6 { return None; }
    (flags & F_LT != 0).then(|| scan_html_tags(input, true)).flatten()
        .or_else(|| (flags & F_COLON != 0).then(|| scan_uri_schemes(input)).flatten())
        .or_else(|| (flags & F_AMP != 0).then(|| scan_encoded_scheme(input)).flatten())
        .or_else(|| (flags & F_DOT_LP != 0 && flags & F_XSS_JS != 0).then(|| scan_js_sink_breakout(input)).flatten())
        .or_else(|| (flags & (F_SQUOTE | F_DQUOTE) != 0).then(|| scan_attribute_breakout(input)).flatten())
        .or_else(|| scan_string_breakout(input, true, flags))
}

/// Like [`detect_syntactic_xss`], for a path. Broken links of the site itself end in
/// `/javascript:void(0)` or in the `<iframe>` of a video, and no page runs either from there.
pub(super) fn detect_xss_in_path(input: &[u8], flags: u16) -> Option<&'static str> {
    if input.len() < 6 { return None; }
    (flags & F_LT != 0).then(|| scan_html_tags(input, false)).flatten()
        .or_else(|| (flags & F_DOT_LP != 0 && flags & F_XSS_JS != 0).then(|| scan_js_sink_breakout(input)).flatten())
        .or_else(|| (flags & (F_SQUOTE | F_DQUOTE) != 0).then(|| scan_attribute_breakout(input)).flatten())
        .or_else(|| scan_string_breakout(input, false, flags))
}

#[inline]
fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(not(kani))]
    { memchr::memchr(needle, haystack) }
    #[cfg(kani)]
    { haystack.iter().position(|&b| b == needle) }
}

#[inline]
fn find_byte2(haystack: &[u8], a: u8, b: u8) -> Option<usize> {
    #[cfg(not(kani))]
    { memchr::memchr2(a, b, haystack) }
    #[cfg(kani)]
    { haystack.iter().position(|&x| x == a || x == b) }
}

/// Scans backwards from `before` (exclusive), skipping `< 0x20` control bytes, for `lower_word`.
/// Returns the exact index of the first letter when matched and not preceded by an ASCII alphanumeric.
fn rmatch_scheme_word_before(input: &[u8], before: usize, lower_word: &[u8]) -> Option<usize> {
    let mut pos = before;
    let mut idx = lower_word.len();
    while idx > 0 {
        pos = pos.checked_sub(1)?;
        let b = *input.get(pos)?;
        if b < 0x20 { continue; }
        idx -= 1;
        if b.to_ascii_lowercase() != *lower_word.get(idx)? { return None; }
    }
    if pos > 0 && input.get(pos - 1).is_some_and(u8::is_ascii_alphanumeric) {
        return None;
    }
    Some(pos)
}

pub(super) fn scan_uri_schemes(input: &[u8]) -> Option<&'static str> {
    let mut searched: Option<(usize, bool)> = None;
    let mut offset = 0usize;
    while let Some(rel) = find_byte(input.get(offset..).unwrap_or(&[]), b':') {
        let colon = offset + rel;
        offset = colon + 1;
        let after = colon + 1;
        let js_start = rmatch_scheme_word_before(input, colon, b"javascript");
        let scheme_start = js_start.or_else(|| rmatch_scheme_word_before(input, colon, b"vbscript"));
        if let Some(i) = scheme_start {
            let expected_len = if js_start.is_some() { b"javascript:".len() } else { b"vbscript:".len() };
            if after != i + expected_len {
                // Control characters inside the scheme (`java\tscript:`) never appear in benign text.
                return Some("xss:uri_scheme");
            }
            if input.get(after).is_some_and(|c| !c.is_ascii_whitespace()) {
                if js_start.is_some() && is_topic(input.get(after..).unwrap_or(&[])) { continue; }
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
        if let Some(i) = rmatch_scheme_word_before(input, colon, b"data")
            && match_scheme_ignoring_ctrl(input, i, b"data:text/html").is_some()
        {
            return Some("xss:uri_scheme");
        }
    }
    None
}

/// `ES6`, `ES6 for beginners` or `ES6, TypeScript` behind `JavaScript:`. As code, a name that starts with a
/// capital letter gives no text that a page would show, and two names side by side are a syntax error. What
/// follows on a new line or behind another character can be code.
fn is_topic(mut text: &[u8]) -> bool {
    let is_blank = |b: &u8| matches!(b, b' ' | b'\t');
    loop {
        let len = text.iter().position(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'_')).unwrap_or(text.len());
        let (name, rest) = text.split_at(len);
        if !name.first().is_some_and(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) { return false; }
        let behind = rest.iter().position(|b| !is_blank(b)).map_or(&[][..], |at| rest.get(at..).unwrap_or(&[]));
        match behind.first() {
            None | Some(b')' | b'"' | b'\'') => return true,
            Some(b',' | b';') => {
                let next = behind.get(1..).unwrap_or(&[]);
                text = next.get(next.iter().take_while(|b| is_blank(b)).count()..).unwrap_or(&[]);
            }
            Some(b) if b.is_ascii_alphabetic() => {
                let word = behind.split(|b| !b.is_ascii_alphanumeric()).next().unwrap_or(behind);
                return word != b"in" && word != b"instanceof";
            }
            Some(_) => return false,
        }
    }
}

/// Looks for the first call, index or assignment that touches a name (`alert(`, `a=`) and stops
/// where text would: at the end of a sentence or line, or at a tag. Returns the position and
/// whether it is code. Text puts a space before `(`; `&page=2` is the next parameter of a URL.
fn find_glued_code(input: &[u8], from: usize) -> (usize, bool) {
    let is_name = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$');
    let (mut name_start, mut in_backticks, mut in_comment) = (from, false, false);
    let (mut last, mut after_comment, mut saw_two_words) = (b' ', false, false);
    let mut i = from;
    while i < input.len() {
        let Some(&c) = input.get(i) else { break };
        let prev = i.checked_sub(1).and_then(|p| input.get(p).copied()).unwrap_or(b' ');
        let next = input.get(i + 1).copied().unwrap_or(b' ');
        // Skip JS block comments (`alert/*x*/(1)`): preserve `last` so the call/index stays glued.
        if c == b'/' && next == b'*' {
            in_comment = true;
            after_comment = true;
            let rest = input.get(i + 2..).unwrap_or(&[]);
            match rest.windows(2).position(|w| w == b"*/") {
                Some(end) => {
                    i += 2 + end + 2;
                    continue;
                }
                None => break,
            }
        }
        // Skip JS line comments (`alert//x\n(1)`): preserve `last` and `saw_two_words`.
        if c == b'/' && next == b'/' && prev != b':' {
            in_comment = true;
            after_comment = true;
            let rest = input.get(i + 2..).unwrap_or(&[]);
            match rest.iter().position(|&b| b == b'\n') {
                Some(end) => {
                    i += 2 + end + 1;
                    continue;
                }
                None => break,
            }
        }
        if is_name(c) {
            if !is_name(prev) {
                if prev.is_ascii_whitespace() && is_name(last) {
                    let prev_word = input.get(name_start..i).unwrap_or(&[]).trim_ascii_end();
                    if !matches!(
                        prev_word,
                        b"var" | b"let" | b"const" | b"void" | b"return" | b"throw" | b"new" | b"typeof" | b"delete" | b"await"
                    ) {
                        saw_two_words = true;
                    }
                }
                name_start = i;
            }
            last = c;
            after_comment = false;
            i += 1;
            continue;
        }
        let glued = is_name(prev)
            || matches!(prev, b')' | b']')
            || (after_comment && (is_name(last) || matches!(last, b')' | b']')));
        let parameter = name_start > 0 && matches!(input.get(name_start - 1), Some(b'&' | b'?'));
        in_backticks ^= c == b'`';
        let spaced_assign = !saw_two_words
            && is_name(last)
            && !matches!(next, b'=' | b'>')
            && !matches!(prev, b'=' | b'!' | b'<' | b'>');
        match c {
            b'(' | b'[' if glued => return (i, true),
            b'`' if glued && in_backticks => return (i, true),
            b'=' if (glued || spaced_assign) && !parameter => return (i, true),
            // `window. alert(1)` and `0;<newline>alert(1)` go on.
            b'.' if glued && next.is_ascii_whitespace() && !input.get(i + 2).is_some_and(u8::is_ascii_lowercase) => return (i, false),
            b'\n' if name_start > from && !in_comment && last != b';' => return (i, false),
            b'<' if next.is_ascii_alphabetic() || next == b'/' => return (i, false),
            _ => {}
        }
        if matches!(c, b';' | b',' | b':') {
            saw_two_words = false;
        }
        if !c.is_ascii_whitespace() {
            last = c;
            after_comment = false;
        }
        i += 1;
    }
    (input.len(), false)
}

pub(super) fn match_scheme_ignoring_ctrl(input: &[u8], mut i: usize, needle: &[u8]) -> Option<usize> {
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
    let is_code = |sink: &[u8], pos: usize| match pos.checked_sub(1).and_then(|p| input.get(p)) {
        _ if !input.get(pos..pos + sink.len()).is_some_and(|w| eq_ci(w, sink)) => false,
        Some(c) if c.is_ascii_alphanumeric() => false,
        prev => sink != b"eval(" || matches!(prev, Some(b';' | b'\'' | b'"' | b'(' | b'=' | b'+' | b'-' | b',' | b':')),
    };
    let mut offset = 0usize;
    while let Some(rel) = find_byte2(input.get(offset..).unwrap_or(&[]), b'.', b'(') {
        let mark = offset + rel;
        offset = mark + 1;
        let hit = if input.get(mark) == Some(&b'.') {
            (mark >= 8 && is_code(b"document.cookie", mark - 8))
                || (mark >= 6 && is_code(b"window.location", mark - 6))
        } else {
            (mark >= 12 && is_code(b"fromcharcode(", mark - 12))
                || (mark >= 4 && is_code(b"eval(", mark - 4))
        };
        if hit { return Some("xss:js_sink"); }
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
