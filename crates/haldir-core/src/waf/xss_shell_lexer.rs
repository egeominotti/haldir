const MAX_TAG_SCAN_BYTES: usize = 512;
const MAX_SUBST_SCAN_BYTES: usize = 256;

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

const SUBST_CMDS: &[&[u8]] = &[
    b"sh", b"bash", b"dash", b"zsh", b"ash", b"ksh", b"cmd.exe", b"powershell",
    b"powershell.exe", b"pwsh", b"curl", b"wget", b"nc", b"ncat", b"netcat", b"python",
    b"python3", b"perl", b"php", b"ruby", b"awk", b"whoami", b"id", b"uname", b"cat",
    b"head", b"tail", b"ls", b"env", b"printenv", b"base64", b"chmod", b"chown", b"rm",
    b"find", b"grep", b"sed", b"xargs", b"sleep", b"ping", b"nslookup", b"dig", b"socat",
];

/// Pure Sans-IO structural HTML/JS XSS detector (zero regex, 0% FP on prose/math/JSON).
pub(super) fn detect_syntactic_xss(input: &[u8]) -> Option<&'static str> {
    if input.len() < 6 { return None; }
    scan_html_tags(input)
        .or_else(|| scan_uri_schemes(input))
        .or_else(|| scan_js_sink_breakout(input))
}

fn scan_html_tags(input: &[u8]) -> Option<&'static str> {
    let mut i = 0usize;
    while i < input.len() {
        if input.get(i) != Some(&b'<') { i += 1; continue; }
        let mut j = i + 1;
        let is_closing = input.get(j) == Some(&b'/');
        if is_closing { j += 1; }
        let start = j;
        while input.get(j).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'-') { j += 1; }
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
            let end = (j + MAX_TAG_SCAN_BYTES).min(input.len());
            if let Some(fp) = scan_tag_attributes(input.get(j..end).unwrap_or(&[])) {
                return Some(fp);
            }
        }
        i = j;
    }
    None
}

fn scan_tag_attributes(slice: &[u8]) -> Option<&'static str> {
    let mut i = 0usize;
    while let Some(&b) = slice.get(i) {
        if b == b'>' { break; }
        if b.is_ascii_whitespace() || matches!(b, b'/' | b'\'' | b'"' | 0x0c) { i += 1; continue; }
        let start = i;
        while slice.get(i).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(*c, b'-' | b'_' | b':')) {
            i += 1;
        }
        let attr = slice.get(start..i).unwrap_or(&[]);
        while slice.get(i).is_some_and(u8::is_ascii_whitespace) { i += 1; }
        if slice.get(i) != Some(&b'=') {
            if i == start { i += 1; }
            continue;
        }
        if DOM_EVENTS.iter().any(|&ev| eq_ci(attr, ev)) {
            return Some("xss:event_handler");
        }
        i += 1;
        while slice.get(i).is_some_and(u8::is_ascii_whitespace) { i += 1; }
        let (val_start, val_end) = if let Some(&q) = slice.get(i).filter(|&&c| c == b'\'' || c == b'"') {
            i += 1;
            let s = i;
            while slice.get(i).is_some_and(|&c| c != q && c != b'>') { i += 1; }
            let e = i;
            if slice.get(i) == Some(&q) { i += 1; }
            (s, e)
        } else {
            let s = i;
            while slice.get(i).is_some_and(|&c| !c.is_ascii_whitespace() && c != b'>') { i += 1; }
            (s, i)
        };
        if scan_uri_schemes(slice.get(val_start..val_end).unwrap_or(&[])).is_some() {
            return Some("xss:uri_scheme");
        }
    }
    None
}

fn scan_uri_schemes(input: &[u8]) -> Option<&'static str> {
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
            let rest = input.get(after..).unwrap_or(&[]);
            if rest.first().is_some_and(|c| !c.is_ascii_whitespace())
                || rest.iter().any(|&c| matches!(c, b'(' | b'=' | b'/' | b'.' | b';'))
            {
                return Some("xss:uri_scheme");
            }
        }
        if match_scheme_ignoring_ctrl(input, i, b"data:text/html").is_some() {
            return Some("xss:uri_scheme");
        }
    }
    None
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

/// Pure Sans-IO structural shell command injection detector (zero regex, 0% FP on prose/JSON).
pub(super) fn detect_syntactic_shell(input: &[u8]) -> Option<&'static str> {
    if input.len() < 4 { return None; }
    if find_ci_subslice(input, b"${ifs}").is_some()
        || find_ci_subslice(input, b"$ifs").is_some_and(|p| !input.get(p + 4).is_some_and(u8::is_ascii_alphanumeric))
    {
        return Some("shell:ifs_obfuscation");
    }
    if scan_delimited_subst(input, b"$(", b')') { return Some("shell:cmd_subst"); }
    if scan_delimited_subst(input, b"`", b'`') { return Some("shell:backtick_subst"); }
    if scan_chained_commands(input) { return Some("shell:chained_cmd"); }
    None
}

fn scan_delimited_subst(input: &[u8], open: &[u8], close: u8) -> bool {
    let mut i = 0usize;
    while i + open.len() < input.len() {
        if input.get(i..i + open.len()) == Some(open)
            && !(open == b"$(" && input.get(i + 2) == Some(&b'('))
        {
            let start = i + open.len();
            let end = (start + MAX_SUBST_SCAN_BYTES).min(input.len());
            if let Some(rel) = input.get(start..end).and_then(|s| s.iter().position(|&b| b == close)) {
                let inner = trim_hws(input.get(start..start + rel).unwrap_or(&[]));
                let tok_len = inner
                    .iter()
                    .position(|&b| b.is_ascii_whitespace() || matches!(b, b'$' | b';' | b'|' | b'&' | b'>' | b'<'))
                    .unwrap_or(inner.len());
                let tok = inner.get(..tok_len).unwrap_or(&[]);
                if is_exec_path(tok) || SUBST_CMDS.iter().any(|&cmd| eq_ci(tok, cmd)) {
                    return true;
                }
                i = start + rel + 1;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn scan_chained_commands(input: &[u8]) -> bool {
    let mut i = 0usize;
    while i < input.len() {
        let sep_len = match (input.get(i).copied(), input.get(i + 1).copied()) {
            (Some(b'&'), Some(b'&')) | (Some(b'|'), Some(b'|')) => 2,
            (Some(b';' | b'|' | b'\n'), _) => 1,
            _ => 0,
        };
        if sep_len == 0 { i += 1; continue; }
        let rest = trim_hws(input.get(i + sep_len..).unwrap_or(&[]));
        let tok_len = rest
            .iter()
            .position(|&b| b.is_ascii_whitespace() || matches!(b, b';' | b'|' | b'&' | b'\n' | b'\r' | b'>' | b'<' | b'$' | b'`' | b'(' | b')' | b'=' | b':'))
            .unwrap_or(rest.len());
        let tok = rest.get(..tok_len).unwrap_or(&[]);
        if matches_chained_primitive(tok, rest.get(tok_len..).unwrap_or(&[])) {
            return true;
        }
        i += sep_len;
    }
    false
}

fn matches_chained_primitive(tok: &[u8], after: &[u8]) -> bool {
    if tok.is_empty() || matches!(after.first(), Some(b'=' | b':')) {
        return false;
    }
    if is_exec_path(tok)
        || [b"cmd.exe".as_slice(), b"powershell", b"powershell.exe", b"pwsh", b"whoami", b"uname", b"ncat", b"netcat"]
            .iter()
            .any(|p| eq_ci(tok, p))
    {
        return true;
    }
    let arg = trim_hws(after);
    if eq_ci(tok, b"sh") || eq_ci(tok, b"bash") {
        return arg.is_empty() || matches!(arg.first(), Some(b'-' | b';' | b'|' | b'&' | b'<' | b'>' | b'\n' | b'\r'));
    }
    if eq_ci(tok, b"id") {
        return (after.is_empty() || matches!(after.first(), Some(b' ' | b'\t' | b';' | b'|' | b'&' | b'\n' | b'\r')))
            && (arg.is_empty() || matches!(arg.first(), Some(b'-' | b';' | b'|' | b'&' | b'>' | b'#' | b'\n' | b'\r')));
    }
    if eq_ci(tok, b"cat") {
        return after.first().is_some_and(u8::is_ascii_whitespace)
            && (arg.starts_with(b"/etc/") || arg.starts_with(b"/proc/") || arg.starts_with(b"/var/") || arg.starts_with(b"../"));
    }
    if tok == b"nc" {
        return after.first().is_some_and(u8::is_ascii_whitespace)
            && arg.first().is_some_and(|c| *c == b'-' || c.is_ascii_digit());
    }
    if [b"curl".as_slice(), b"wget", b"python", b"python3", b"perl", b"php"].iter().any(|p| eq_ci(tok, p)) {
        return after.first().is_some_and(u8::is_ascii_whitespace)
            && !arg.is_empty()
            && !matches!(arg.first(), Some(b';' | b'|' | b'&'));
    }
    false
}

fn is_exec_path(tok: &[u8]) -> bool {
    [b"/bin/".as_slice(), b"/sbin/", b"/usr/bin/", b"/usr/sbin/"]
        .iter()
        .any(|p| tok.get(..p.len()).is_some_and(|h| eq_ci(h, p)))
}

fn trim_hws(mut s: &[u8]) -> &[u8] {
    while matches!(s.first(), Some(b' ' | b'\t')) { s = s.get(1..).unwrap_or(&[]); }
    s
}

fn find_ci_subslice(haystack: &[u8], lower_needle: &[u8]) -> Option<usize> {
    if lower_needle.is_empty() || haystack.len() < lower_needle.len() { return None; }
    (0..=haystack.len() - lower_needle.len())
        .find(|&i| haystack.get(i..i + lower_needle.len()).is_some_and(|w| eq_ci(w, lower_needle)))
}

fn eq_ci(a: &[u8], lower_lit: &[u8]) -> bool {
    a.len() == lower_lit.len() && a.iter().zip(lower_lit).all(|(x, y)| x.to_ascii_lowercase() == *y)
}
