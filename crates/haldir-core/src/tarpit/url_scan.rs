use super::SanitizerViolation;
use super::namespaces::is_namespace;
use super::url_tail::{AuthorityTail, value_ends_in_a_domain};
use super::urls::{
    ParsedOrigin, decoded_host, is_allowed_http_origin, is_url_ignorable_ws, parse_authority,
    refresh_close, relative_value_authority, take_authority, take_slashless_authority, value_close,
};

/// Schemes that only programs like `curl` open: one to three slashes right after the colon. The
/// others may have a backslash or blanks there, as browsers accept for them.
const STRICT_SCHEMES: [&str; 9] =
    ["sftp", "ftps", "tftp", "scp", "smb", "ldap", "ldaps", "telnet", "dict"];

/// Schemes that browsers open without any slash after the colon: `https:evil.test`.
const SLASHLESS_SCHEMES: [&str; 5] = ["http", "https", "ws", "wss", "ftp"];

fn is_slash_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

/// Offset at which `scheme` starts if it ends at `end`.
fn match_scheme_at_end(bytes: &[u8], end: usize, scheme: &str) -> Option<usize> {
    let mut pos = end;
    for (rev_idx, &expected) in scheme.as_bytes().iter().rev().enumerate() {
        if rev_idx > 0 {
            while pos > 0 && bytes.get(pos - 1).copied().is_some_and(is_url_ignorable_ws) {
                pos -= 1;
            }
        }
        if pos == 0 || bytes.get(pos - 1) != Some(&expected) {
            return None;
        }
        pos -= 1;
    }
    (pos == 0 || !bytes.get(pos - 1).is_some_and(u8::is_ascii_alphabetic)).then_some(pos)
}

fn match_scheme_before_colon(bytes: &[u8], colon_idx: usize) -> Option<(&'static str, usize)> {
    let mut end = colon_idx;
    while end > 0 && bytes.get(end - 1).copied().is_some_and(is_url_ignorable_ws) {
        end -= 1;
    }
    let last = *bytes.get(end.checked_sub(1)?)?;
    let candidates: &[&'static str] = match last {
        b's' => &["https", "wss", "ws", "ftps", "ldaps"],
        b'p' => &["http", "ftp", "sftp", "tftp", "scp", "ldap"],
        b'r' => &["gopher"],
        b'b' => &["smb"],
        b't' => &["telnet", "dict"],
        _ => return None,
    };
    candidates
        .iter()
        .find_map(|&scheme| Some((scheme, match_scheme_at_end(bytes, end, scheme)?)))
}

fn has_ws_continued_authority(rest: &str, authority_len: usize) -> bool {
    let tail = rest.get(authority_len..).unwrap_or("");
    let bytes = tail.as_bytes();
    if !bytes.first().copied().is_some_and(is_url_ignorable_ws) {
        return false;
    }
    let ws_len = bytes.iter().take_while(|&&b| is_url_ignorable_ws(b)).count();
    let after = bytes.get(ws_len..).unwrap_or(&[]);
    match after.first().copied() {
        Some(b'@') => true,
        Some(b'.') => after
            .get(1)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'-'),
        Some(b':') => after.get(1).is_some_and(u8::is_ascii_digit),
        _ => false,
    }
}

fn looks_like_protocol_relative_authority(authority: &str) -> bool {
    let Some(&first) = authority.as_bytes().first() else { return false; };
    if !(first.is_ascii_lowercase()
        || first.is_ascii_digit()
        || matches!(first, b'[' | b'_' | b'-')
        || !first.is_ascii())
    {
        return false;
    }
    if first == b'[' {
        return authority.contains(':');
    }
    if let Some((left, right)) = authority.split_once('.')
        && !left.is_empty()
        && !right.is_empty()
    {
        return true;
    }
    if let Some((left, right)) = authority.split_once(':')
        && !left.is_empty()
        && !right.is_empty()
        && right.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    // An empty port or the dot of the DNS root at the end does not change a number.
    let authority = authority.trim_end_matches(['.', ':']);
    // Decimal IPv4 host (e.g. `//3325256705/x`).
    if (7..=10).contains(&authority.len()) && authority.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Octal IPv4 host (e.g. `//030614662001/x`, `//0000030614662001/x`).
    if authority.starts_with('0')
        && authority.bytes().all(|b| (b'0'..=b'7').contains(&b))
        && (7..=11).contains(&authority.trim_start_matches('0').len())
    {
        return true;
    }
    // Hex IPv4 host (e.g. `//0xc6336401/x`).
    if let Some(hex) = authority.strip_prefix("0x")
        && hex.len() >= 6
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && hex.trim_start_matches('0').len() <= 8
    {
        return true;
    }
    false
}

fn names_a_host(authority: &str) -> bool {
    looks_like_protocol_relative_authority(authority)
        || decoded_host(authority).is_some_and(|host| looks_like_protocol_relative_authority(&host))
}

/// [`names_a_host`] for the authority of a value. A named entity (`&shy;`) is part of the host. A
/// space or bracket cannot be in one, so an XPath such as `//a[@href='b.c']` is no URL.
pub(super) fn value_names_a_host(authority: &str) -> bool {
    let decoded = decoded_host(authority);
    let host = decoded.as_deref().unwrap_or(authority);
    (host.starts_with('[') || !host.contains([' ', '[', ']', '<', '>']))
        && looks_like_protocol_relative_authority(host.trim_start_matches('&'))
}

fn check_relative_authority(
    authority: &str,
    ws_continued: bool,
    allowed: Option<&ParsedOrigin<'_>>,
) -> Result<(), SanitizerViolation> {
    let parsed = if ws_continued { None } else { parse_authority(authority, None) };
    let Some((host, port)) = parsed else {
        return Err(SanitizerViolation::MalformedUrl { url: format!("//{authority}") });
    };
    if !is_allowed_http_origin(None, &host, port, allowed) {
        return Err(SanitizerViolation::OutboundExfiltrationUrl { host: host.into_owned() });
    }
    Ok(())
}

fn check_scheme_urls(
    lower: &str,
    allowed: Option<&ParsedOrigin<'_>>,
) -> Result<(), SanitizerViolation> {
    let bytes = lower.as_bytes();
    let mut tail = AuthorityTail::default();
    let mut offset = 0usize;
    while let Some(rel) = lower.get(offset..).and_then(|s| s.find(':')) {
        let colon_idx = offset.saturating_add(rel);
        let after_colon = colon_idx.saturating_add(1);
        let Some((scheme, start)) = match_scheme_before_colon(bytes, colon_idx) else {
            offset = after_colon;
            continue;
        };

        if is_namespace(lower, start) {
            offset = after_colon;
            continue;
        }

        let strict = STRICT_SCHEMES.contains(&scheme);
        let mut cur = after_colon;
        let mut slash_count = 0usize;
        while let Some(&b) = bytes.get(cur) {
            if b == b'/' || (is_slash_sep(b) && !strict) {
                slash_count = slash_count.saturating_add(1);
                cur = cur.saturating_add(1);
            } else if is_url_ignorable_ws(b) && !strict {
                cur = cur.saturating_add(1);
            } else {
                break;
            }
        }
        let close = value_close(bytes, start);
        let refresh = refresh_close(lower.get(..start).unwrap_or(""));
        // In running text a line break ends `http:`, so what follows it is no host.
        let no_url = !SLASHLESS_SCHEMES.contains(&scheme) || (cur > after_colon && close.or(refresh).is_none());
        if slash_count == 0 && no_url {
            offset = after_colon;
            continue;
        }

        let rest = lower.get(cur..).unwrap_or("");
        let authority = if slash_count == 0 { take_slashless_authority(rest) } else { take_authority(rest) };
        let mut check_tail = |authority: &str| {
            let mut closes = [Some(close), refresh.map(Some)].into_iter().flatten();
            match closes.find_map(|close| tail.other_host(rest, authority, cur, close)) {
                Some(host) if !strict => Err(SanitizerViolation::OutboundExfiltrationUrl { host }),
                _ => Ok(()),
            }
        };
        // `ldap:///dc=corp` names the local server and `scp:/etc/x` a file, but `curl` also reads
        // a host after one or three slashes.
        let no_host = if strict {
            authority.is_empty()
                || (slash_count != 2 && (authority.contains('=') || !names_a_host(authority)))
        } else {
            (slash_count < 2 && authority.is_empty()) || (slash_count == 0 && !names_a_host(authority))
        };
        if no_host {
            check_tail("")?;
            offset = cur;
            continue;
        }
        if has_ws_continued_authority(rest, authority.len()) {
            return Err(SanitizerViolation::MalformedUrl { url: format!("{scheme}://{authority}") });
        }

        let default_port = match scheme {
            "http" | "ws" => Some(80),
            "https" | "wss" => Some(443),
            "ftp" => Some(21),
            "gopher" => Some(70),
            _ => None,
        };
        let Some((host, port)) = parse_authority(authority, default_port) else {
            return Err(SanitizerViolation::MalformedUrl { url: format!("{scheme}://{authority}") });
        };
        if !matches!(scheme, "http" | "https") || !is_allowed_http_origin(Some(scheme), &host, port, allowed) {
            return Err(SanitizerViolation::OutboundExfiltrationUrl { host: host.into_owned() });
        }
        check_tail(authority)?;

        offset = cur.saturating_add(authority.len());
    }
    Ok(())
}

fn next_cached(input: &str, needle: char, from: usize, slot: &mut Option<usize>) -> Option<usize> {
    if let Some(pos) = *slot && pos < from {
        *slot = input.get(from..).and_then(|t| t.find(needle)).map(|r| from.saturating_add(r));
    }
    *slot
}

fn check_protocol_relative_urls(lower: &str, allowed: Option<&ParsedOrigin<'_>>) -> Result<(), SanitizerViolation> {
    let (mut next_fs, mut next_bs) = (lower.find('/'), lower.find('\\'));
    if next_fs.is_none() && next_bs.is_none() { return Ok(()); }
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while let Some(start) = match (next_cached(lower, '/', i, &mut next_fs), next_cached(lower, '\\', i, &mut next_bs)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    } {
        if !bytes.get(start.saturating_add(1)).copied().is_some_and(|n| is_slash_sep(n) || is_url_ignorable_ws(n)) {
            i = start.saturating_add(1);
            continue;
        }
        i = start;
        let closes = [value_close(bytes, start), refresh_close(lower.get(..start).unwrap_or(""))];
        let is_value = closes.iter().any(Option::is_some);
        let mut slash_count = 0usize;
        while let Some(&sep) = bytes.get(i) {
            if is_slash_sep(sep) {
                slash_count = slash_count.saturating_add(1);
            } else if !(is_value && is_url_ignorable_ws(sep)) {
                break;
            }
            i = i.saturating_add(1);
        }
        if slash_count < 2 { continue; }
        if start > 0 && bytes.get(start - 1).is_some_and(|&prev| prev == b':' || is_slash_sep(prev) || prev.is_ascii_alphanumeric()) {
            continue;
        }
        let rest = lower.get(i..).unwrap_or("");
        let authority = take_authority(rest);
        if names_a_host(authority) {
            check_relative_authority(authority, has_ws_continued_authority(rest, authority.len()), allowed)?;
        }
        for (idx, close) in closes.into_iter().enumerate() {
            let Some(close) = close else { continue };
            let value = relative_value_authority(bytes, start, rest, close, idx == 1);
            if value_names_a_host(&value) || value_ends_in_a_domain(&value) {
                check_relative_authority(&value, false, allowed)?;
            }
        }
        i = i.saturating_add(authority.len());
    }
    Ok(())
}

pub(super) fn check_urls(lower: &str, allowed: Option<&ParsedOrigin<'_>>) -> Result<(), SanitizerViolation> {
    check_scheme_urls(lower, allowed)?;
    check_protocol_relative_urls(lower, allowed)
}
