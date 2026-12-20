use super::SanitizerViolation;
use super::urls::{ParsedOrigin, is_allowed_http_origin, parse_authority, take_authority};

fn is_url_ignorable_ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\r' | b'\n')
}

fn is_slash_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

fn match_scheme_at_end(bytes: &[u8], end: usize, scheme: &str) -> bool {
    let mut pos = end;
    for (rev_idx, &expected) in scheme.as_bytes().iter().rev().enumerate() {
        if rev_idx > 0 {
            while pos > 0 && bytes.get(pos - 1).copied().is_some_and(is_url_ignorable_ws) {
                pos -= 1;
            }
        }
        if pos == 0 || bytes.get(pos - 1) != Some(&expected) {
            return false;
        }
        pos -= 1;
    }
    pos == 0 || !bytes.get(pos - 1).is_some_and(u8::is_ascii_alphabetic)
}

fn match_scheme_before_colon(bytes: &[u8], colon_idx: usize) -> Option<&'static str> {
    let mut end = colon_idx;
    while end > 0 && bytes.get(end - 1).copied().is_some_and(is_url_ignorable_ws) {
        end -= 1;
    }
    let last = *bytes.get(end.checked_sub(1)?)?;
    let candidates: &[&'static str] = match last {
        b's' => &["https", "wss", "ws"],
        b'p' => &["http", "ftp"],
        b'r' => &["gopher"],
        _ => return None,
    };
    candidates
        .iter()
        .copied()
        .find(|&scheme| match_scheme_at_end(bytes, end, scheme))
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
    let Some(&first) = authority.as_bytes().first() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit() || first == b'[') {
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
    // Decimal IPv4 host (e.g. `//3325256705/x`).
    if (7..=10).contains(&authority.len()) && authority.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Octal IPv4 host (e.g. `//030614662001/x`).
    if authority.starts_with('0')
        && (8..=12).contains(&authority.len())
        && authority.bytes().all(|b| (b'0'..=b'7').contains(&b))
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

fn check_scheme_urls(
    lower: &str,
    allowed: Option<&ParsedOrigin>,
) -> Result<(), SanitizerViolation> {
    let bytes = lower.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = lower.get(offset..).and_then(|s| s.find(':')) {
        let colon_idx = offset.saturating_add(rel);
        let after_colon = colon_idx.saturating_add(1);
        let Some(scheme) = match_scheme_before_colon(bytes, colon_idx) else {
            offset = after_colon;
            continue;
        };

        let mut cur = after_colon;
        let mut slash_count = 0usize;
        while let Some(&b) = bytes.get(cur) {
            if is_slash_sep(b) {
                slash_count = slash_count.saturating_add(1);
                cur = cur.saturating_add(1);
            } else if is_url_ignorable_ws(b) {
                cur = cur.saturating_add(1);
            } else {
                break;
            }
        }
        if slash_count == 0 {
            offset = after_colon;
            continue;
        }

        let rest = lower.get(cur..).unwrap_or("");
        let authority = take_authority(rest);
        if slash_count == 1 && authority.is_empty() {
            offset = cur;
            continue;
        }
        if has_ws_continued_authority(rest, authority.len()) {
            return Err(SanitizerViolation::MalformedUrl {
                url: format!("{scheme}://{authority}"),
            });
        }

        let default_port = match scheme {
            "http" | "ws" => Some(80),
            "https" | "wss" => Some(443),
            "ftp" => Some(21),
            "gopher" => Some(70),
            _ => None,
        };
        let Some((host, port)) = parse_authority(authority, default_port) else {
            return Err(SanitizerViolation::MalformedUrl {
                url: format!("{scheme}://{authority}"),
            });
        };
        if !matches!(scheme, "http" | "https") {
            return Err(SanitizerViolation::OutboundExfiltrationUrl { host });
        }
        if !is_allowed_http_origin(Some(scheme), &host, port, allowed) {
            return Err(SanitizerViolation::OutboundExfiltrationUrl { host });
        }

        offset = cur.saturating_add(authority.len());
    }
    Ok(())
}

fn check_protocol_relative_urls(
    lower: &str,
    allowed: Option<&ParsedOrigin>,
) -> Result<(), SanitizerViolation> {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if !is_slash_sep(b) {
            i = i.saturating_add(1);
            continue;
        }
        let start = i;
        while bytes.get(i).copied().is_some_and(is_slash_sep) {
            i = i.saturating_add(1);
        }
        if i.saturating_sub(start) < 2 {
            continue;
        }
        if start > 0
            && bytes.get(start - 1).is_some_and(|&prev| {
                prev == b':' || is_slash_sep(prev) || prev.is_ascii_alphanumeric()
            })
        {
            continue;
        }
        let rest = lower.get(i..).unwrap_or("");
        let authority = take_authority(rest);
        if !looks_like_protocol_relative_authority(authority) {
            continue;
        }
        if has_ws_continued_authority(rest, authority.len()) {
            return Err(SanitizerViolation::MalformedUrl {
                url: format!("//{authority}"),
            });
        }
        let Some((host, port)) = parse_authority(authority, None) else {
            return Err(SanitizerViolation::MalformedUrl {
                url: format!("//{authority}"),
            });
        };
        if !is_allowed_http_origin(None, &host, port, allowed) {
            return Err(SanitizerViolation::OutboundExfiltrationUrl { host });
        }
        i = i.saturating_add(authority.len());
    }
    Ok(())
}

pub(super) fn check_urls(
    lower: &str,
    allowed: Option<&ParsedOrigin>,
) -> Result<(), SanitizerViolation> {
    check_scheme_urls(lower, allowed)?;
    check_protocol_relative_urls(lower, allowed)
}
