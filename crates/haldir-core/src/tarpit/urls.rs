use super::SanitizerViolation;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedOrigin {
    pub(super) scheme: Option<String>,
    pub(super) host: String,
    pub(super) port: Option<u16>,
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> Option<(String, Option<u16>)> {
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return None;
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host_inner = rest.get(..close)?;
        if host_inner.is_empty() {
            return None;
        }
        let host = format!("[{}]", host_inner.to_ascii_lowercase());
        let after = rest.get(close.saturating_add(1)..)?;
        let port = if after.is_empty() {
            default_port
        } else {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(port_str.parse::<u16>().ok()?)
        };
        return Some((host, port));
    }

    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty()
            || port_str.is_empty()
            || port_str.contains(':')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_ascii_lowercase(), Some(port)))
    } else {
        Some((authority.to_ascii_lowercase(), default_port))
    }
}

fn is_authority_delim(c: char) -> bool {
    c.is_ascii_whitespace()
        || matches!(
            c,
            '/' | '?'
                | '#'
                | '"'
                | '\''
                | '>'
                | '<'
                | ')'
                | ']'
                | '}'
                | ','
                | ';'
                | '\\'
                | '`'
        )
}

pub(super) fn take_authority(input: &str) -> &str {
    let scan_from = if let Some(rest) = input.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            let inside = rest.get(..close).unwrap_or("");
            if inside.chars().any(is_authority_delim) {
                0
            } else {
                1usize.saturating_add(close).saturating_add(1)
            }
        } else {
            0
        }
    } else {
        0
    };
    let tail = input.get(scan_from..).unwrap_or("");
    let rel_end = tail.find(is_authority_delim).unwrap_or(tail.len());
    let end = scan_from.saturating_add(rel_end);
    input.get(..end).unwrap_or("")
}

pub(super) fn parse_origin(raw: &str) -> Option<ParsedOrigin> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }

    let (scheme, rest) = if let Some(after) = trimmed.strip_prefix("http://") {
        (Some("http".to_owned()), after)
    } else if let Some(after) = trimmed.strip_prefix("https://") {
        (Some("https".to_owned()), after)
    } else if trimmed.contains("://") {
        return None;
    } else {
        (None, trimmed.as_str())
    };

    let authority = take_authority(rest);
    let default_port = scheme.as_deref().and_then(default_port_for_scheme);
    let (host, port) = parse_authority(authority, default_port)?;
    Some(ParsedOrigin { scheme, host, port })
}

pub(super) fn check_urls(
    lower: &str,
    allowed: Option<&ParsedOrigin>,
) -> Result<(), SanitizerViolation> {
    for (prefix, scheme) in [
        ("http://", "http"),
        ("https://", "https"),
        ("ws://", "ws"),
        ("wss://", "wss"),
        ("ftp://", "ftp"),
        ("gopher://", "gopher"),
    ] {
        let mut offset = 0usize;
        while let Some(rel) = lower.get(offset..).and_then(|s| s.find(prefix)) {
            let start = offset.saturating_add(rel);
            let after_scheme = start.saturating_add(prefix.len());
            let rest = lower.get(after_scheme..).unwrap_or("");
            let authority = take_authority(rest);
            let default_port = match scheme {
                "http" | "ws" => Some(80),
                "https" | "wss" => Some(443),
                "ftp" => Some(21),
                "gopher" => Some(70),
                _ => None,
            };

            let Some((host, port)) = parse_authority(authority, default_port) else {
                return Err(SanitizerViolation::MalformedUrl {
                    url: format!("{prefix}{authority}"),
                });
            };

            // Non-HTTP(S) outbound schemes are always forbidden.
            if !matches!(scheme, "http" | "https") {
                return Err(SanitizerViolation::OutboundExfiltrationUrl { host });
            }

            let matches_allowed = allowed.is_some_and(|origin| {
                let scheme_ok = origin.scheme.as_deref().is_none_or(|s| s == scheme);
                let host_ok = origin.host == host;
                let port_ok = origin.port.is_none_or(|p| Some(p) == port);
                scheme_ok && host_ok && port_ok
            });

            if !matches_allowed {
                return Err(SanitizerViolation::OutboundExfiltrationUrl { host });
            }

            offset = after_scheme.saturating_add(authority.len());
        }
    }
    Ok(())
}

pub(super) fn build_same_origin_url(allowed_origin: &str, path: &str) -> String {
    let trimmed = allowed_origin.trim().trim_end_matches('/');
    if let Some(origin) = parse_origin(trimmed)
        && let Some(scheme) = origin.scheme
    {
        let port_suffix = match (scheme.as_str(), origin.port) {
            ("http", Some(80)) | ("https", Some(443)) | (_, None) => String::new(),
            (_, Some(p)) => format!(":{p}"),
        };
        return format!("{scheme}://{}{port_suffix}{path}", origin.host);
    }
    path.to_owned()
}
