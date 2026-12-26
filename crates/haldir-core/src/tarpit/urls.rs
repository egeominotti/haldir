use super::escape::hex_nibble;
pub(super) use super::url_scan::check_urls;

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

pub(super) fn parse_authority(
    authority: &str,
    default_port: Option<u16>,
) -> Option<(String, Option<u16>)> {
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

/// [`take_authority`] for a scheme without slashes, whose text may hold any number of others. Empty
/// when it is longer than any host name: `AuthorityTail` reads such a text, once for all of them.
pub(super) fn take_slashless_authority(input: &str) -> &str {
    const MAX_LEN: usize = 512;
    let authority = take_authority(input.get(..input.floor_char_boundary(MAX_LEN)).unwrap_or(""));
    if authority.len() > MAX_LEN - 4 { "" } else { authority }
}

pub(super) fn is_url_ignorable_ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\r' | b'\n')
}

/// The host a browser reads in `authority`: without userinfo, percent-decoded, and with the full
/// stops that IDNA maps to `.`. `None` when the host is not written in any of these ways.
pub(super) fn decoded_host(authority: &str) -> Option<String> {
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if host.len() == authority.len() && host.is_ascii() && !host.contains('%') {
        return None;
    }
    let bytes = host.as_bytes();
    let mut raw = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        let nibble = |at: usize| bytes.get(idx.saturating_add(at)).copied().and_then(hex_nibble);
        if b == b'%' && let (Some(hi), Some(lo)) = (nibble(1), nibble(2)) {
            raw.push((hi << 4) | lo);
            idx = idx.saturating_add(3);
        } else {
            raw.push(b);
            idx = idx.saturating_add(1);
        }
    }
    let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
    Some(text.replace(['\u{3002}', '\u{ff0e}', '\u{ff61}', '\u{2024}'], "."))
}

/// What closes the quoted, assigned, or parenthesised value that the slashes at `start` open;
/// `None` in running text, where `//` may as well be a comment that ends with its line.
pub(super) fn value_close(bytes: &[u8], start: usize) -> Option<char> {
    let before = bytes.get(..start)?;
    let trimmed = before.trim_ascii_end();
    let (&open, head) = trimmed.split_last()?;
    let adjacent = trimmed.len() == before.len();
    match open {
        // Blanks after a quote that opens a value are dropped by a URL parser.
        b'"' | b'\''
            if adjacent || matches!(head.trim_ascii_end().last(), Some(b'=' | b'(' | b':')) =>
        {
            Some(char::from(open))
        }
        b'=' if adjacent => Some('>'),
        b'(' if adjacent => Some(')'),
        _ => None,
    }
}

/// The quote that closes `content="5; url=..."` of a `<meta http-equiv="refresh">` whose URL follows
/// `before`. That URL reaches to the end of the attribute, blanks included, and `url=` is optional.
pub(super) fn refresh_close(before: &str) -> Option<char> {
    let before = before.trim_ascii_end();
    let before = match before.strip_suffix('=') {
        Some(name) => name.trim_ascii_end().strip_suffix("url")?,
        None => before,
    };
    let delay = before.trim_end_matches(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | ','));
    let open = delay.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.').trim_ascii_end();
    open.chars().next_back().filter(|c| matches!(c, '"' | '\'') && open.len() < delay.len())
}

/// The authority a URL parser reads in a value closed by `close`. [`take_authority`] stops at more
/// punctuation, which is right for running text only. A quoted value may hold tabs and line breaks,
/// which are dropped; an unquoted one ends there. Empty when a space follows the slashes: that is
/// a comment in quoted source code.
pub(super) fn value_authority(rest: &str, close: char) -> String {
    if rest.starts_with(' ') {
        return String::new();
    }
    let quoted = matches!(close, '"' | '\'');
    let authority: String = rest
        .chars()
        .filter(|c| !(quoted && matches!(c, '\t' | '\r' | '\n')))
        .take_while(|&c| {
            c != close
                && !matches!(c, '/' | '\\' | '?' | '#')
                && (quoted || !(c.is_ascii_whitespace() || matches!(c, '"' | '\'')))
        })
        .collect();
    authority.trim_end().to_owned()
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

pub(super) fn is_allowed_http_origin(
    scheme: Option<&str>,
    host: &str,
    port: Option<u16>,
    allowed: Option<&ParsedOrigin>,
) -> bool {
    allowed.is_some_and(|origin| {
        if origin.host != host {
            return false;
        }
        match scheme {
            Some(s) => {
                let scheme_ok = origin.scheme.as_deref().is_none_or(|os| os == s);
                let port_ok = origin.port.is_none_or(|p| Some(p) == port);
                scheme_ok && port_ok
            }
            None => match port {
                Some(p) => origin.port.is_none_or(|op| op == p),
                None => origin.port.is_none_or(|op| {
                    origin.scheme.as_deref().and_then(default_port_for_scheme) == Some(op)
                }),
            },
        }
    })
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
