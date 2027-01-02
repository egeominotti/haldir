//! Pure Sans-IO access-log parsers (Caddy JSON + Nginx/Apache Combined/Common Log Format)
//! for `haldir watch` zero-proxy-edit threat detection and enforcement.

use std::net::IpAddr;

use serde_json::Value;

use crate::actor::canonical_ip;

/// Supported access-log formats for `haldir watch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WatchLogFormat {
    #[default]
    Auto,
    CaddyJson,
    NginxCombined,
}

/// Normalized HTTP access-log record extracted from Caddy, Nginx, Apache, or Traefik logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAccessLog {
    pub client_ip: IpAddr,
    pub method: String,
    pub uri: String,
    pub status: u16,
    pub user_agent: Option<String>,
    pub host: Option<String>,
    pub ts_ms: Option<u64>,
}

/// Parses a single access-log line into [`ParsedAccessLog`] without panicking on malformed input.
pub fn parse_access_log_line(line: &str, format: WatchLogFormat) -> Option<ParsedAccessLog> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.len() > 16_384 {
        return None;
    }
    match format {
        WatchLogFormat::CaddyJson => parse_caddy_json(trimmed),
        WatchLogFormat::NginxCombined => parse_nginx_combined(trimmed),
        WatchLogFormat::Auto => {
            if trimmed.starts_with('{') {
                parse_caddy_json(trimmed)
            } else {
                parse_nginx_combined(trimmed)
            }
        }
    }
}

fn parse_caddy_json(line: &str) -> Option<ParsedAccessLog> {
    let v: Value = serde_json::from_str(line).ok()?;
    let req = v.get("request")?;
    let raw_ip = req
        .get("client_ip")
        .and_then(Value::as_str)
        .or_else(|| req.get("remote_ip").and_then(Value::as_str))?;
    let client_ip = parse_ip_token(raw_ip)?;
    let method = req.get("method").and_then(Value::as_str)?.trim().to_ascii_uppercase();
    let uri = req.get("uri").and_then(Value::as_str)?.to_owned();
    if method.is_empty() || uri.is_empty() {
        return None;
    }
    let status = v
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|s| u16::try_from(s).ok())
        .unwrap_or(200);
    let host = req.get("host").and_then(Value::as_str).map(str::to_owned);
    let user_agent = req
        .get("headers")
        .and_then(Value::as_object)
        .and_then(|hdrs| {
            hdrs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .and_then(|(_, val)| {
                    val.as_array()
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                        .or_else(|| val.as_str())
                })
        })
        .map(str::to_owned);
    let ts_ms = v.get("ts").and_then(Value::as_f64).and_then(|secs| {
        if secs.is_finite() && secs > 0.0 {
            Some((secs * 1000.0) as u64)
        } else {
            None
        }
    });
    Some(ParsedAccessLog {
        client_ip,
        method,
        uri,
        status,
        user_agent,
        host,
        ts_ms,
    })
}

fn parse_nginx_combined(line: &str) -> Option<ParsedAccessLog> {
    // Format: <ip> <ident> <user> [<time>] "<METHOD> <URI> HTTP/..." <status> <bytes> ["<ref>" "<ua>"]
    let (ip_tok, rest) = line.split_once(' ')?;
    let client_ip = parse_ip_token(ip_tok)?;

    let first_quote = rest.find('"')?;
    let after_open = rest.get(first_quote + 1..)?;
    let (req_line, after_req) = take_quoted_body(after_open)?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next()?.to_ascii_uppercase();
    let uri = req_parts.next()?.to_owned();
    if method.is_empty() || uri.is_empty() {
        return None;
    }

    let mut tail_words = after_req.split_whitespace();
    let status = tail_words.next()?.parse::<u16>().ok()?;

    // Extract optional referer + User-Agent quoted fields (2nd and 3rd quoted strings)
    let user_agent = after_req.find('"').and_then(|ref_open| {
        let (_, after_ref) = take_quoted_body(after_req.get(ref_open + 1..)?)?;
        let ua_open = after_ref.find('"')?;
        let (ua, _) = take_quoted_body(after_ref.get(ua_open + 1..)?)?;
        (!ua.is_empty() && ua != "-").then(|| ua.to_owned())
    });

    Some(ParsedAccessLog {
        client_ip,
        method,
        uri,
        status,
        user_agent,
        host: None,
        ts_ms: None,
    })
}

fn take_quoted_body(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some((s.get(..i)?, s.get(i + 1..)?));
        }
        i += 1;
    }
    None
}

fn parse_ip_token(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    if let Some(inner) = trimmed.strip_prefix('[')
        && let Some((host, _)) = inner.split_once(']')
        && let Ok(ip) = host.parse::<IpAddr>()
    {
        return Some(canonical_ip(ip));
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && port.chars().all(|c| c.is_ascii_digit())
        && let Ok(ip) = host.parse::<IpAddr>()
    {
        return Some(canonical_ip(ip));
    }
    None
}
