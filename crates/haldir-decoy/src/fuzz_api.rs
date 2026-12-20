//! Pure, panic-free wire-parser fuzz entrypoints for `fuzz/fuzz_targets/fuzz_decoy_*.rs`.

use crate::postgres::{classify_pg_query, parse_cstr_lossy};
use crate::server::MAX_LINE_BYTES;

const MAX_RESP_ARGS: usize = 16;

/// Fuzzes bounded Redis RESP multibulk and inline framing on arbitrary byte slices.
pub fn fuzz_parse_redis_bytes(data: &[u8]) -> Option<Vec<String>> {
    let (first_line, rest) = split_bounded_line(data, MAX_LINE_BYTES)?;
    let Some(count_str) = first_line.strip_prefix('*') else {
        return Some(
            first_line
                .split_ascii_whitespace()
                .take(MAX_RESP_ARGS)
                .map(str::to_owned)
                .collect(),
        );
    };
    let count: usize = count_str.parse().ok()?;
    if count == 0 || count > MAX_RESP_ARGS {
        return None;
    }
    let mut cur = rest;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let (len_line, after_len) = split_bounded_line(cur, MAX_LINE_BYTES)?;
        let arg_len: usize = len_line.strip_prefix('$')?.parse().ok()?;
        if arg_len > MAX_LINE_BYTES || after_len.len() < arg_len.saturating_add(2) {
            return None;
        }
        let body = after_len.get(..arg_len)?;
        if after_len.get(arg_len..arg_len + 2) != Some(b"\r\n") {
            return None;
        }
        args.push(std::str::from_utf8(body).ok()?.to_owned());
        cur = after_len.get(arg_len + 2..)?;
    }
    Some(args)
}

/// Fuzzes bounded MySQL v10 packet framing and query classification on arbitrary byte slices.
pub fn fuzz_parse_mysql_bytes(data: &[u8]) -> Option<(u8, &'static str)> {
    if data.len() < 4 {
        return None;
    }
    let len = usize::from(data[0]) | (usize::from(data[1]) << 8) | (usize::from(data[2]) << 16);
    if len > MAX_LINE_BYTES || data.len() < 4usize.saturating_add(len) {
        return None;
    }
    let seq = data[3];
    let payload = data.get(4..4 + len)?;
    let (&cmd, body) = payload.split_first()?;
    let label = if cmd == 0x03 {
        let q = String::from_utf8_lossy(body);
        let upper = q.trim().to_ascii_uppercase();
        if upper.contains("SHOW DATABASES") { "show_databases" }
        else if upper.contains("SHOW TABLES") { "show_tables" }
        else if upper.contains("VERSION") { "select_version" }
        else if upper.starts_with("SELECT") { "select_query" }
        else { "query" }
    } else {
        "cmd"
    };
    Some((seq, label))
}

/// Fuzzes bounded Elasticsearch HTTP request-head parsing on arbitrary byte slices.
pub fn fuzz_parse_elastic_bytes(data: &[u8]) -> Option<(String, String)> {
    let slice = data.get(..data.len().min(MAX_LINE_BYTES))?;
    let head = String::from_utf8_lossy(slice);
    let first_line = head.lines().next()?;
    let mut parts = first_line.split_ascii_whitespace();
    let method = parts.next()?.to_ascii_uppercase();
    let target = parts.next()?.to_owned();
    Some((method, target))
}

/// Fuzzes bounded PostgreSQL wire v3 startup and frontend message framing on arbitrary byte slices.
pub fn fuzz_parse_postgres_bytes(data: &[u8]) -> Option<&'static str> {
    if data.len() >= 8 {
        let startup_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        let code = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        if (8..=MAX_LINE_BYTES).contains(&startup_len) && startup_len <= data.len() {
            if code == 80_877_103 {
                return Some("ssl_request");
            }
            if code == 196_608 {
                return Some("startup_v3");
            }
        }
    }
    if data.len() < 5 {
        return None;
    }
    let tag = data[0];
    let total = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
    if !(4..=MAX_LINE_BYTES).contains(&total) || data.len() < 1usize.saturating_add(total) {
        return None;
    }
    let payload = data.get(5..1 + total)?;
    if tag == b'Q' {
        let q = parse_cstr_lossy(payload);
        return Some(classify_pg_query(&q));
    }
    Some("msg")
}

fn split_bounded_line(data: &[u8], max_bytes: usize) -> Option<(&str, &[u8])> {
    let capped = data.get(..data.len().min(max_bytes))?;
    let (line_bytes, rest) = match capped.iter().position(|&b| b == b'\n') {
        Some(nl) => (capped.get(..nl)?, data.get(nl + 1..).unwrap_or(&[])),
        None => (capped, &[][..]),
    };
    let trimmed = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
    Some((std::str::from_utf8(trimmed).ok()?, rest))
}
