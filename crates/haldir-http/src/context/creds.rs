//! Extracts SHA-256 credential hashes across all HTTP credential headers for `RevokeCredential` checks.

use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{HeaderMap, HeaderName};

use crate::header_text::{header_text, readable_headers};
use crate::persist::sha256_bytes;

const API_KEY_HEADERS: [HeaderName; 6] = [
    HeaderName::from_static("x-api-key"),
    HeaderName::from_static("api-key"),
    HeaderName::from_static("x-auth-token"),
    HeaderName::from_static("x-access-token"),
    HeaderName::from_static("private-token"),
    HeaderName::from_static("x-vault-token"),
];
const MAX_CREDS_PER_AUTH_HEADER: usize = 16;
const MAX_CREDS_PER_API_KEY_HEADER: usize = 16;
const MAX_CREDS_PER_COOKIE: usize = 256;
const MAX_COOKIE_HEADER_BYTES: usize = 64 * 1024;
const MAX_BASIC_AUTH_BYTES: usize = 512;

pub(crate) fn extract_all_credential_hashes(headers: &HeaderMap) -> Vec<[u8; 32]> {
    let headers = readable_headers(headers);
    let mut hashes = Vec::new();
    for auth in headers
        .get_all(AUTHORIZATION)
        .iter()
        .filter_map(header_text)
        .take(MAX_CREDS_PER_AUTH_HEADER)
    {
        extract_authorization_hashes(auth, &mut hashes);
    }
    for header_name in &API_KEY_HEADERS {
        for api_key in headers
            .get_all(header_name)
            .iter()
            .filter_map(header_text)
            .take(MAX_CREDS_PER_API_KEY_HEADER)
        {
            let trimmed = api_key.trim();
            if !trimmed.is_empty() {
                hashes.push(sha256_bytes(trimmed.as_bytes()));
            }
        }
    }
    extract_cookie_hashes(&headers, &mut hashes);
    hashes
}

fn extract_authorization_hashes(auth: &str, hashes: &mut Vec<[u8; 32]>) {
    let trimmed = auth.trim();
    let Some(at) = trimmed.as_bytes().iter().position(u8::is_ascii_whitespace) else {
        return;
    };
    let (Some(scheme), Some(rest)) = (trimmed.get(..at), trimmed.get(at..).map(str::trim)) else {
        return;
    };
    if rest.is_empty() {
        return;
    }
    if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("token") {
        hashes.push(sha256_bytes(rest.as_bytes()));
        // Many backends split the value at blanks and use the first word.
        if let Some(token) = rest
            .split_ascii_whitespace()
            .next()
            .filter(|token| token.len() < rest.len())
        {
            hashes.push(sha256_bytes(token.as_bytes()));
        }
    } else if scheme.eq_ignore_ascii_case("aws4-hmac-sha256") {
        for part in rest.split(',') {
            if let Some((k, v)) = part.split_once('=')
                && k.trim().eq_ignore_ascii_case("Credential")
                && let Some(akia) = v.trim().split('/').next()
                && !akia.is_empty()
            {
                hashes.push(sha256_bytes(akia.as_bytes()));
                break;
            }
        }
    } else if scheme.eq_ignore_ascii_case("basic")
        && let Some(decoded) = decode_basic_base64(rest)
        && let Ok(text) = std::str::from_utf8(&decoded)
    {
        let (name, password) = text.split_once(':').unwrap_or((text, ""));
        for part in [password.trim(), name.trim()] {
            if !part.is_empty() {
                hashes.push(sha256_bytes(part.as_bytes()));
            }
        }
    }
}

fn extract_cookie_hashes(headers: &HeaderMap, hashes: &mut Vec<[u8; 32]>) {
    let mut cookie_count = 0usize;
    let mut cookie_bytes = 0usize;
    'cookies: for cookie_hdr in headers.get_all(COOKIE).iter().filter_map(header_text) {
        let remaining = MAX_COOKIE_HEADER_BYTES.saturating_sub(cookie_bytes);
        if remaining == 0 {
            break;
        }
        let end = cookie_hdr.floor_char_boundary(cookie_hdr.len().min(remaining));
        let bounded = cookie_hdr.get(..end).unwrap_or("");
        cookie_bytes = cookie_bytes.saturating_add(bounded.len());
        for pair in bounded.split(';') {
            if cookie_count >= MAX_CREDS_PER_COOKIE {
                break 'cookies;
            }
            let Some((_, raw_val)) = pair.split_once('=') else {
                continue;
            };
            let trimmed = raw_val.trim();
            let candidate = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            if !candidate.is_empty() {
                hashes.push(sha256_bytes(candidate.as_bytes()));
                cookie_count += 1;
            }
        }
    }
}

/// Decodes standard RFC 4648 Base64 with indifferent padding (`=` optional), matching `scan_credentials.rs`.
fn decode_basic_base64(encoded: &str) -> Option<Vec<u8>> {
    let bytes = encoded.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_BASIC_AUTH_BYTES {
        return None;
    }
    let unpadded = match bytes {
        [rest @ .., b'=', b'='] if bytes.len().is_multiple_of(4) => rest,
        [rest @ .., b'='] if bytes.len().is_multiple_of(4) => rest,
        _ => bytes,
    };
    if unpadded.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((unpadded.len() / 4) * 3 + 2);
    let (chunks, rem) = unpadded.as_chunks::<4>();
    for chunk in chunks {
        let (a, b, c, d) = (
            b64_val(chunk[0])?,
            b64_val(chunk[1])?,
            b64_val(chunk[2])?,
            b64_val(chunk[3])?,
        );
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }
    if rem.len() == 2 {
        let (a, b) = (b64_val(rem[0])?, b64_val(rem[1])?);
        out.push((a << 2) | (b >> 4));
    } else if rem.len() == 3 {
        let (a, b, c) = (b64_val(rem[0])?, b64_val(rem[1])?, b64_val(rem[2])?);
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
    }
    Some(out)
}

const fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
