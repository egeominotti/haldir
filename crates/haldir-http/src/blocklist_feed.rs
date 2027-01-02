//! Universal authenticated External Dynamic List (EDL) / URL-Table blocklist feed
//! (`GET` / `HEAD /_haldir/admin/blocklist.txt`) for OPNsense, pfSense, MikroTik, Palo Alto,
//! FortiGate, HAProxy, and Nginx perimeter firewalls.

use axum::extract::{Extension, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_NONE_MATCH,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use haldir_core::{
    EdlFamily, EdlFormat, EdlQuery, EdlVerdictFilter, canonical_ip, render_edl_feed,
};
use subtle::ConstantTimeEq as _;

use crate::admin_guard::verify_admin_read_auth;
use crate::persist::now_unix_ms;
use crate::state::{HttpState, PeerInfo};

const FEED_PATH: &str = "/_haldir/admin/blocklist.txt";
const HEADER_FEED_ENTRIES: HeaderName = HeaderName::from_static("x-haldir-feed-entries");
const MAX_AUTH_HEADER_BYTES: usize = 512;

/// Serves `GET` / `HEAD /_haldir/admin/blocklist.txt` on the control-plane admin listener.
pub(crate) async fn handle_blocklist_feed(
    State(state): State<HttpState>,
    method: Method,
    uri: Uri,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = verify_feed_auth_for(&state, peer_ext.as_ref(), &headers, FEED_PATH) {
        record_feed_metric("auth_denied", "none", "none");
        return resp;
    }
    let query = match parse_edl_query(uri.query()) {
        Ok(q) => q,
        Err(msg) => {
            record_feed_metric("400", "invalid", "invalid");
            return (StatusCode::BAD_REQUEST, msg).into_response();
        }
    };

    let (allowlist, entries) = state.ban_table.list_edl_entries(now_unix_ms());
    let (body, etag_bytes, count) = render_edl_feed(&entries, &allowlist, query);
    let etag_val = format_etag(etag_bytes);

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
    resp_headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(hv) = HeaderValue::from_str(&etag_val) {
        resp_headers.insert(ETAG, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&count.to_string()) {
        resp_headers.insert(HEADER_FEED_ENTRIES, hv);
    }

    if matches_if_none_match(&headers, &etag_val) {
        record_feed_metric("304", query.format.as_str(), query.family.as_str());
        return (StatusCode::NOT_MODIFIED, resp_headers).into_response();
    }

    if let Ok(hv) = HeaderValue::from_str(&body.len().to_string()) {
        resp_headers.insert(CONTENT_LENGTH, hv);
    }
    record_feed_metric("200", query.format.as_str(), query.family.as_str());
    if method == Method::HEAD {
        (StatusCode::OK, resp_headers).into_response()
    } else {
        (StatusCode::OK, resp_headers, body).into_response()
    }
}

fn record_feed_metric(status: &'static str, format: &'static str, family: &'static str) {
    metrics::counter!(
        "haldir_blocklist_feed_requests_total",
        "status" => status,
        "format" => format,
        "family" => family
    )
    .increment(1);
}

/// Enforces `blocklist_feed_allowed_cidrs` (for non-loopback peers) and least-privilege feed auth:
/// - If `Authorization` is present, validates constant-time `Bearer` or `Basic` token against
///   `http.blocklist_feed_token_env` (fails closed with `401` on mismatch even from loopback).
/// - If `Authorization` is absent, falls back to standard `verify_admin_read_auth` (loopback or
///   timestamp-bound `v2` HMAC using `ingest_secret`).
pub(crate) fn verify_feed_auth_for(
    state: &HttpState,
    peer_ext: Option<&Extension<PeerInfo>>,
    headers: &HeaderMap,
    path: &str,
) -> Result<(), Response> {
    let snap = state.snapshot();
    let peer_ip = peer_ext.map(|ext| canonical_ip(ext.0.tcp_peer));
    let is_loopback = peer_ip.is_some_and(|ip| ip.is_loopback());
    let allowed = &snap.policy.http.blocklist_feed_allowed_cidrs;
    if !allowed.is_empty() && !is_loopback {
        let permitted = peer_ip.is_some_and(|ip| allowed.iter().any(|net| net.contains(&ip)));
        if !permitted {
            return Err((StatusCode::FORBIDDEN, "blocklist feed peer not in allowed CIDRs").into_response());
        }
    }

    let mut auth_iter = headers.get_all(AUTHORIZATION).iter();
    if let Some(first) = auth_iter.next() {
        if auth_iter.next().is_some() || first.len() > MAX_AUTH_HEADER_BYTES {
            return Err((StatusCode::UNAUTHORIZED, "invalid blocklist feed authorization").into_response());
        }
        let Some(expected) = snap.blocklist_feed_token.as_deref() else {
            return Err((StatusCode::UNAUTHORIZED, "blocklist feed token is not configured").into_response());
        };
        let valid = first
            .to_str()
            .ok()
            .is_some_and(|raw| verify_bearer_or_basic(raw.trim(), expected));
        if !valid {
            return Err((StatusCode::UNAUTHORIZED, "invalid blocklist feed token").into_response());
        }
        return Ok(());
    }

    verify_admin_read_auth(state, peer_ext, headers, path)
}

fn verify_bearer_or_basic(raw: &str, expected: &[u8]) -> bool {
    if expected.is_empty() {
        return false;
    }
    let Some((scheme, rest)) = raw.split_once(' ') else {
        return false;
    };
    let cred = rest.trim();
    if scheme.eq_ignore_ascii_case("Bearer") {
        return ct_eq_bytes(cred.as_bytes(), expected);
    }
    if scheme.eq_ignore_ascii_case("Basic") {
        let Some(decoded) = decode_base64_bounded(cred.as_bytes()) else {
            return false;
        };
        let Some(colon) = decoded.iter().position(|&b| b == b':') else {
            return false;
        };
        let password = decoded.get(colon + 1..).unwrap_or(&[]);
        return ct_eq_bytes(password, expected);
    }
    false
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn decode_base64_bounded(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() > MAX_AUTH_HEADER_BYTES || !input.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    for (idx, chunk) in input.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == input.len() / 4;
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return None;
        }
        if pad2 && !pad3 {
            return None;
        }
        out.push((a << 2) | (b >> 4));
        if !pad2 {
            let c = b64_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if !pad3 {
                let d = b64_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn parse_edl_query(raw: Option<&str>) -> Result<EdlQuery, &'static str> {
    let mut out = EdlQuery::default();
    let Some(qs) = raw else { return Ok(out); };
    for pair in qs.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').ok_or("malformed blocklist feed query parameter")?;
        match k {
            "family" => out.family = EdlFamily::parse(v).ok_or("invalid `family` (use all|v4|v6)")?,
            "verdict" => out.verdict = EdlVerdictFilter::parse(v).ok_or("invalid `verdict` (use drop|all)")?,
            "format" => out.format = EdlFormat::parse(v).ok_or("invalid `format` (use plain|cidr|nginx|haproxy)")?,
            "comments" => {
                out.include_comments = match v {
                    "0" | "false" => false,
                    "1" | "true" => true,
                    _ => return Err("invalid `comments` (use 0|1)"),
                };
            }
            _ => return Err("unknown blocklist feed query parameter"),
        }
    }
    Ok(out)
}

pub(crate) fn format_etag(bytes: [u8; 8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(26);
    out.push_str("\"haldir-");
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out.push('"');
    out
}

pub(crate) fn matches_if_none_match(headers: &HeaderMap, etag: &str) -> bool {
    headers.get_all(IF_NONE_MATCH).iter().any(|hv| {
        hv.to_str().ok().is_some_and(|raw| {
            raw.split(',').any(|tag| {
                let t = tag.trim();
                let unweak = t.strip_prefix("W/").unwrap_or(t);
                t == "*" || unweak == etag
            })
        })
    })
}
