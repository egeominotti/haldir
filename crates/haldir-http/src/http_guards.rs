use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody as _};
use axum::http::header::{CONNECTION, CONTENT_LENGTH, TRANSFER_ENCODING};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use haldir_core::{CanonicalError, HaldirConfig, MAX_FIELD_SCAN_BYTES, WafMode, normalize_path_cow};

const HOP_BY_HOP_HEADERS: [HeaderName; 9] = [
    HeaderName::from_static("connection"),
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-authenticate"),
    HeaderName::from_static("proxy-authorization"),
    HeaderName::from_static("proxy-connection"),
    HeaderName::from_static("te"),
    HeaderName::from_static("trailer"),
    HeaderName::from_static("transfer-encoding"),
    HeaderName::from_static("upgrade"),
];

const PROTECTED_CONNECTION_HEADERS: [&[u8]; 14] = [
    b"x-forwarded-for",
    b"x-real-ip",
    b"x-haldir-client-ip",
    b"x-original-uri",
    b"x-forwarded-uri",
    b"x-forwarded-method",
    b"x-forwarded-host",
    b"x-forwarded-proto",
    b"forwarded",
    b"x-ja4",
    b"authorization",
    b"cookie",
    b"x-api-key",
    // Without it a backend can read a body in another way than the WAF did.
    b"content-type",
];

/// Returns `true` if any `Connection` header nominates a security-critical header as hop-by-hop.
pub(crate) fn has_malicious_hop_by_hop_connection(headers: &HeaderMap) -> bool {
    for value in headers.get_all(CONNECTION) {
        let bytes = value.as_bytes();
        if bytes.eq_ignore_ascii_case(b"keep-alive") || bytes.eq_ignore_ascii_case(b"close") {
            continue;
        }
        for raw_token in bytes.split(|&b| b == b',') {
            let token = raw_token.trim_ascii();
            if PROTECTED_CONNECTION_HEADERS
                .iter()
                .any(|protected| token.eq_ignore_ascii_case(protected))
            {
                return true;
            }
        }
    }
    false
}

/// Removes all headers dynamically nominated by `Connection` headers as well as the standard
/// RFC 9110 / legacy hop-by-hop header set (including `Proxy-Connection`).
pub(crate) fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let mut nominated: Vec<HeaderName> = Vec::new();
    for value in headers.get_all(CONNECTION) {
        if let Ok(raw) = value.to_str() {
            for token in raw.split(',') {
                let trimmed = token.trim();
                if trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("keep-alive")
                    || trimmed.eq_ignore_ascii_case("close")
                {
                    continue;
                }
                if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) {
                    nominated.push(name);
                }
            }
        }
    }
    for name in nominated {
        headers.remove(&name);
    }
    for name in &HOP_BY_HOP_HEADERS {
        headers.remove(name);
    }
}

/// Validates `Content-Length` on requests without a body, which are `GET`, `HEAD` and those that are `empty`, to
/// prevent HTTP/1.1 keep-alive request smuggling / desync against upstream pools. `GET` and `HEAD` lose it.
pub(crate) fn sanitize_bodyless_content_length(
    method: &Method,
    empty: bool,
    headers: &mut HeaderMap,
) -> Result<(), Response> {
    let is_read = matches!(*method, Method::GET | Method::HEAD);
    if !is_read && !empty {
        return Ok(());
    }
    if is_read && headers.contains_key(TRANSFER_ENCODING) {
        return Err(bad_request_close_response(
            "transfer-encoding not allowed on bodyless request",
        ));
    }
    let is_zero = |val: &HeaderValue| val.to_str().ok().and_then(|s| s.trim().parse::<usize>().ok()) == Some(0);
    if !headers.get_all(CONTENT_LENGTH).iter().all(is_zero) {
        return Err(bad_request_close_response(
            "invalid content-length on bodyless request",
        ));
    }
    let was_named = headers.remove(CONTENT_LENGTH).is_some();
    // Some servers answer 411 to a method that normally has a body if nothing says that there is none.
    if !is_read && (was_named || matches!(*method, Method::POST | Method::PUT | Method::PATCH)) {
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    }
    Ok(())
}

/// Ensures an inline request targeting a configured non-empty upstream base path cannot
/// escape that prefix via dot-segments, percent-encoded dot-segments, backslashes, or `OPTIONS *`.
pub(crate) fn validate_upstream_base_path(
    base_path: &str,
    path_and_query: &str,
    raw_path: &str,
    resolved_url_path: &str,
) -> Result<(), Response> {
    if base_path.is_empty() {
        // URL parsing makes a slash of a backslash and resolves `..`, even in a path that could not be
        // normalised for inspection: the upstream would get another path than the inspected one.
        let resolved_dots = raw_path.split('/').count() != resolved_url_path.split('/').count();
        if raw_path.contains('\\') || (resolved_dots && normalize_path_cow(raw_path).is_err()) {
            return Err(bad_request_close_response("invalid path"));
        }
        return Ok(());
    }
    if !path_and_query.starts_with('/') {
        return Err(bad_request_close_response("invalid upstream path"));
    }
    if contains_backslash_hint(raw_path) {
        return Err(bad_request_close_response("upstream base path escape rejected"));
    }
    if !path_within_base(resolved_url_path, base_path) {
        return Err(bad_request_close_response("upstream base path escape rejected"));
    }
    let combined = format!("{base_path}{raw_path}");
    match normalize_path_cow(&combined) {
        Ok(normalized) if path_within_base(&normalized, base_path) => Ok(()),
        Ok(_) | Err(CanonicalError::NullByte) => {
            Err(bad_request_close_response("upstream base path escape rejected"))
        }
        Err(_) => {
            if contains_dot_escape_hint(raw_path) {
                Err(bad_request_close_response("upstream base path escape rejected"))
            } else {
                Ok(())
            }
        }
    }
}

fn path_within_base(candidate: &str, base_path: &str) -> bool {
    candidate
        .strip_prefix(base_path)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn contains_backslash_hint(raw_path: &str) -> bool {
    if raw_path.contains('\\') {
        return true;
    }
    if !raw_path.contains('%') {
        return false;
    }
    let lower = raw_path.to_ascii_lowercase();
    lower.contains("%5c") || lower.contains("%255c")
}

fn contains_dot_escape_hint(raw_path: &str) -> bool {
    let lower = raw_path.to_ascii_lowercase();
    lower.contains("..") || lower.contains("%2e") || lower.contains("%252e")
}

/// Whether a server drops segments of `raw_path` and so serves another path than the one written:
/// `.` and `..`, also encoded or with `;params`, and runs of slashes. A single `//` may be a URL.
pub(crate) fn has_dropped_segments(raw_path: &str) -> bool {
    let mut path = raw_path.to_ascii_lowercase();
    for (encoded, decoded) in [("%25", "%"), ("%25", "%"), ("%2e", "."), ("%2f", "/"), ("%5c", "/"), ("\\", "/")] {
        path = path.replace(encoded, decoded);
    }
    let mut names = path.split('/').map(|segment| segment.split_once(';').map_or((segment, false), |(n, _)| (n, true)));
    path.contains("///") || names.any(|(name, has_params)| matches!(name, "." | "..") || (has_params && name.is_empty()))
}

/// Whether the end of `uri` was passed over: no trap and no detector reads further than this. The
/// inline proxy cannot receive such a URI, and browsers send none.
pub(crate) fn is_uri_unread(policy: &HaldirConfig, uri: &str) -> bool {
    let is_inspected = policy.http.exploit_traps || (policy.waf.enabled && policy.waf.mode != WafMode::Detect);
    is_inspected && !policy.shadow_mode && uri.len() > MAX_FIELD_SCAN_BYTES
}

/// Reads an HTTP request body with streaming size and total timeout bounds.
pub(crate) async fn read_bounded_body(
    body: Body,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Bytes, StatusCode> {
    if body.size_hint().lower() > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let read_fut = async move {
        let mut stream = body.into_data_stream();
        let mut buf = Vec::new();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|_| StatusCode::BAD_REQUEST)?;
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(buf))
    };
    tokio::time::timeout(timeout, read_fut)
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
}

/// A refusal has no text: every node would say the same words, and no site does. `reason` goes to the log.
pub(crate) fn refuse(status: StatusCode, reason: &'static str) -> Response {
    tracing::debug!(status = status.as_u16(), reason, "request refused");
    status.into_response()
}

fn refuse_and_close(status: StatusCode, reason: &'static str) -> Response {
    let mut answer = refuse(status, reason);
    answer.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
    answer
}

pub(crate) fn not_found() -> Response { refuse(StatusCode::NOT_FOUND, "nothing here") }

/// Converts a [`read_bounded_body`] status code into a connection-closing HTTP error response.
pub(crate) fn body_read_error_response(status: StatusCode) -> Response {
    refuse_and_close(status, match status {
        StatusCode::REQUEST_TIMEOUT => "request body timed out",
        StatusCode::PAYLOAD_TOO_LARGE => "request body too large",
        _ => "invalid request body",
    })
}

/// Returns a `403 Forbidden` response with `Connection: close` so keep-alive sockets terminate.
pub(crate) fn drop_close_response() -> Response { refuse_and_close(StatusCode::FORBIDDEN, "banned") }

/// Returns a `400 Bad Request` response with `Connection: close`.
pub(crate) fn bad_request_close_response(reason: &'static str) -> Response { refuse_and_close(StatusCode::BAD_REQUEST, reason) }

/// RAII per-IP concurrent TCP connection limiter preventing single-IP socket pool exhaustion.
#[derive(Clone, Default)]
pub(crate) struct PerIpConnLimiter {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

pub(crate) struct PerIpConnGuard {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl PerIpConnLimiter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn try_acquire(&self, ip: IpAddr, limit: usize) -> Option<PerIpConnGuard> {
        let cap = limit.max(1);
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let current = guard.get(&ip).copied().unwrap_or(0);
        if current >= cap {
            return None;
        }
        guard.insert(ip, current.saturating_add(1));
        Some(PerIpConnGuard {
            counts: Arc::clone(&self.counts),
            ip,
        })
    }
}

impl Drop for PerIpConnGuard {
    fn drop(&mut self) {
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = guard.get_mut(&self.ip) {
            if *count <= 1 {
                guard.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}
