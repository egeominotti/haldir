use std::net::IpAddr;

use axum::extract::{Extension, Request};
use axum::http::header::{CONTENT_TYPE, HOST, ORIGIN};
use axum::http::{HeaderMap, StatusCode, Version};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use haldir_core::canonical_ip;
use haldir_enforce::{HEADER_SIGNATURE_256, verify_hmac_sha256_header};

use crate::persist::now_unix_ms;
use crate::state::{HttpState, PeerInfo};

const HEADER_TIMESTAMP: &str = "x-haldir-timestamp";
const HEADER_SEC_FETCH_SITE: &str = "sec-fetch-site";
const MAX_TIMESTAMP_SKEW_SECS: u64 = 300;

/// Control-plane middleware blocking DNS-rebinding (`Host`) and cross-origin browser CSRF
/// (`Origin`, `Sec-Fetch-Site`) against admin, metrics, and ingest endpoints.
pub(crate) async fn admin_security_guard(req: Request, next: Next) -> Response {
    if req.version() == Version::HTTP_11 && !req.headers().contains_key(HOST) {
        return (StatusCode::MISDIRECTED_REQUEST, "missing admin host header").into_response();
    }
    if let Err(resp) = validate_admin_request_headers(req.headers()) {
        return resp;
    }
    next.run(req).await
}

fn validate_admin_request_headers(headers: &HeaderMap) -> Result<(), Response> {
    let mut host_iter = headers.get_all(HOST).iter();
    if let Some(first_host) = host_iter.next() {
        if host_iter.next().is_some() {
            return Err((StatusCode::MISDIRECTED_REQUEST, "invalid admin host").into_response());
        }
        let allowed = first_host
            .to_str()
            .ok()
            .is_some_and(is_allowed_admin_host);
        if !allowed {
            return Err((StatusCode::MISDIRECTED_REQUEST, "invalid admin host").into_response());
        }
    }

    reject_cross_origin(headers)
}

/// Rejects requests a browser sends on behalf of another site (`Origin`, `Sec-Fetch-Site`).
pub(crate) fn reject_cross_origin(headers: &HeaderMap) -> Result<(), Response> {
    if headers.contains_key(ORIGIN) {
        return Err(
            (StatusCode::FORBIDDEN, "cross-origin admin request forbidden").into_response(),
        );
    }
    for val in headers.get_all(HEADER_SEC_FETCH_SITE) {
        let allowed = val.to_str().ok().is_some_and(|raw| {
            let trimmed = raw.trim();
            trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("same-origin")
        });
        if !allowed {
            return Err(
                (StatusCode::FORBIDDEN, "cross-origin admin request forbidden").into_response(),
            );
        }
    }
    Ok(())
}

fn is_allowed_admin_host(raw: &str) -> bool {
    let Some(host) = extract_host_without_port(raw) else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok()
}

fn extract_host_without_port(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ipv6, after) = rest.split_once(']')?;
        if after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok())
        {
            return Some(ipv6);
        }
        return None;
    }
    match trimmed.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            if !port.is_empty() && port.parse::<u16>().is_ok() {
                Some(host)
            } else {
                None
            }
        }
        _ => Some(trimmed),
    }
}

/// Returns `true` iff `Content-Type` has exact media type `application/json` (ignoring parameters).
pub(crate) fn has_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        .is_some_and(|m| m.eq_ignore_ascii_case("application/json"))
}

/// Extracts and validates an optional single `X-Haldir-Timestamp` unix-seconds header (+/- 300s).
fn extract_optional_timestamp(headers: &HeaderMap) -> Result<Option<&str>, Response> {
    let mut iter = headers.get_all(HEADER_TIMESTAMP).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
        return Err((StatusCode::UNAUTHORIZED, "stale request timestamp").into_response());
    }
    let now_secs = now_unix_ms() / 1_000;
    let valid = first
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok().map(|ts| (s, ts)))
        .filter(|(_, ts)| now_secs.abs_diff(*ts) <= MAX_TIMESTAMP_SKEW_SECS);
    let Some((ts_str, _)) = valid else {
        metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
        return Err((StatusCode::UNAUTHORIZED, "stale request timestamp").into_response());
    };
    Ok(Some(ts_str))
}

fn single_signature_header(headers: &HeaderMap) -> Result<&str, Response> {
    let mut iter = headers.get_all(HEADER_SIGNATURE_256).iter();
    let sig = iter.next().and_then(|v| v.to_str().ok()).unwrap_or("");
    if iter.next().is_some() {
        metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
        return Err((StatusCode::UNAUTHORIZED, "invalid webhook signature").into_response());
    }
    Ok(sig)
}

fn verify_v2_hmac(
    secret: &[u8],
    ts_str: &str,
    method: &str,
    path: &str,
    body: &[u8],
    sig: &str,
) -> bool {
    let mut payload =
        Vec::with_capacity(6 + ts_str.len() + method.len() + path.len() + body.len());
    payload.extend_from_slice(b"v2\n");
    payload.extend_from_slice(ts_str.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(method.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(path.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(body);
    verify_hmac_sha256_header(secret, &payload, sig)
}

/// Verifies HMAC-SHA256 using timestamp-bound `v2` signing when `X-Haldir-Timestamp` is
/// present, or legacy body-only signing when the timestamp header is omitted.
pub(crate) fn verify_signed_post_hmac(
    secret: &[u8],
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(), Response> {
    let ts_opt = extract_optional_timestamp(headers)?;
    let sig = single_signature_header(headers)?;
    let valid = match ts_opt {
        Some(ts_str) => verify_v2_hmac(secret, ts_str, method, path, body, sig),
        None => verify_hmac_sha256_header(secret, body, sig),
    };
    if !valid {
        metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
        return Err((StatusCode::UNAUTHORIZED, "invalid webhook signature").into_response());
    }
    Ok(())
}

/// Verifies mandatory timestamp-bound `v2` HMAC-SHA256 authentication (no legacy fallback).
pub(crate) fn verify_strict_v2_hmac(
    secret: &[u8],
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(), Response> {
    let Some(ts_str) = extract_optional_timestamp(headers)? else {
        metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
        return Err((StatusCode::UNAUTHORIZED, "missing request timestamp").into_response());
    };
    let sig = single_signature_header(headers)?;
    if !verify_v2_hmac(secret, ts_str, method, path, body, sig) {
        metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
        return Err((StatusCode::UNAUTHORIZED, "invalid webhook signature").into_response());
    }
    Ok(())
}

/// Verifies mandatory HMAC-SHA256 webhook signature (timestamp-bound `v2` when
/// `X-Haldir-Timestamp` is present; legacy body-only fallback when omitted).
pub(crate) fn verify_required_ingest_hmac(
    state: &HttpState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    missing_secret_msg: &'static str,
) -> Result<(), Response> {
    let secret_guard = state.ingest_secret();
    let Some(secret) = secret_guard.as_deref() else {
        return Err((StatusCode::SERVICE_UNAVAILABLE, missing_secret_msg).into_response());
    };
    verify_signed_post_hmac(secret, headers, method, path, body)
}

/// Enforces loopback OR timestamp-bound `v2` HMAC-SHA256 authentication on control-plane
/// admin read endpoints (`GET /_haldir/admin/bans` and `GET /_haldir/admin/bait-snippet`).
pub(crate) fn verify_admin_read_auth(
    state: &HttpState,
    peer_ext: Option<&Extension<PeerInfo>>,
    headers: &HeaderMap,
    path: &str,
) -> Result<(), Response> {
    let is_loopback = peer_ext.is_some_and(|ext| canonical_ip(ext.0.tcp_peer).is_loopback());
    if is_loopback {
        return Ok(());
    }
    let secret_guard = state.ingest_secret();
    let Some(secret) = secret_guard.as_deref() else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "admin read requires loopback peer or configured ingest secret",
        )
            .into_response());
    };
    let Some(ts_str) = extract_optional_timestamp(headers)? else {
        metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
        return Err((StatusCode::UNAUTHORIZED, "missing request timestamp").into_response());
    };
    let sig = single_signature_header(headers)?;
    if !verify_v2_hmac(secret, ts_str, "GET", path, b"", sig) {
        metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
        return Err((StatusCode::UNAUTHORIZED, "invalid webhook signature").into_response());
    }
    Ok(())
}
