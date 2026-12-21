use std::io::Write as _;
use std::net::IpAddr;

use axum::http::header::{ACCEPT_ENCODING, FORWARDED, HOST};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};

use crate::http_guards::strip_hop_by_hop_headers;

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// Strips hop-by-hop and untrusted forwarding headers, negotiates `identity` for injectable
/// HTML responses, and writes authoritative `X-Forwarded-For` / `X-Real-IP` headers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_upstream_headers(
    headers: &mut HeaderMap,
    method: &Method,
    path: &str,
    client_ip: IpAddr,
    effective_peer_trusted: bool,
    inject_web_canaries: bool,
    inspect_response_dlp: bool,
    allowlisted: bool,
) {
    let request_identity = !allowlisted
        && !is_static_asset_path(path)
        && ((inject_web_canaries && *method == Method::GET) || inspect_response_dlp);
    strip_hop_by_hop_headers(headers);
    headers.remove(HOST);
    if !effective_peer_trusted {
        headers.remove(FORWARDED);
        headers.remove(&X_FORWARDED_HOST);
        headers.remove(&X_FORWARDED_PROTO);
    }
    if request_identity {
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }
    if let Some(ip_val) = ip_header_value(client_ip) {
        headers.insert(X_FORWARDED_FOR, ip_val.clone());
        headers.insert(X_REAL_IP, ip_val);
    } else {
        headers.remove(X_FORWARDED_FOR);
        headers.remove(X_REAL_IP);
    }
}

fn ip_header_value(ip: IpAddr) -> Option<HeaderValue> {
    let mut buf = [0u8; 45];
    let remaining = {
        let mut dst: &mut [u8] = &mut buf;
        write!(dst, "{ip}").ok()?;
        dst.len()
    };
    let written = buf.len().saturating_sub(remaining);
    HeaderValue::from_bytes(buf.get(..written)?).ok()
}

fn is_static_asset_path(path: &str) -> bool {
    let Some((_, ext)) = path.rsplit_once('.') else {
        return false;
    };
    const STATIC_EXTS: [&str; 21] = [
        "css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "woff",
        "woff2", "ttf", "eot", "avif", "mp4", "webm", "pdf", "zip", "gz",
    ];
    STATIC_EXTS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

/// Returns `true` when a `/_haldir/check` request carries reverse-proxy forwarding markers.
pub(crate) fn has_proxied_check_marker(suffix_uri: Option<&str>, headers: &HeaderMap) -> bool {
    suffix_uri.is_some()
        || headers.contains_key("x-original-uri")
        || headers.contains_key("x-forwarded-uri")
        || headers.contains_key("x-forwarded-host")
        || headers.contains_key("x-forwarded-method")
}

/// Selects the authoritative request URI for `/_haldir/check`:
/// 1. Envoy `suffix_uri` (`/_haldir/check/<uri>`) takes strict precedence.
/// 2. Trusted-proxy `X-Original-URI` (last occurrence) before `X-Forwarded-Uri` (last occurrence).
/// 3. Fallback to the request URI itself.
pub(crate) fn select_check_raw_uri<'a>(
    suffix_uri: Option<&'a str>,
    trusted_peer: bool,
    uri: &'a Uri,
    headers: &'a HeaderMap,
) -> &'a str {
    if let Some(suffix) = suffix_uri {
        return suffix;
    }
    if trusted_peer {
        let orig = headers.get_all("x-original-uri").iter().next_back();
        let chosen = if orig.is_some() {
            orig
        } else {
            headers.get_all("x-forwarded-uri").iter().next_back()
        };
        if let Some(val) = chosen.and_then(|v| v.to_str().ok()) {
            return val;
        }
    }
    uri.path_and_query().map_or("/", |pq| pq.as_str())
}

/// Selects the authoritative HTTP method for `/_haldir/check`, honoring trusted-proxy
/// `X-Original-Method` / `X-Forwarded-Method` (last occurrence) before falling back to
/// the subrequest method itself (since Caddy/Nginx `forward_auth` always issue `GET`).
pub(crate) fn select_check_method<'a>(
    trusted_peer: bool,
    method: &'a Method,
    headers: &'a HeaderMap,
) -> &'a str {
    if trusted_peer {
        let orig = headers.get_all("x-original-method").iter().next_back();
        let chosen = if orig.is_some() {
            orig
        } else {
            headers.get_all("x-forwarded-method").iter().next_back()
        };
        if let Some(val) = chosen
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return val;
        }
    }
    method.as_str()
}
