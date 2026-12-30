use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::http::header::{ACCEPT_ENCODING, COOKIE, FORWARDED, HOST, IF_MODIFIED_SINCE, IF_NONE_MATCH};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};

use haldir_core::HaldirConfig;
use tracing::warn;

use crate::http_guards::strip_hop_by_hop_headers;
use crate::persist::now_unix_ms;

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
/// Each one costs a full check. A chain of proxies that all add their own URI stays far below.
const MAX_OTHER_CHECK_URIS: usize = 8;

/// Marks a request that came to Haldir itself over HTTPS.
#[derive(Clone, Copy)]
pub(crate) struct ReceivedOverTls;

/// The site that the visitor asked for.
pub(crate) struct VisitedSite {
    pub(crate) host: Option<HeaderValue>,
    pub(crate) https: bool,
    /// Whether the app gets `host` as `Host`, and not the address in `http.upstream_url`.
    pub(crate) preserve_host: bool,
}

/// The host of a request: the one in its URI (HTTP/2, HTTP/3 and absolute URIs) before `Host`. `None`
/// if it names none, or nothing that is one.
pub(crate) fn visited_host(uri: &Uri, headers: &HeaderMap) -> Option<HeaderValue> {
    let mut fields = headers.get_all(HOST).iter();
    let host = match (uri.authority(), fields.next(), fields.next()) {
        (Some(authority), ..) => HeaderValue::from_str(authority.as_str()).ok()?,
        (None, Some(host), None) => host.clone(),
        _ => return None,
    };
    let valid = Authority::try_from(host.as_bytes()).is_ok_and(|a| !a.host().is_empty() && !a.as_str().contains('@'));
    valid.then_some(host)
}

/// Strips hop-by-hop and untrusted forwarding headers, negotiates `identity` for injectable
/// HTML responses, joins `Cookie` fields, and writes authoritative `X-Forwarded-For` / `X-Real-IP`
/// headers. Unless a trusted proxy is in front, which knows better, it also writes `X-Forwarded-Host`
/// and, for a visit over HTTPS, `X-Forwarded-Proto`.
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
    site: VisitedSite,
) {
    // DLP cannot read a compressed body, and what a path ends in says nothing about what answers it.
    let request_identity = !allowlisted
        && (inspect_response_dlp
            || (inject_web_canaries && *method == Method::GET && !is_static_asset_path(path)));
    strip_hop_by_hop_headers(headers);
    headers.remove(HOST);
    if !effective_peer_trusted {
        headers.remove(FORWARDED);
        headers.remove(&X_FORWARDED_HOST);
        headers.remove(&X_FORWARDED_PROTO);
        if let Some(host) = &site.host {
            headers.insert(X_FORWARDED_HOST, host.clone());
        }
        if site.https {
            headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static("https"));
        }
    }
    if site.preserve_host && let Some(host) = site.host {
        headers.insert(HOST, host);
    }
    if let Some(cookie) = joined_cookies(headers) {
        headers.insert(COOKIE, cookie);
    }
    if request_identity {
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }
    if inject_web_canaries && !allowlisted && path == "/robots.txt" {
        // The site knows nothing of the rules for the traps: it would tell a crawler without them that its copy is still good.
        headers.remove(IF_NONE_MATCH);
        headers.remove(IF_MODIFIED_SINCE);
    }
    if let Some(ip_val) = ip_header_value(client_ip) {
        headers.insert(X_FORWARDED_FOR, ip_val.clone());
        headers.insert(X_REAL_IP, ip_val);
    } else {
        headers.remove(X_FORWARDED_FOR);
        headers.remove(X_REAL_IP);
    }
}

/// The one `Cookie` value for a request that carries several fields, as HTTP/2 and HTTP/3 clients send
/// them. An HTTP/1.1 backend expects a single field (RFC 9113, section 8.2.3).
pub(crate) fn joined_cookies(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut fields = headers.get_all(COOKIE).iter().map(HeaderValue::as_bytes);
    let (first, second) = (fields.next()?, fields.next()?);
    let mut joined = first.to_vec();
    for field in std::iter::once(second).chain(fields) {
        joined.extend_from_slice(b"; ");
        joined.extend_from_slice(field);
    }
    HeaderValue::from_bytes(&joined).ok()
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

/// Says once a minute that a proxy is missing from `trusted_proxies`. Haldir must ignore its headers,
/// so all its visitors are one address and what they ask for is not seen.
pub(crate) fn warn_untrusted_proxy(peer: IpAddr) {
    static LAST_MINUTE: AtomicU64 = AtomicU64::new(0);
    if is_new_minute(&LAST_MINUTE) {
        warn!(
            peer = %peer.to_canonical(),
            "a check came from a proxy that is not in trusted_proxies: its headers are ignored, no visitor URI is checked and all its visitors share one address. Add the address to trusted_proxies"
        );
    }
}

/// Says once a minute that a ban hits a trusted proxy. The address stands for many visitors, for example
/// that of a Kubernetes node which rewrites the source of what it passes on. Loopback is no such case.
pub(crate) fn warn_banned_proxy(banned: Option<IpAddr>, policy: &HaldirConfig) {
    static LAST_MINUTE: AtomicU64 = AtomicU64::new(0);
    let Some(ip) = banned.filter(|ip| !ip.is_loopback() && policy.trusted_proxies.iter().any(|net| net.contains(ip))) else { return };
    if is_new_minute(&LAST_MINUTE) {
        warn!(
            client = %ip,
            "a ban was set for an address of trusted_proxies, which stands for many visitors: it can hit them all. The proxy in front does not see or does not pass on the address of the visitor"
        );
    }
}

/// Counts a request in which a trusted proxy names two different visitors, and says once a minute what that can mean.
pub(crate) fn warn_client_ip_headers_differ(proxy: IpAddr, believed: &'static str, other: &'static str) {
    static LAST_MINUTE: AtomicU64 = AtomicU64::new(0);
    metrics::counter!("haldir_client_ip_headers_differ_total").increment(1);
    if is_new_minute(&LAST_MINUTE) {
        warn!(
            peer = %proxy, believed, other,
            "a proxy in trusted_proxies sent headers that name different visitors. If it does not write the believed one itself, visitors choose the address that is banned, allowed and counted. Let it overwrite or remove all of X-Haldir-Client-IP, X-Forwarded-For and X-Real-IP, or name the one it writes in http.client_ip_header"
        );
    }
}

fn is_new_minute(last: &AtomicU64) -> bool {
    let minute = now_unix_ms() / 60_000;
    last.swap(minute, Ordering::Relaxed) != minute
}

/// Selects the authoritative request URI for `/_haldir/check`:
/// 1. Envoy `suffix_uri` (`/_haldir/check/<uri>`) takes strict precedence.
/// 2. From a trusted proxy `other`, one of [`other_check_uris`], or else `X-Original-URI` before
///    `X-Forwarded-Uri`. The last occurrence counts, and an empty value is no value.
/// 3. Fallback to the request URI itself.
pub(crate) fn select_check_raw_uri<'a>(
    suffix_uri: Option<&'a str>,
    trusted_peer: bool,
    uri: &'a Uri,
    headers: &'a HeaderMap,
    other: Option<&'a HeaderValue>,
) -> Cow<'a, str> {
    if let Some(suffix) = suffix_uri {
        return Cow::Borrowed(suffix);
    }
    if trusted_peer && let Some(value) = other.or_else(|| check_uri_headers(headers).next()) {
        return uri_header_text(value);
    }
    Cow::Borrowed(uri.path_and_query().map_or("/", |pq| pq.as_str()))
}

/// The different URIs that the headers name besides the one that normally counts, or `None` if there
/// are too many. A proxy that sets only one of the headers, or adds its own to those already there,
/// passes on what the visitor wrote, and nothing tells which is which.
pub(crate) fn other_check_uris(headers: &HeaderMap) -> Option<Vec<&HeaderValue>> {
    let mut uris = check_uri_headers(headers);
    let first = uris.next();
    let mut others = Vec::new();
    for uri in uris {
        if Some(uri) != first && !others.contains(&uri) {
            if others.len() == MAX_OTHER_CHECK_URIS {
                return None;
            }
            others.push(uri);
        }
    }
    Some(others)
}

fn check_uri_headers(headers: &HeaderMap) -> impl Iterator<Item = &HeaderValue> {
    ["x-original-uri", "x-forwarded-uri"]
        .into_iter()
        .flat_map(|name| headers.get_all(name).iter().rev())
        .filter(|value| !value.is_empty())
}

/// The URI in a proxy header. Proxies pass raw bytes on as the visitor sent them; they are written as
/// `%XX` here, so that they cannot make the whole URI unreadable.
fn uri_header_text(value: &HeaderValue) -> Cow<'_, str> {
    if let Ok(text) = value.to_str() {
        return Cow::Borrowed(text);
    }
    let mut text = String::with_capacity(value.len().saturating_add(16));
    for &byte in value.as_bytes() {
        if byte.is_ascii() {
            text.push(char::from(byte));
        } else {
            let _ = write!(text, "%{byte:02X}");
        }
    }
    Cow::Owned(text)
}

/// Selects the visitor's HTTP method for `/_haldir/check` from trusted-proxy `X-Original-Method` /
/// `X-Forwarded-Method` before falling back to the subrequest method itself (since
/// Caddy/Nginx `forward_auth` always issue `GET`).
///
/// A proxy may set one of the two and pass the other on from the visitor. When they differ, `POST`
/// wins over other writes and those over reads: a forged header cannot hide a submission.
pub(crate) fn select_check_method<'a>(
    trusted_peer: bool,
    method: &'a Method,
    headers: &'a HeaderMap,
) -> &'a str {
    if !trusted_peer {
        return method.as_str();
    }
    ["x-original-method", "x-forwarded-method"]
        .into_iter()
        .flat_map(|name| headers.get_all(name))
        .filter_map(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .max_by_key(|value| match value.to_ascii_uppercase().as_str() {
            "POST" => 2u8,
            "GET" | "HEAD" | "OPTIONS" => 0,
            _ => 1,
        })
        .unwrap_or_else(|| method.as_str())
}

/// The status of a tarpit answer: `403`, or `418` when the proxy asks for it (`?tarpit_status=418`).
pub(crate) fn parse_tarpit_status(query: Option<&str>) -> StatusCode {
    let Some(q) = query else {
        return StatusCode::FORBIDDEN;
    };
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "tarpit_status"
            && v == "418"
        {
            return StatusCode::IM_A_TEAPOT;
        }
    }
    StatusCode::FORBIDDEN
}
