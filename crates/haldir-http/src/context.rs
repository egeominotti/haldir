use std::net::IpAddr;

use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use haldir_core::actor::compute_http_fingerprint_iter;
use haldir_core::policy::CLIENT_IP_HEADERS;
use haldir_core::{
    ActorKey, DeploymentMode, HaldirConfig, canonical_ip, ipv6_prefix_cidr_for_ip, parse_forwarded_ip, validate_ja4_trusted,
};
use ipnet::IpNet;

use crate::audit_log::audit_method;
use crate::header_text::{header_text, readable_headers};
use crate::persist::sha256_bytes;
use crate::proxy_warnings::warn_client_ip_headers_differ;
use crate::state::{HttpState, PeerInfo, RequestContext};

const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const MAX_CREDS_PER_AUTH_HEADER: usize = 16;
const MAX_CREDS_PER_API_KEY_HEADER: usize = 16;
const MAX_CREDS_PER_COOKIE: usize = 32;

/// Whom the requests and connections of `ip` count towards. An IPv6 client is its prefix where bans are per prefix.
pub(crate) fn client_net(policy: &HaldirConfig, ip: IpAddr) -> IpAddr {
    ipv6_prefix_cidr_for_ip(ip, policy.enforce.ipv6_prefix_ban_len).map_or(ip, |net| net.network())
}

pub(crate) fn is_trusted_peer(peer_ip: IpAddr, state: &HttpState) -> bool {
    let canon = canonical_ip(peer_ip);
    state
        .policy()
        .trusted_proxies
        .iter()
        .any(|net| net.contains(&canon))
}

/// Whether what the sender of a request says in its headers about the visitor is believed.
pub(crate) fn is_told_by_proxy(peer: PeerInfo, state: &HttpState) -> bool {
    is_trusted_peer(peer.tcp_peer, state) && peer.proxy_v2_ip.is_none_or(|ip| is_trusted_peer(ip, state))
}

pub(crate) fn resolve_request_context(
    peer: PeerInfo,
    method: &str,
    headers: &HeaderMap,
    state: &HttpState,
) -> RequestContext {
    let policy = state.policy();
    let tcp_peer = canonical_ip(peer.tcp_peer);
    let trusted_peer = policy.trusted_proxies.iter().any(|net| net.contains(&tcp_peer));
    let (effective_peer, effective_peer_trusted) = if trusted_peer {
        if let Some(pv2_ip) = peer.proxy_v2_ip {
            let eff = canonical_ip(pv2_ip);
            (
                eff,
                policy.trusted_proxies.iter().any(|net| net.contains(&eff)),
            )
        } else {
            (tcp_peer, true)
        }
    } else {
        (tcp_peer, false)
    };

    let resolved = if effective_peer_trusted {
        resolve_trusted_client_ip(headers, &policy, tcp_peer)
    } else {
        None
    };
    let client_ip_resolved_from_header = resolved.is_some();
    let client_ip = resolved.unwrap_or(effective_peer);

    let (actor_key, fingerprint) = if policy.nat_safe_inline_blocking
        && matches!(
            policy.mode,
            DeploymentMode::Inline | DeploymentMode::ForwardAuth
        )
    {
        let fp = compute_http_fingerprint_lazy(effective_peer_trusted, method, headers);
        (
            ActorKey::Session {
                ip: client_ip,
                fingerprint: fp,
            },
            Some(fp),
        )
    } else {
        (ActorKey::Ip(client_ip), None)
    };

    RequestContext {
        client_ip,
        client_ip_resolved_from_header,
        effective_peer_trusted,
        trusted_peer,
        actor_key,
        fingerprint,
        method: audit_method(method),
    }
}

#[derive(Clone, Copy)]
struct HeaderNames<'a>(&'a HeaderMap);

struct HeaderNameCursor<'a>(axum::http::header::Keys<'a, axum::http::HeaderValue>);

impl<'a> Iterator for HeaderNameCursor<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(HeaderName::as_str)
    }
}

impl<'a> IntoIterator for HeaderNames<'a> {
    type Item = &'a str;
    type IntoIter = HeaderNameCursor<'a>;

    fn into_iter(self) -> Self::IntoIter {
        HeaderNameCursor(self.0.keys())
    }
}

fn compute_http_fingerprint_lazy(
    effective_peer_trusted: bool,
    _method: &str,
    headers: &HeaderMap,
) -> [u8; 16] {
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let ja4 = if effective_peer_trusted {
        headers
            .get_all("x-ja4")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(validate_ja4_trusted)
    } else {
        None
    };
    compute_http_fingerprint_iter(HeaderNames(headers), ua, ja4)
}

pub(crate) fn resolve_fingerprint_hex(
    ctx: &RequestContext,
    method: &str,
    headers: &HeaderMap,
) -> String {
    let fp = ctx.fingerprint.unwrap_or_else(|| {
        compute_http_fingerprint_lazy(ctx.effective_peer_trusted, method, headers)
    });
    let mut out = [0u8; 32];
    for (idx, byte) in fp.iter().enumerate() {
        out[idx * 2] = HEX_LOWER[usize::from(byte >> 4)];
        out[idx * 2 + 1] = HEX_LOWER[usize::from(byte & 0x0f)];
    }
    String::from_utf8(out.to_vec()).unwrap_or_default()
}

/// The visitor as the proxy names him: in `http.client_ip_header`, or else in the first of the headers that is there.
/// A proxy that sets one of them and passes on the others lets the visitor choose, so it is told when they differ.
fn resolve_trusted_client_ip(headers: &HeaderMap, policy: &HaldirConfig, proxy: IpAddr) -> Option<IpAddr> {
    let named_in = |name: &'static str| Some((name, client_named_in(name, headers, &policy.trusted_proxies)?));
    if let Some(only) = policy.http.client_ip_header.as_deref() {
        return CLIENT_IP_HEADERS.into_iter().find(|name| name.eq_ignore_ascii_case(only)).and_then(named_in)?.1;
    }
    let mut named = CLIENT_IP_HEADERS.into_iter().filter_map(named_in);
    let (believed, client) = named.next()?;
    if let Some((other, _)) = named.find(|(_, other)| *other != client) {
        warn_client_ip_headers_differ(proxy, believed, other);
    }
    client
}

/// Whom this header names. `None` if it is missing, and `Some(None)` if it is there and names nobody.
fn client_named_in(name: &str, headers: &HeaderMap, trusted_proxies: &[IpNet]) -> Option<Option<IpAddr>> {
    let mut fields = headers.get_all(name).iter();
    let last = fields.next_back()?;
    Some(if name == "x-forwarded-for" {
        nearest_stranger(std::iter::once(last).chain(fields.rev()), trusted_proxies)
    } else {
        last.to_str().ok().and_then(parse_forwarded_ip)
    })
}

/// Each proxy adds the address it was called from, so the list is read from its end, past those of trusted proxies.
fn nearest_stranger<'a>(fields_from_the_last: impl Iterator<Item = &'a HeaderValue>, trusted_proxies: &[IpNet]) -> Option<IpAddr> {
    let mut last_valid = None;
    for part in fields_from_the_last.flat_map(|value| value.as_bytes().rsplit(|&b| b == b',')).map(<[u8]>::trim_ascii) {
        if part.is_empty() {
            continue;
        }
        let Some(ip) = std::str::from_utf8(part).ok().and_then(parse_forwarded_ip) else {
            break;
        };
        last_valid = Some(ip);
        if !trusted_proxies.iter().any(|net| net.contains(&ip)) {
            break;
        }
    }
    last_valid
}

pub(crate) fn extract_all_credential_hashes(headers: &HeaderMap) -> Vec<[u8; 32]> {
    let headers = readable_headers(headers);
    let mut hashes = Vec::new();
    for auth in headers
        .get_all(AUTHORIZATION)
        .iter()
        .filter_map(header_text)
        .take(MAX_CREDS_PER_AUTH_HEADER)
    {
        let trimmed = auth.trim();
        if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) {
            let rest = rest.trim();
            if scheme.eq_ignore_ascii_case("bearer") && !rest.is_empty() {
                hashes.push(sha256_bytes(rest.as_bytes()));
                // Many backends split the value at blanks and use the first word.
                if let Some(token) = rest.split_ascii_whitespace().next().filter(|token| token.len() < rest.len()) {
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
            }
        }
    }
    for api_key in headers
        .get_all(&X_API_KEY)
        .iter()
        .filter_map(header_text)
        .take(MAX_CREDS_PER_API_KEY_HEADER)
    {
        let trimmed = api_key.trim();
        if !trimmed.is_empty() {
            hashes.push(sha256_bytes(trimmed.as_bytes()));
        }
    }
    let mut cookie_count = 0usize;
    'cookies: for cookie_hdr in headers.get_all(COOKIE).iter().filter_map(header_text) {
        for pair in cookie_hdr.split(';') {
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
    hashes
}

pub(crate) fn split_uri_path_query(raw: &str) -> (&str, Option<&str>) {
    let trimmed = if let Some(after_scheme) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    {
        after_scheme
            .find('/')
            .map_or("/", |idx| &after_scheme[idx..])
    } else {
        raw
    };
    let no_frag = trimmed.split('#').next().unwrap_or(trimmed);
    match no_frag.split_once('?') {
        Some((p, q)) => (if p.is_empty() { "/" } else { p }, Some(q)),
        None => (if no_frag.is_empty() { "/" } else { no_frag }, None),
    }
}
