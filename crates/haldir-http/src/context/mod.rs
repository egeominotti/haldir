mod creds;

use std::net::IpAddr;

use axum::http::header::USER_AGENT;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use haldir_core::actor::compute_http_fingerprint_lower_iter;
use haldir_core::{
    ActorKey, DeploymentMode, HaldirConfig, canonical_ip, ipv6_prefix_cidr_for_ip,
    parse_forwarded_ip, validate_ja4_trusted,
};
use ipnet::IpNet;

use crate::audit_log::audit_method;
use crate::proxy_warnings::warn_client_ip_headers_differ;
use crate::state::{HttpState, PeerInfo, RequestContext};

pub(crate) use creds::extract_all_credential_hashes;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const X_JA4: HeaderName = HeaderName::from_static("x-ja4");
static CLIENT_IP_HEADER_NAMES: [(&str, HeaderName); 3] = [
    ("x-haldir-client-ip", HeaderName::from_static("x-haldir-client-ip")),
    ("x-forwarded-for", HeaderName::from_static("x-forwarded-for")),
    ("x-real-ip", HeaderName::from_static("x-real-ip")),
];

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
    is_trusted_peer(peer.tcp_peer, state)
        && peer.proxy_v2_ip.is_none_or(|ip| is_trusted_peer(ip, state))
}

pub(crate) fn resolve_request_context(
    peer: PeerInfo,
    method: &str,
    headers: &HeaderMap,
    state: &HttpState,
) -> RequestContext {
    let policy = state.policy();
    resolve_request_context_with_policy(peer, method, headers, &policy)
}

pub(crate) fn resolve_request_context_with_policy(
    peer: PeerInfo,
    method: &str,
    headers: &HeaderMap,
    policy: &HaldirConfig,
) -> RequestContext {
    let (mut ctx, use_session) = resolve_request_context_lazy(peer, method, headers, policy);
    materialize_session_actor(&mut ctx, use_session, headers);
    ctx
}

/// Resolves client IP & proxy trust without eagerly hashing the HTTP session fingerprint.
/// Callers on clean hot paths defer BLAKE3 fingerprinting via [`materialize_session_actor`].
pub(crate) fn resolve_request_context_lazy(
    peer: PeerInfo,
    method: &str,
    headers: &HeaderMap,
    policy: &HaldirConfig,
) -> (RequestContext, bool) {
    let tcp_peer = canonical_ip(peer.tcp_peer);
    let trusted_peer = policy.trusted_proxies.iter().any(|net| net.contains(&tcp_peer));
    let (effective_peer, effective_peer_trusted) = if trusted_peer {
        if let Some(pv2_ip) = peer.proxy_v2_ip {
            let eff = canonical_ip(pv2_ip);
            (eff, policy.trusted_proxies.iter().any(|net| net.contains(&eff)))
        } else {
            (tcp_peer, true)
        }
    } else {
        (tcp_peer, false)
    };
    let resolved = effective_peer_trusted.then(|| resolve_trusted_client_ip(headers, policy, tcp_peer)).flatten();
    let client_ip_resolved_from_header = resolved.is_some();
    let client_ip = resolved.unwrap_or(effective_peer);
    let use_session = policy.nat_safe_inline_blocking
        && matches!(policy.mode, DeploymentMode::Inline | DeploymentMode::ForwardAuth);
    let ctx = RequestContext {
        client_ip,
        client_ip_resolved_from_header,
        effective_peer_trusted,
        trusted_peer,
        actor_key: ActorKey::Ip(client_ip),
        fingerprint: None,
        tls_ja4: peer.tls_ja4,
        method: audit_method(method),
    };
    (ctx, use_session)
}

pub(crate) fn materialize_session_actor(ctx: &mut RequestContext, use_session: bool, headers: &HeaderMap) {
    if !use_session || ctx.fingerprint.is_some() { return; }
    let fp = compute_http_fingerprint_lazy(ctx.effective_peer_trusted, ctx.tls_ja4.as_ref(), "", headers);
    ctx.actor_key = ActorKey::Session { ip: ctx.client_ip, fingerprint: fp };
    ctx.fingerprint = Some(fp);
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

pub(crate) fn effective_ja4<'a>(
    effective_peer_trusted: bool,
    tls_ja4: Option<&'a [u8; 36]>,
    headers: &'a HeaderMap,
) -> Option<&'a str> {
    if effective_peer_trusted
        && let Some(hdr) = headers
            .get_all(&X_JA4)
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(validate_ja4_trusted)
    {
        return Some(hdr);
    }
    tls_ja4.and_then(|raw| std::str::from_utf8(raw).ok())
}

pub(crate) fn compute_http_fingerprint_lazy(
    effective_peer_trusted: bool,
    tls_ja4: Option<&[u8; 36]>,
    _method: &str,
    headers: &HeaderMap,
) -> [u8; 16] {
    let ua = headers.get(USER_AGENT).and_then(|v| v.to_str().ok());
    let ja4 = effective_ja4(effective_peer_trusted, tls_ja4, headers);
    compute_http_fingerprint_lower_iter(HeaderNames(headers), ua, ja4)
}

pub(crate) fn resolve_fingerprint_hex(
    ctx: &RequestContext,
    method: &str,
    headers: &HeaderMap,
) -> String {
    let fp = ctx.fingerprint.unwrap_or_else(|| {
        compute_http_fingerprint_lazy(ctx.effective_peer_trusted, ctx.tls_ja4.as_ref(), method, headers)
    });
    let mut out = [0u8; 32];
    for (idx, byte) in fp.iter().enumerate() {
        out[idx * 2] = HEX_LOWER[usize::from(byte >> 4)];
        out[idx * 2 + 1] = HEX_LOWER[usize::from(byte & 0x0f)];
    }
    String::from_utf8(out.to_vec()).unwrap_or_default()
}

enum ClientIpHeader<'a> {
    SameRaw,
    Parsed { ip: Option<IpAddr>, clean_raw: Option<&'a [u8]> },
}

/// Inspects one client-IP header in a single `HeaderMap` lookup. When `skip_if_raw` matches the
/// sole trimmed header value byte-for-byte, returns `ClientIpHeader::SameRaw` without re-parsing.
fn inspect_client_ip_header<'a>(
    label: &str, hdr: &HeaderName, headers: &'a HeaderMap, trusted_proxies: &[IpNet],
    skip_if_raw: Option<&[u8]>,
) -> Option<ClientIpHeader<'a>> {
    let mut iter = headers.get_all(hdr).iter();
    let first = iter.next()?;
    if let Some(second) = iter.next() {
        let ip = if label == "x-forwarded-for" {
            let last = iter.next_back();
            nearest_stranger(last.into_iter().chain(iter.rev()).chain([second, first]), trusted_proxies)
        } else {
            iter.next_back().unwrap_or(second).to_str().ok().and_then(parse_forwarded_ip)
        };
        return Some(ClientIpHeader::Parsed { ip, clean_raw: None });
    }
    let raw = first.as_bytes().trim_ascii();
    if skip_if_raw == Some(raw) { return Some(ClientIpHeader::SameRaw); }
    if label == "x-forwarded-for" {
        let clean_raw = (!raw.contains(&b',')).then_some(raw);
        let ip = if clean_raw.is_some() {
            std::str::from_utf8(raw).ok().and_then(parse_forwarded_ip)
        } else {
            nearest_stranger(std::iter::once(first), trusted_proxies)
        };
        Some(ClientIpHeader::Parsed { ip, clean_raw })
    } else {
        Some(ClientIpHeader::Parsed { ip: std::str::from_utf8(raw).ok().and_then(parse_forwarded_ip), clean_raw: Some(raw) })
    }
}

/// The visitor as the proxy names him: in `http.client_ip_header`, or else in the first of the headers that is there.
/// A proxy that sets one of them and passes on the others lets the visitor choose, so it is told when they differ.
fn resolve_trusted_client_ip(headers: &HeaderMap, policy: &HaldirConfig, proxy: IpAddr) -> Option<IpAddr> {
    if let Some(only) = policy.http.client_ip_header.as_deref() {
        let &(label, ref hdr) = CLIENT_IP_HEADER_NAMES.iter().find(|&&(label, _)| label.eq_ignore_ascii_case(only))?;
        return match inspect_client_ip_header(label, hdr, headers, &policy.trusted_proxies, None)? {
            ClientIpHeader::Parsed { ip, .. } => ip,
            ClientIpHeader::SameRaw => None,
        };
    }
    let mut believed = None::<(&'static str, Option<IpAddr>, Option<&[u8]>)>;
    for &(label, ref hdr) in &CLIENT_IP_HEADER_NAMES {
        let skip_raw = believed.and_then(|(_, _, raw)| raw);
        let Some(seen) = inspect_client_ip_header(label, hdr, headers, &policy.trusted_proxies, skip_raw) else { continue };
        match (believed, seen) {
            (Some(_), ClientIpHeader::SameRaw) => {}
            (Some((believed_label, client, _)), ClientIpHeader::Parsed { ip, .. }) => {
                if ip != client {
                    warn_client_ip_headers_differ(proxy, believed_label, label);
                    break;
                }
            }
            (None, ClientIpHeader::Parsed { ip, clean_raw }) => believed = Some((label, ip, clean_raw)),
            (None, ClientIpHeader::SameRaw) => {}
        }
    }
    believed?.1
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

/// Splits a raw HTTP request target into `(raw_path, optional_raw_query)` without discarding `#...`
/// fragments, so forward-auth inspection matches the exact raw URI forwarded to backends.
pub(crate) fn split_uri_path_query(raw: &str) -> (&str, Option<&str>) {
    let trimmed = strip_http_origin(raw);
    match trimmed.split_once('?') {
        Some((p, q)) => (if p.is_empty() { "/" } else { p }, Some(q)),
        None => (if trimmed.is_empty() { "/" } else { trimmed }, None),
    }
}

fn strip_http_origin(raw: &str) -> &str {
    let after_scheme = if raw.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://")) {
        raw.get(7..)
    } else if raw.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://")) {
        raw.get(8..)
    } else {
        None
    };
    match after_scheme {
        Some(rest) => rest.find(['/', '?', '#']).and_then(|idx| rest.get(idx..)).unwrap_or("/"),
        None => raw,
    }
}
