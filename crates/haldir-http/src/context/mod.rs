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
        resolve_trusted_client_ip(headers, policy, tcp_peer)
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
    let ua = headers.get(USER_AGENT).and_then(|v| v.to_str().ok());
    let ja4 = if effective_peer_trusted {
        headers
            .get_all(&X_JA4)
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(validate_ja4_trusted)
    } else {
        None
    };
    compute_http_fingerprint_lower_iter(HeaderNames(headers), ua, ja4)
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

fn single_trimmed_header_bytes<'a>(hdr: &HeaderName, headers: &'a HeaderMap) -> Option<&'a [u8]> {
    let mut iter = headers.get_all(hdr).iter();
    let only = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    Some(only.as_bytes().trim_ascii())
}

/// The visitor as the proxy names him: in `http.client_ip_header`, or else in the first of the headers that is there.
/// A proxy that sets one of them and passes on the others lets the visitor choose, so it is told when they differ.
fn resolve_trusted_client_ip(headers: &HeaderMap, policy: &HaldirConfig, proxy: IpAddr) -> Option<IpAddr> {
    let named_in = |&(label, ref hdr): &(&'static str, HeaderName)| {
        Some((label, client_named_in(label, hdr, headers, &policy.trusted_proxies)?))
    };
    if let Some(only) = policy.http.client_ip_header.as_deref() {
        return CLIENT_IP_HEADER_NAMES.iter().find(|&&(label, _)| label.eq_ignore_ascii_case(only)).and_then(named_in)?.1;
    }
    let mut believed = None::<(&'static str, Option<IpAddr>, Option<&[u8]>)>;
    for entry in &CLIENT_IP_HEADER_NAMES {
        let (label, ref hdr) = *entry;
        let single = single_trimmed_header_bytes(hdr, headers);
        if let Some((believed_label, client, first_raw)) = believed {
            if let (Some(raw), Some(other_raw)) = (first_raw, single)
                && raw == other_raw
            {
                continue;
            }
            if let Some(other) = client_named_in(label, hdr, headers, &policy.trusted_proxies)
                && other != client
            {
                warn_client_ip_headers_differ(proxy, believed_label, label);
                break;
            }
        } else if let Some(client) = client_named_in(label, hdr, headers, &policy.trusted_proxies) {
            let clean_raw = single.filter(|b| !b.contains(&b','));
            believed = Some((label, client, clean_raw));
        }
    }
    believed?.1
}

/// Whom this header names. `None` if it is missing, and `Some(None)` if it is there and names nobody.
fn client_named_in(label: &str, hdr: &HeaderName, headers: &HeaderMap, trusted_proxies: &[IpNet]) -> Option<Option<IpAddr>> {
    let mut fields = headers.get_all(hdr).iter();
    let last = fields.next_back()?;
    Some(if label == "x-forwarded-for" {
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
