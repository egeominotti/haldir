use std::net::IpAddr;

use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{HeaderMap, HeaderName};
use haldir_core::{
    ActorKey, DeploymentMode, canonical_ip, compute_http_fingerprint, validate_ja4_trusted,
};
use ipnet::IpNet;

use crate::persist::sha256_bytes;
use crate::state::{HttpState, PeerInfo, RequestContext};

const X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");
const X_HALDIR_CLIENT_IP: HeaderName = HeaderName::from_static("x-haldir-client-ip");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
static SCAN_HEADERS: [HeaderName; 3] = [AUTHORIZATION, X_API_KEY, COOKIE];
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const MAX_CREDS_PER_AUTH_HEADER: usize = 16;
const MAX_CREDS_PER_API_KEY_HEADER: usize = 16;
const MAX_CREDS_PER_COOKIE: usize = 32;

pub(crate) fn is_trusted_peer(peer_ip: IpAddr, state: &HttpState) -> bool {
    let canon = canonical_ip(peer_ip);
    state
        .policy()
        .trusted_proxies
        .iter()
        .any(|net| net.contains(&canon))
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
        resolve_trusted_client_ip(headers, &policy.trusted_proxies)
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
    }
}

fn compute_http_fingerprint_lazy(
    effective_peer_trusted: bool,
    method: &str,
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
    let mut stack_names = [""; 64];
    let mut stack_len = 0usize;
    let mut overflow: Option<Vec<&str>> = None;
    for key in headers.keys() {
        let name = key.as_str();
        if let Some(vec) = overflow.as_mut() {
            vec.push(name);
        } else if let Some(slot) = stack_names.get_mut(stack_len) {
            *slot = name;
            stack_len += 1;
        } else {
            let mut vec = Vec::with_capacity(headers.keys_len());
            vec.extend_from_slice(&stack_names);
            vec.push(name);
            overflow = Some(vec);
        }
    }
    let header_names: &[&str] = overflow
        .as_deref()
        .unwrap_or_else(|| stack_names.get(..stack_len).unwrap_or(&[]));
    compute_http_fingerprint(method, header_names, ua, ja4)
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

pub(crate) fn scan_headers_iter(headers: &HeaderMap) -> impl Iterator<Item = (&str, &str)> {
    SCAN_HEADERS.iter().flat_map(move |name| {
        headers
            .get_all(name)
            .into_iter()
            .filter_map(move |value| value.to_str().ok().map(|val| (name.as_str(), val)))
    })
}

fn resolve_trusted_client_ip(
    headers: &HeaderMap,
    trusted_proxies: &[IpNet],
) -> Option<IpAddr> {
    if headers.contains_key(&X_HALDIR_CLIENT_IP) {
        return headers
            .get_all(&X_HALDIR_CLIENT_IP)
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(canonical_ip);
    }

    if headers.contains_key(&X_FORWARDED_FOR) {
        let mut last_valid: Option<IpAddr> = None;
        'outer: for value in headers.get_all(&X_FORWARDED_FOR).iter().rev() {
            let Ok(raw) = value.to_str() else {
                break 'outer;
            };
            for part in raw.rsplit(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(parsed) = trimmed.parse::<IpAddr>() else {
                    break 'outer;
                };
                let ip = canonical_ip(parsed);
                last_valid = Some(ip);
                if !trusted_proxies.iter().any(|net| net.contains(&ip)) {
                    return Some(ip);
                }
            }
        }
        return last_valid;
    }

    if headers.contains_key(&X_REAL_IP) {
        return headers
            .get_all(&X_REAL_IP)
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(canonical_ip);
    }

    None
}

pub(crate) fn extract_all_credential_hashes(headers: &HeaderMap) -> Vec<[u8; 32]> {
    let mut hashes = Vec::new();
    for auth in headers
        .get_all(AUTHORIZATION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .take(MAX_CREDS_PER_AUTH_HEADER)
    {
        let trimmed = auth.trim();
        if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) {
            let rest = rest.trim();
            if scheme.eq_ignore_ascii_case("bearer") && !rest.is_empty() {
                hashes.push(sha256_bytes(rest.as_bytes()));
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
        .filter_map(|v| v.to_str().ok())
        .take(MAX_CREDS_PER_API_KEY_HEADER)
    {
        let trimmed = api_key.trim();
        if !trimmed.is_empty() {
            hashes.push(sha256_bytes(trimmed.as_bytes()));
        }
    }
    let mut cookie_count = 0usize;
    'cookies: for cookie_hdr in headers.get_all(COOKIE).iter().filter_map(|v| v.to_str().ok()) {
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
