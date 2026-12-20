use std::net::IpAddr;

use axum::http::HeaderMap;
use haldir_core::{
    ActorKey, DeploymentMode, canonical_ip, compute_http_fingerprint, resolve_client_ip,
    resolve_ja4,
};

use crate::persist::sha256_bytes;
use crate::state::{HttpState, PeerInfo, RequestContext};

pub(crate) fn is_trusted_peer(peer_ip: IpAddr, state: &HttpState) -> bool {
    let canon = canonical_ip(peer_ip);
    state
        .policy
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
    let trusted_peer = is_trusted_peer(peer.tcp_peer, state);
    let effective_peer = if trusted_peer {
        peer.proxy_v2_ip
            .map(canonical_ip)
            .unwrap_or_else(|| canonical_ip(peer.tcp_peer))
    } else {
        canonical_ip(peer.tcp_peer)
    };
    let effective_peer_trusted = is_trusted_peer(effective_peer, state);

    let xff = effective_peer_trusted
        .then(|| headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()))
        .flatten();
    let client_ip = if xff.is_some() {
        resolve_client_ip(effective_peer, xff, &state.policy.trusted_proxies)
    } else if effective_peer_trusted {
        headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(canonical_ip)
            .unwrap_or(effective_peer)
    } else {
        effective_peer
    };

    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let ja4_raw = headers.get("x-ja4").and_then(|v| v.to_str().ok());
    let ja4 = resolve_ja4(effective_peer, ja4_raw, &state.policy.trusted_proxies);
    let header_names: Vec<&str> = headers.keys().map(|k| k.as_str()).collect();
    let fingerprint = compute_http_fingerprint(method, &header_names, ua, ja4.as_deref());

    let actor_key = if state.policy.nat_safe_inline_blocking
        && matches!(
            state.policy.mode,
            DeploymentMode::Inline | DeploymentMode::ForwardAuth
        )
    {
        ActorKey::Session {
            ip: client_ip,
            fingerprint,
        }
    } else {
        ActorKey::Ip(client_ip)
    };

    RequestContext {
        client_ip,
        trusted_peer,
        actor_key,
        fingerprint,
    }
}

pub(crate) fn extract_scan_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in headers {
        let key = name.as_str();
        if (key.eq_ignore_ascii_case("authorization")
            || key.eq_ignore_ascii_case("x-api-key")
            || key.eq_ignore_ascii_case("cookie")
            || key.eq_ignore_ascii_case("x-haldir-canary")
            || key.eq_ignore_ascii_case("referer"))
            && let Ok(val) = value.to_str()
        {
            out.push((key.to_owned(), val.to_owned()));
        }
    }
    out
}

pub(crate) fn extract_credential_hash(headers: &HeaderMap) -> Option<[u8; 32]> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        let trimmed = auth.trim();
        if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) {
            let rest = rest.trim();
            if scheme.eq_ignore_ascii_case("bearer") && !rest.is_empty() {
                return Some(sha256_bytes(rest.as_bytes()));
            }
            if scheme.eq_ignore_ascii_case("aws4-hmac-sha256") {
                for part in rest.split(',') {
                    if let Some((k, v)) = part.split_once('=')
                        && k.trim().eq_ignore_ascii_case("Credential")
                        && let Some(akia) = v.trim().split('/').next()
                        && !akia.is_empty()
                    {
                        return Some(sha256_bytes(akia.as_bytes()));
                    }
                }
            }
        }
    }
    if let Some(api_key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let trimmed = api_key.trim();
        if !trimmed.is_empty() {
            return Some(sha256_bytes(trimmed.as_bytes()));
        }
    }
    None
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
