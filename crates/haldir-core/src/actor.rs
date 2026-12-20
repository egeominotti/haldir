use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

const MAX_JA4_LEN: usize = 128;
const FINGERPRINT_DOMAIN: &[u8] = b"haldir-http-fp-v2\0";

/// Stable identity key for actors across HTTP, SSH, and runtime (Tetragon) surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActorKey {
    Ip(IpAddr),
    Session {
        ip: IpAddr,
        fingerprint: [u8; 16],
    },
    Workload {
        cluster: String,
        namespace: String,
        pod: String,
        pod_ip: Option<IpAddr>,
    },
}

impl ActorKey {
    /// Returns the canonicalized IP address associated with this actor, if present.
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) | Self::Session { ip, .. } => Some(canonical_ip(*ip)),
            Self::Workload { pod_ip, .. } => pod_ip.map(canonical_ip),
        }
    }
}

/// Maps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to canonical `IpAddr::V4`.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn is_trusted_proxy(peer_ip: IpAddr, trusted_proxies: &[IpNet]) -> bool {
    let canonical = canonical_ip(peer_ip);
    trusted_proxies.iter().any(|net| net.contains(&canonical))
}

/// Resolves the effective client IP from `X-Forwarded-For` only when `peer_ip` belongs
/// to `trusted_proxies`. Multi-hop lists are walked right-to-left to stop at the first
/// untrusted hop and prevent left-side spoofing.
pub fn resolve_client_ip(
    peer_ip: IpAddr,
    forwarded_for: Option<&str>,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let canonical_peer = canonical_ip(peer_ip);
    if !is_trusted_proxy(canonical_peer, trusted_proxies) {
        return canonical_peer;
    }

    let Some(header_value) = forwarded_for else {
        return canonical_peer;
    };

    let mut last_valid: Option<IpAddr> = None;
    for part in header_value.rsplit(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(parsed) = trimmed.parse::<IpAddr>() else {
            break;
        };
        let ip = canonical_ip(parsed);
        last_valid = Some(ip);
        if !is_trusted_proxy(ip, trusted_proxies) {
            return ip;
        }
    }

    last_valid.unwrap_or(canonical_peer)
}

/// Accepts a forwarded `X-JA4` fingerprint only when `peer_ip` belongs to `trusted_proxies`.
pub fn resolve_ja4(
    peer_ip: IpAddr,
    ja4_header: Option<&str>,
    trusted_proxies: &[IpNet],
) -> Option<String> {
    if !is_trusted_proxy(peer_ip, trusted_proxies) {
        return None;
    }

    let trimmed = ja4_header?.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_JA4_LEN
        || !trimmed.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }

    Some(trimmed.to_owned())
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn update_len_prefixed_ascii_lower(hasher: &mut blake3::Hasher, s: &str) {
    hasher.update(&(s.len() as u64).to_le_bytes());
    let mut buf = [0u8; 64];
    for chunk in s.as_bytes().chunks(buf.len()) {
        for (dst, &src) in buf.iter_mut().zip(chunk) {
            *dst = src.to_ascii_lowercase();
        }
        if let Some(filled) = buf.get(..chunk.len()) {
            hasher.update(filled);
        }
    }
}

const IGNORED_FINGERPRINT_HEADERS: &[&str] = &[
    "content-length",
    "content-type",
    "transfer-encoding",
    "expect",
    "content-encoding",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-uri",
    "x-forwarded-method",
    "x-forwarded-prefix",
    "x-original-uri",
    "x-original-url",
    "x-original-method",
    "x-real-ip",
    "forwarded",
    "referer",
    "authorization",
    "x-api-key",
    "cookie",
    "origin",
    "x-requested-with",
    "x-api-version",
    "cache-control",
    "pragma",
    "if-none-match",
    "if-modified-since",
    "range",
    "dnt",
    "upgrade-insecure-requests",
    "priority",
    "purpose",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
];

fn is_ignored_fingerprint_header(name: &str) -> bool {
    IGNORED_FINGERPRINT_HEADERS
        .iter()
        .any(|ignored| name.eq_ignore_ascii_case(ignored))
}

/// Computes a deterministic 128-bit HTTP client fingerprint sensitive to
/// header name ordering (case-insensitive), User-Agent, and optional JA4 value.
///
/// The HTTP `method` parameter, per-request body-framing headers (`Content-Length`,
/// `Content-Type`, `Transfer-Encoding`, `Expect`, `Content-Encoding`), reverse-proxy
/// forwarding metadata (`X-Forwarded-*`, `X-Original-*`, `X-Real-IP`, `Forwarded`), and
/// volatile per-request navigation/auth/cache headers (`Referer`, `Authorization`,
/// `X-Api-Key`, `Cookie`, `Origin`, `Cache-Control`, `Sec-Fetch-*`, etc.) are
/// intentionally ignored so clients cannot evade NAT-safe session tracking across
/// requests and hybrid `auth_request` + inline deployments compute identical session
/// fingerprints across hops.
pub fn compute_http_fingerprint(
    _method: &str,
    header_names: &[&str],
    ua: Option<&str>,
    ja4: Option<&str>,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(FINGERPRINT_DOMAIN);

    let filtered_count = header_names
        .iter()
        .filter(|name| !is_ignored_fingerprint_header(name))
        .count();
    hasher.update(&(filtered_count as u64).to_le_bytes());
    for name in header_names
        .iter()
        .copied()
        .filter(|name| !is_ignored_fingerprint_header(name))
    {
        update_len_prefixed_ascii_lower(&mut hasher, name);
    }

    match ua {
        Some(value) => {
            hasher.update(&[1]);
            update_len_prefixed(&mut hasher, value.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }

    match ja4 {
        Some(value) => {
            hasher.update(&[1]);
            update_len_prefixed(&mut hasher, value.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }

    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}
