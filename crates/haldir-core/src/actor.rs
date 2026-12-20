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

/// Validates a forwarded `X-JA4` fingerprint value from an already-verified trusted proxy
/// without allocating. Returns the trimmed JA4 slice when valid.
pub fn validate_ja4_trusted(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_JA4_LEN
        || !trimmed.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    Some(trimmed)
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
    validate_ja4_trusted(ja4_header?).map(str::to_owned)
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn update_len_prefixed_ascii_lower(hasher: &mut blake3::Hasher, s: &str) {
    let bytes = s.as_bytes();
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    if !bytes.iter().any(u8::is_ascii_uppercase) {
        hasher.update(bytes);
        return;
    }
    let mut buf = [0u8; 64];
    for chunk in bytes.chunks(buf.len()) {
        for (dst, &src) in buf.iter_mut().zip(chunk) {
            *dst = src.to_ascii_lowercase();
        }
        if let Some(filled) = buf.get(..chunk.len()) {
            hasher.update(filled);
        }
    }
}

fn is_ignored_fingerprint_header(name: &str) -> bool {
    match name.len() {
        2 => name.eq_ignore_ascii_case("te"),
        3 => name.eq_ignore_ascii_case("dnt"),
        5 => name.eq_ignore_ascii_case("range"),
        6 => {
            name.eq_ignore_ascii_case("cookie")
                || name.eq_ignore_ascii_case("origin")
                || name.eq_ignore_ascii_case("pragma")
                || name.eq_ignore_ascii_case("expect")
        }
        7 => {
            name.eq_ignore_ascii_case("referer")
                || name.eq_ignore_ascii_case("purpose")
                || name.eq_ignore_ascii_case("trailer")
                || name.eq_ignore_ascii_case("upgrade")
        }
        8 => name.eq_ignore_ascii_case("priority"),
        9 => {
            name.eq_ignore_ascii_case("x-real-ip")
                || name.eq_ignore_ascii_case("forwarded")
                || name.eq_ignore_ascii_case("x-api-key")
        }
        10 => name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive"),
        12 => name.eq_ignore_ascii_case("content-type"),
        13 => {
            name.eq_ignore_ascii_case("authorization")
                || name.eq_ignore_ascii_case("cache-control")
                || name.eq_ignore_ascii_case("if-none-match")
                || name.eq_ignore_ascii_case("x-api-version")
        }
        14 => {
            name.eq_ignore_ascii_case("sec-fetch-site")
                || name.eq_ignore_ascii_case("sec-fetch-mode")
                || name.eq_ignore_ascii_case("sec-fetch-dest")
                || name.eq_ignore_ascii_case("sec-fetch-user")
                || name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("x-original-uri")
                || name.eq_ignore_ascii_case("x-original-url")
        }
        15 => {
            name.eq_ignore_ascii_case("x-forwarded-for")
                || name.eq_ignore_ascii_case("x-forwarded-uri")
        }
        16 => {
            name.eq_ignore_ascii_case("content-encoding")
                || name.eq_ignore_ascii_case("x-forwarded-host")
                || name.eq_ignore_ascii_case("x-requested-with")
                || name.eq_ignore_ascii_case("proxy-connection")
        }
        17 => {
            name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("x-forwarded-proto")
                || name.eq_ignore_ascii_case("x-original-method")
                || name.eq_ignore_ascii_case("if-modified-since")
        }
        18 => {
            name.eq_ignore_ascii_case("x-forwarded-method")
                || name.eq_ignore_ascii_case("x-forwarded-prefix")
                || name.eq_ignore_ascii_case("x-haldir-client-ip")
        }
        25 => name.eq_ignore_ascii_case("upgrade-insecure-requests"),
        _ => false,
    }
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

    let mut stack_kept = [""; 64];
    let mut stack_len = 0usize;
    let mut overflow: Option<Vec<&str>> = None;

    for &name in header_names {
        if is_ignored_fingerprint_header(name) {
            continue;
        }
        if let Some(vec) = overflow.as_mut() {
            vec.push(name);
        } else if let Some(slot) = stack_kept.get_mut(stack_len) {
            *slot = name;
            stack_len += 1;
        } else {
            let mut vec = Vec::with_capacity(header_names.len());
            vec.extend_from_slice(&stack_kept);
            vec.push(name);
            overflow = Some(vec);
        }
    }

    let kept: &[&str] = overflow
        .as_deref()
        .unwrap_or_else(|| stack_kept.get(..stack_len).unwrap_or(&[]));
    hasher.update(&(kept.len() as u64).to_le_bytes());
    for &name in kept {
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
