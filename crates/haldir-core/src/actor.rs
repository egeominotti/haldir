use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};

const MAX_JA4_LEN: usize = 128;
const FINGERPRINT_DOMAIN: &[u8] = b"haldir-http-fp-v2\0";
const FP_STACK_BUF_LEN: usize = 512;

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

/// Rewrites a network of IPv4-mapped addresses (`::ffff:10.0.0.0/104`) as the IPv4 network that
/// addresses from [`canonical_ip`] can match. Any other network is returned as written.
pub fn canonical_net(net: IpNet) -> IpNet {
    if let IpNet::V6(v6) = net
        && let Some(v4_prefix) = v6.prefix_len().checked_sub(96)
        && let Some(v4) = v6.network().to_ipv4_mapped()
        && let Ok(v4_net) = Ipv4Net::new(v4, v4_prefix)
    {
        return IpNet::V4(v4_net);
    }
    net
}

fn is_trusted_proxy(peer_ip: IpAddr, trusted_proxies: &[IpNet]) -> bool {
    let canonical = canonical_ip(peer_ip);
    trusted_proxies.iter().any(|net| net.contains(&canonical))
}

/// Reads one address from a header in which a proxy names its client. Some proxies add the port
/// (`203.0.113.9:50123`, `[2001:db8::9]:50123`) or only the brackets of an IPv6 address.
pub fn parse_forwarded_ip(raw: &str) -> Option<IpAddr> {
    let raw = raw.trim();
    raw.parse::<IpAddr>()
        .or_else(|_| raw.parse::<SocketAddr>().map(|addr| addr.ip()))
        .ok()
        .or_else(|| raw.strip_prefix('[')?.strip_suffix(']')?.parse::<Ipv6Addr>().ok().map(IpAddr::V6))
        .map(canonical_ip)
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
        if part.trim().is_empty() {
            continue;
        }
        let Some(ip) = parse_forwarded_ip(part) else {
            break;
        };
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
    let eq = |s: &str| name.eq_ignore_ascii_case(s);
    match name.len() {
        2 => eq("te"),
        3 => eq("dnt"),
        5 => eq("range"),
        6 => eq("cookie") || eq("origin") || eq("pragma") || eq("expect"),
        7 => eq("referer") || eq("purpose") || eq("trailer") || eq("upgrade"),
        8 => eq("priority"),
        9 => eq("x-real-ip") || eq("forwarded") || eq("x-api-key"),
        10 => eq("connection") || eq("keep-alive"),
        12 => eq("content-type"),
        13 => eq("authorization") || eq("cache-control") || eq("if-none-match") || eq("x-api-version"),
        14 => {
            eq("sec-fetch-site") || eq("sec-fetch-mode") || eq("sec-fetch-dest")
                || eq("sec-fetch-user") || eq("content-length")
                || eq("x-original-uri") || eq("x-original-url")
        }
        15 => eq("x-forwarded-for") || eq("x-forwarded-uri"),
        16 => eq("content-encoding") || eq("x-forwarded-host") || eq("x-requested-with") || eq("proxy-connection"),
        17 => eq("transfer-encoding") || eq("x-forwarded-proto") || eq("x-original-method") || eq("if-modified-since"),
        18 => eq("x-forwarded-method") || eq("x-forwarded-prefix") || eq("x-haldir-client-ip"),
        25 => eq("upgrade-insecure-requests"),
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
fn push_opt_len_prefixed(buf: &mut [u8], pos: &mut usize, value: Option<&str>) -> bool {
    let Some(s) = value else {
        let Some(slot) = buf.get_mut(*pos) else { return false };
        *slot = 0;
        *pos = pos.saturating_add(1);
        return true;
    };
    let bytes = s.as_bytes();
    let Some(next) = pos.checked_add(9).and_then(|p| p.checked_add(bytes.len())).filter(|&n| n <= buf.len()) else {
        return false;
    };
    let Some(out) = buf.get_mut(*pos..next) else { return false };
    if let Some(tag) = out.first_mut() { *tag = 1; }
    if let Some(len_slot) = out.get_mut(1..9) { len_slot.copy_from_slice(&(bytes.len() as u64).to_le_bytes()); }
    if let Some(dst) = out.get_mut(9..) { dst.copy_from_slice(bytes); }
    *pos = next;
    true
}

fn push_len_prefixed_ascii_lower(buf: &mut [u8], pos: &mut usize, s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(next) = pos.checked_add(8).and_then(|p| p.checked_add(bytes.len())).filter(|&n| n <= buf.len()) else {
        return false;
    };
    let Some(out) = buf.get_mut(*pos..next) else { return false };
    if let Some(len_slot) = out.get_mut(..8) { len_slot.copy_from_slice(&(bytes.len() as u64).to_le_bytes()); }
    if let Some(dst) = out.get_mut(8..) {
        if bytes.iter().any(u8::is_ascii_uppercase) {
            for (d, &b) in dst.iter_mut().zip(bytes) { *d = b.to_ascii_lowercase(); }
        } else {
            dst.copy_from_slice(bytes);
        }
    }
    *pos = next;
    true
}

fn compute_http_fingerprint_streaming<'a, I: IntoIterator<Item = &'a str>>(
    header_names: I, kept_count: u64, ua: Option<&str>, ja4: Option<&str>,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(&kept_count.to_le_bytes());
    for name in header_names {
        if !is_ignored_fingerprint_header(name) { update_len_prefixed_ascii_lower(&mut hasher, name); }
    }
    for opt in [ua, ja4] {
        match opt {
            Some(value) => { hasher.update(&[1]); update_len_prefixed(&mut hasher, value.as_bytes()); }
            None => { hasher.update(&[0]); }
        }
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

/// Zero-allocation iterator variant of [`compute_http_fingerprint`].
///
/// Serializes the exact BLAKE3 preimage into a 512-byte stack buffer for a single
/// `blake3::hash` call, falling back seamlessly to streaming `blake3::Hasher` on overflow.
pub fn compute_http_fingerprint_iter<'a, I: IntoIterator<Item = &'a str> + Clone>(
    header_names: I, ua: Option<&str>, ja4: Option<&str>,
) -> [u8; 16] {
    let mut buf = [0u8; FP_STACK_BUF_LEN];
    let count_pos = FINGERPRINT_DOMAIN.len();
    let mut pos = count_pos + 8;
    let mut stack_ok = buf.get_mut(..count_pos).is_some_and(|slot| { slot.copy_from_slice(FINGERPRINT_DOMAIN); true });
    let mut kept_count = 0u64;
    for name in header_names.clone() {
        if is_ignored_fingerprint_header(name) { continue; }
        kept_count = kept_count.saturating_add(1);
        if stack_ok && !push_len_prefixed_ascii_lower(&mut buf, &mut pos, name) { stack_ok = false; }
    }
    if stack_ok {
        stack_ok = buf.get_mut(count_pos..count_pos + 8).is_some_and(|slot| { slot.copy_from_slice(&kept_count.to_le_bytes()); true })
            && push_opt_len_prefixed(&mut buf, &mut pos, ua)
            && push_opt_len_prefixed(&mut buf, &mut pos, ja4);
    }
    if stack_ok && let Some(filled) = buf.get(..pos) {
        let digest = blake3::hash(filled);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_bytes()[..16]);
        return out;
    }
    compute_http_fingerprint_streaming(header_names, kept_count, ua, ja4)
}

pub fn compute_http_fingerprint(
    _method: &str,
    header_names: &[&str],
    ua: Option<&str>,
    ja4: Option<&str>,
) -> [u8; 16] {
    compute_http_fingerprint_iter(header_names.iter().copied(), ua, ja4)
}
