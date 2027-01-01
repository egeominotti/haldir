use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};

pub use crate::actor_fp::{
    compute_http_fingerprint, compute_http_fingerprint_iter, compute_http_fingerprint_lower_iter,
};

const MAX_JA4_LEN: usize = 128;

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
