use std::fmt::Write as _;
use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};

use crate::actor::{ActorKey, canonical_ip};
use crate::enforcement::EnforcementAction;

const PEER_NODE_ID_DOMAIN: &[u8] = b"haldir-peer-node-id-v1";

/// Wire schema version for [`PeerSyncEnvelope`].
pub const PEER_SYNC_VERSION: u8 = 1;

/// How far a peer's clock may run ahead of the local one, as for `X-Haldir-Timestamp`.
const MAX_PEER_CLOCK_AHEAD_MS: u64 = 300_000;

/// Signed wire envelope exchanged between federated Haldir peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSyncEnvelope {
    pub version: u8,
    pub origin_node_id: String,
    pub idempotency_key_hex: String,
    pub action: EnforcementAction,
    pub created_at_ms: u64,
    pub ttl_secs: u64,
}

/// Derives a stable, non-secret 16-character lowercase hex identifier for this Haldir node
/// from `node_secret` using keyed BLAKE3 so peers can reject self-originated sync messages
/// without ever exposing raw key material.
pub fn derive_peer_node_id(node_secret: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new_keyed(node_secret);
    hasher.update(PEER_NODE_ID_DOMAIN);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for byte in &digest.as_bytes()[..8] {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Canonicalizes an [`EnforcementAction`] for peer-to-peer threat federation, clamping TTL to
/// `1..=max_ttl_secs`, unwrapping IPv4-mapped IPv6 addresses, and truncating CIDRs.
///
/// Returns `None` for node-local actions (`RevokeCredential`, `IsolateWorkload`, `AuditOnly`,
/// and `Workload`-scoped `TarpitIp`) that must never be propagated across peers.
pub fn canonicalize_peer_action(
    action: &EnforcementAction,
    max_ttl_secs: u64,
) -> Option<EnforcementAction> {
    let cap = max_ttl_secs.max(1);
    match action {
        EnforcementAction::DropIp { ip, ttl_secs } => Some(EnforcementAction::DropIp {
            ip: canonical_ip(*ip),
            ttl_secs: (*ttl_secs).clamp(1, cap),
        }),
        EnforcementAction::DropCidr { cidr, ttl_secs } => Some(EnforcementAction::DropCidr {
            cidr: canonicalize_cidr(*cidr),
            ttl_secs: (*ttl_secs).clamp(1, cap),
        }),
        EnforcementAction::TarpitCidr { cidr, ttl_secs } => Some(EnforcementAction::TarpitCidr {
            cidr: canonicalize_cidr(*cidr),
            ttl_secs: (*ttl_secs).clamp(1, cap),
        }),
        EnforcementAction::TarpitIp { actor, ttl_secs } => {
            let ttl = (*ttl_secs).clamp(1, cap);
            match actor {
                ActorKey::Ip(ip) => Some(EnforcementAction::TarpitIp {
                    actor: ActorKey::Ip(canonical_ip(*ip)),
                    ttl_secs: ttl,
                }),
                ActorKey::Session { ip, fingerprint } => Some(EnforcementAction::TarpitIp {
                    actor: ActorKey::Session {
                        ip: canonical_ip(*ip),
                        fingerprint: *fingerprint,
                    },
                    ttl_secs: ttl,
                }),
                ActorKey::Workload { .. } => None,
            }
        }
        EnforcementAction::RevokeCredential { .. }
        | EnforcementAction::IsolateWorkload { .. }
        | EnforcementAction::AuditOnly { .. } => None,
    }
}

/// Bounds the lifetime a peer asks for, so that a ban ends at most `max_ttl_secs` after `now_ms`:
/// returns the creation time and TTL to store. The sender picks both, and a creation time in the
/// future would postpone the end of the ban by as much.
///
/// Returns `None` when `created_at_ms` is further ahead than a normal clock difference.
pub fn bound_peer_ban_lifetime(
    created_at_ms: u64,
    ttl_secs: u64,
    max_ttl_secs: u64,
    now_ms: u64,
) -> Option<(u64, u64)> {
    if created_at_ms > now_ms.saturating_add(MAX_PEER_CLOCK_AHEAD_MS) {
        return None;
    }
    Some((created_at_ms.min(now_ms), ttl_secs.clamp(1, max_ttl_secs.max(1))))
}

/// Returns `true` iff `action` is a valid peer-federated enforcement directive AND does NOT
/// target or overlap any CIDR in `allowlist` (`InvAllowlistProtected`).
pub fn is_peer_sync_action_permitted(action: &EnforcementAction, allowlist: &[IpNet]) -> bool {
    let Some(canon) = canonicalize_peer_action(action, u64::MAX) else {
        return false;
    };
    match canon {
        EnforcementAction::DropIp { ip, .. }
        | EnforcementAction::TarpitIp {
            actor: ActorKey::Ip(ip) | ActorKey::Session { ip, .. },
            ..
        } => !allowlist.iter().any(|net| net.contains(&ip)),
        EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
            !allowlist
                .iter()
                .any(|net| net.contains(&cidr) || cidr.contains(net))
        }
        _ => false,
    }
}

/// Returns `true` iff `ip` (after IPv4-mapped IPv6 canonicalization) belongs to a loopback,
/// RFC 1918 private LAN, RFC 6598 CGNAT/Tailscale (`100.64.0.0/10`), link-local, or IPv6 ULA
/// (`fc00::/7`) network where plain `http://` peer transport is permitted.
///
/// Publicly routable IPs return `false` and MUST use `https://` (PQ-TLS 1.3 / mTLS).
pub fn is_private_or_mesh_peer_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// Unwraps an IPv4-mapped IPv6 network (`::ffff:a.b.c.d/96+n`) to IPv4 and clears the host bits.
pub fn canonicalize_cidr(cidr: IpNet) -> IpNet {
    match cidr {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => {
            if let Some(v4) = v6.network().to_ipv4_mapped()
                && let Ok(v4_net) = Ipv4Net::new(v4, v6.prefix_len() - 96)
            {
                return IpNet::V4(v4_net);
            }
            IpNet::V6(v6.trunc())
        }
        other => other.trunc(),
    }
}

#[cfg(kani)]
mod kani_proofs {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use ipnet::{IpNet, Ipv4Net, Ipv6Net};

    use super::*;
    use crate::canary::CanaryId;

    /// Proves that peer-to-peer federation strictly upholds `InvAllowlistProtected` across
    /// IPv4, IPv4-mapped IPv6, and native IPv6 CIDRs, rejects node-local actions, and always
    /// returns canonical truncated CIDRs and clamped TTLs.
    #[kani::proof]
    #[kani::unwind(20)]
    fn verify_peer_sync_allowlist_and_action_safety() {
        let Ok(allow_v4) = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8) else {
            return;
        };
        let Ok(allow_v6) = Ipv6Net::new(Ipv6Addr::new(0x2001, 0x0db8, 0xaaaa, 0, 0, 0, 0, 0), 48)
        else {
            return;
        };
        let allowlist = [IpNet::V4(allow_v4), IpNet::V6(allow_v6)];

        let o1: u8 = kani::any();
        let o2: u8 = kani::any();
        let o3: u8 = kani::any();
        let v4_in_allow = Ipv4Addr::new(10, o1, o2, o3);
        let mapped_in_allow = IpAddr::V6(v4_in_allow.to_ipv6_mapped());
        let ttl: u64 = kani::any();
        let max_ttl: u64 = kani::any();
        kani::assume(max_ttl > 0);

        // Allowlisted IPv4 and IPv4-mapped IPv6 are NEVER permitted via DropIp or TarpitIp.
        assert!(!is_peer_sync_action_permitted(
            &EnforcementAction::DropIp { ip: IpAddr::V4(v4_in_allow), ttl_secs: ttl },
            &allowlist
        ));
        assert!(!is_peer_sync_action_permitted(
            &EnforcementAction::DropIp { ip: mapped_in_allow, ttl_secs: ttl },
            &allowlist
        ));
        assert!(!is_peer_sync_action_permitted(
            &EnforcementAction::TarpitIp {
                actor: ActorKey::Session { ip: mapped_in_allow, fingerprint: [0x5A; 16] },
                ttl_secs: ttl,
            },
            &allowlist
        ));

        // Any IPv6 /64 inside the allowlisted /48 is NEVER permitted via DropCidr or TarpitCidr.
        let sub_seg: u16 = kani::any();
        if let Ok(sub_v6) = Ipv6Net::new(Ipv6Addr::new(0x2001, 0x0db8, 0xaaaa, sub_seg, 0, 0, 0, 0), 64) {
            assert!(!is_peer_sync_action_permitted(
                &EnforcementAction::TarpitCidr { cidr: IpNet::V6(sub_v6), ttl_secs: ttl },
                &allowlist
            ));
            assert!(!is_peer_sync_action_permitted(
                &EnforcementAction::DropCidr { cidr: IpNet::V6(sub_v6), ttl_secs: ttl },
                &allowlist
            ));
        }

        // Canonicalization clamps TTL strictly within 1..=max_ttl.
        let non_allow = IpAddr::V4(Ipv4Addr::new(198, 51, o2, o3));
        if let Some(EnforcementAction::DropIp { ip, ttl_secs }) =
            canonicalize_peer_action(&EnforcementAction::DropIp { ip: non_allow, ttl_secs: ttl }, max_ttl)
        {
            assert_eq!(ip, non_allow);
            assert!(ttl_secs >= 1 && ttl_secs <= max_ttl);
        } else {
            assert!(false);
        }

        // Whatever creation time a peer sends, a ban starts no later than now and lasts no longer
        // than the local maximum.
        let (created, now): (u64, u64) = (kani::any(), kani::any());
        match bound_peer_ban_lifetime(created, ttl, max_ttl, now) {
            Some((start, bounded_ttl)) => {
                assert!(start <= now && start <= created);
                assert!(bounded_ttl >= 1 && bounded_ttl <= max_ttl);
            }
            None => assert!(created > now),
        }

        // Node-local credential revocations are always rejected.
        assert!(!is_peer_sync_action_permitted(
            &EnforcementAction::RevokeCredential { canary_id: CanaryId([1; 8]), token_hash: [2; 32] },
            &allowlist
        ));

        // Publicly routable IPv4/IPv6 (and IPv4-mapped IPv6) MUST NOT be treated as private/mesh.
        let pub_v4 = Ipv4Addr::new(91, 99, o2, o3);
        assert!(!is_private_or_mesh_peer_ip(IpAddr::V4(pub_v4)));
        assert!(!is_private_or_mesh_peer_ip(IpAddr::V6(pub_v4.to_ipv6_mapped())));
        assert!(is_private_or_mesh_peer_ip(IpAddr::V4(Ipv4Addr::new(100, 64 | (o1 & 0x3f), o2, o3))));
        assert!(is_private_or_mesh_peer_ip(IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, sub_seg, 0, 0, 0, 0, 1))));
    }
}
