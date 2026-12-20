use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use haldir_core::{EnforcementAction, EnforcementCommand, canonical_ip};
use haldir_ebpf_common::{ACTION_DROP, ACTION_PASS_TO_TARPIT, BlockEntry, Ipv6Key};
use ipnet::IpNet;

use crate::ban_table::{canonicalize_net, is_allowlisted};

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod linux_ebpf;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod linux_loader;

#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub use linux_ebpf::EbpfXdpEnforcer;

/// Typed BPF map key matching `haldir-ebpf` (`u32` network byte order or `Ipv6Key`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpMapKey {
    V4(u32),
    V6(Ipv6Key),
}

/// Single key/value write targeting `BLOCKLIST_V4` or `BLOCKLIST_V6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpMapWrite {
    pub key: XdpMapKey,
    pub entry: BlockEntry,
}

/// Planned XDP map update for an [`EnforcementCommand`].
///
/// IPv4 rules are mirrored into `::ffff:a.b.c.d` inside `BLOCKLIST_V6` so on-wire
/// IPv4-mapped IPv6 packets cannot bypass XDP enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdpMapUpdate {
    pub primary: XdpMapWrite,
    pub mapped_v6: Option<XdpMapWrite>,
}

impl XdpMapUpdate {
    /// Iterates over all BPF map writes required to apply this update atomically in sequence.
    pub fn writes(&self) -> impl Iterator<Item = XdpMapWrite> {
        std::iter::once(self.primary).chain(self.mapped_v6)
    }
}

/// Returns `true` if a `BLOCKLIST_V4` network-byte-order key matches any CIDR in `allowlist`.
pub fn xdp_v4_key_is_allowlisted(key_ne: u32, allowlist: &[IpNet]) -> bool {
    let normalized: Vec<IpNet> = allowlist.iter().copied().map(canonicalize_net).collect();
    xdp_v4_key_is_allowlisted_normalized(key_ne, &normalized)
}

/// Returns `true` if a `BLOCKLIST_V4` network-byte-order key matches any CIDR in a
/// pre-normalized `allowlist`.
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub(crate) fn xdp_v4_key_is_allowlisted_normalized(
    key_ne: u32,
    normalized_allowlist: &[IpNet],
) -> bool {
    let ip = IpAddr::V4(Ipv4Addr::from(key_ne.to_ne_bytes()));
    is_allowlisted(normalized_allowlist, ip)
}

/// Returns `true` if a `BLOCKLIST_V6` key (including `::ffff:a.b.c.d`) matches any CIDR in `allowlist`.
pub fn xdp_v6_key_is_allowlisted(key: Ipv6Key, allowlist: &[IpNet]) -> bool {
    let normalized: Vec<IpNet> = allowlist.iter().copied().map(canonicalize_net).collect();
    xdp_v6_key_is_allowlisted_normalized(key, &normalized)
}

/// Returns `true` if a `BLOCKLIST_V6` key (including `::ffff:a.b.c.d`) matches any CIDR in a
/// pre-normalized `allowlist`.
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub(crate) fn xdp_v6_key_is_allowlisted_normalized(
    key: Ipv6Key,
    normalized_allowlist: &[IpNet],
) -> bool {
    let ip = canonical_ip(IpAddr::V6(Ipv6Addr::from(key.octets)));
    is_allowlisted(normalized_allowlist, ip)
}

/// Pure, cross-platform planner mapping an [`EnforcementCommand`] to XDP BPF map writes.
///
/// Guarantees:
/// - Allowlisted IPs (including IPv4-mapped IPv6 aliases) always return `None`.
/// - `DropIp` maps to [`ACTION_DROP`].
/// - `TarpitIp` maps to [`ACTION_PASS_TO_TARPIT`] so tarpit traffic is never dropped at L3.
/// - IPv4 keys use network-byte-order `u32::from_ne_bytes(v4.octets())` and are mirrored
///   into `::ffff:a.b.c.d` (`Ipv6Key`).
/// - Non-IP directives (`RevokeCredential`, `IsolateWorkload`, `AuditOnly`) return `None`.
pub fn plan_xdp_update(
    cmd: &EnforcementCommand,
    allowlist: &[IpNet],
    now_ns: u64,
) -> Option<XdpMapUpdate> {
    let normalized_allowlist: Vec<IpNet> = allowlist.iter().copied().map(canonicalize_net).collect();

    let (ip, action_ttl, action_code) = match &cmd.action {
        EnforcementAction::DropIp { ip, ttl_secs } => {
            (canonical_ip(*ip), *ttl_secs, ACTION_DROP)
        }
        EnforcementAction::TarpitIp { actor, ttl_secs } => {
            let ip = actor.ip()?;
            (canonical_ip(ip), *ttl_secs, ACTION_PASS_TO_TARPIT)
        }
        EnforcementAction::RevokeCredential { .. }
        | EnforcementAction::IsolateWorkload { .. }
        | EnforcementAction::AuditOnly { .. } => return None,
    };

    if is_allowlisted(&normalized_allowlist, ip) {
        return None;
    }

    let effective_ttl = if action_ttl > 0 {
        action_ttl
    } else {
        cmd.ttl_secs
    };
    if effective_ttl == 0 {
        return None;
    }

    let expires_ns = now_ns.saturating_add(effective_ttl.saturating_mul(1_000_000_000));
    let entry = BlockEntry::new(action_code, expires_ns);

    match ip {
        IpAddr::V4(v4) => {
            let primary = XdpMapWrite {
                key: XdpMapKey::V4(u32::from_ne_bytes(v4.octets())),
                entry,
            };
            let mapped_v6 = XdpMapWrite {
                key: XdpMapKey::V6(Ipv6Key {
                    octets: v4.to_ipv6_mapped().octets(),
                }),
                entry,
            };
            Some(XdpMapUpdate {
                primary,
                mapped_v6: Some(mapped_v6),
            })
        }
        IpAddr::V6(v6) => Some(XdpMapUpdate {
            primary: XdpMapWrite {
                key: XdpMapKey::V6(Ipv6Key {
                    octets: v6.octets(),
                }),
                entry,
            },
            mapped_v6: None,
        }),
    }
}
