use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use haldir_core::{EnforcementAction, EnforcementCommand, canonical_ip};
use haldir_ebpf_common::{ACTION_DROP, ACTION_PASS_TO_TARPIT, BlockEntry, Ipv6Key};
use ipnet::IpNet;

use crate::ban_table::{BanTable, canonicalize_net, is_allowlisted};

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod linux_ebpf;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod linux_loader;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod linux_maps;
mod release;

pub use release::xdp_release_keys;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub use linux_ebpf::EbpfXdpEnforcer;

/// Typed BPF map key matching `haldir-ebpf` exact (`BLOCKLIST_V4/V6`) and CIDR
/// (`BLOCKLIST_CIDR_V4/V6`) maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpMapKey {
    V4(u32),
    V6(Ipv6Key),
    CidrV4 { prefix_len: u32, octets: [u8; 4] },
    CidrV6 { prefix_len: u32, key: Ipv6Key },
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

fn is_allowlisted_unnormalized(allowlist: &[IpNet], canonical: IpAddr) -> bool {
    allowlist
        .iter()
        .any(|&net| canonicalize_net(net).contains(&canonical))
}

/// Returns `true` if a `BLOCKLIST_V4` network-byte-order key matches any CIDR in `allowlist`.
pub fn xdp_v4_key_is_allowlisted(key_ne: u32, allowlist: &[IpNet]) -> bool {
    let ip = IpAddr::V4(Ipv4Addr::from(key_ne.to_ne_bytes()));
    is_allowlisted_unnormalized(allowlist, ip)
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
    let ip = canonical_ip(IpAddr::V6(Ipv6Addr::from(key.octets)));
    is_allowlisted_unnormalized(allowlist, ip)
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

/// Desired `(prefix_len, network_octets)` key sets for kernel `ALLOWLIST_V4`/`ALLOWLIST_V6`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XdpAllowlistKeys {
    pub v4: HashSet<(u32, [u8; 4])>,
    pub v6: HashSet<(u32, [u8; 16])>,
}

/// Derives exact `(prefix_len, network_octets)` key sets for kernel `ALLOWLIST_V4` and
/// `ALLOWLIST_V6` `LpmTrie` maps (mirroring IPv4 CIDRs into `::ffff:a.b.c.d/(96 + p)`).
pub fn build_xdp_allowlist_keys(normalized_allowlist: &[IpNet]) -> XdpAllowlistKeys {
    let mut keys = XdpAllowlistKeys::default();
    for net in normalized_allowlist {
        match net {
            IpNet::V4(v4) => {
                let net_addr = v4.network();
                let prefix_len = u32::from(v4.prefix_len());
                keys.v4.insert((prefix_len, net_addr.octets()));
                keys.v6.insert((96 + prefix_len, net_addr.to_ipv6_mapped().octets()));
            }
            IpNet::V6(v6) => {
                keys.v6.insert((u32::from(v6.prefix_len()), v6.network().octets()));
            }
        }
    }
    keys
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
    match &cmd.action {
        EnforcementAction::DropCidr { cidr, ttl_secs } => {
            return plan_xdp_cidr_update(
                *cidr, *ttl_secs, cmd.ttl_secs, ACTION_DROP, allowlist, now_ns,
            );
        }
        EnforcementAction::TarpitCidr { cidr, ttl_secs } => {
            return plan_xdp_cidr_update(
                *cidr, *ttl_secs, cmd.ttl_secs, ACTION_PASS_TO_TARPIT, allowlist, now_ns,
            );
        }
        _ => {}
    }

    let (ip, action_ttl, action_code) = match &cmd.action {
        EnforcementAction::DropIp { ip, ttl_secs } => {
            (canonical_ip(*ip), *ttl_secs, ACTION_DROP)
        }
        EnforcementAction::TarpitIp { actor, ttl_secs } => {
            let ip = actor.ip()?;
            (canonical_ip(ip), *ttl_secs, ACTION_PASS_TO_TARPIT)
        }
        EnforcementAction::DropCidr { .. }
        | EnforcementAction::TarpitCidr { .. }
        | EnforcementAction::RevokeCredential { .. }
        | EnforcementAction::IsolateWorkload { .. }
        | EnforcementAction::AuditOnly { .. } => return None,
    };

    if is_allowlisted_unnormalized(allowlist, ip) {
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

/// [`plan_xdp_update`] for what `bans` holds for the target of `cmd` at the moment of delivery,
/// `cmd.created_at_ms`. The command itself may be old: a map entry it wrote would replace that of a
/// newer decision. Nothing is written when no ban is in force any more.
pub fn plan_xdp_update_in_force(
    cmd: &EnforcementCommand,
    bans: &BanTable,
    allowlist: &[IpNet],
    now_ns: u64,
) -> Option<XdpMapUpdate> {
    plan_xdp_update(&bans.in_force(cmd, cmd.created_at_ms)?, allowlist, now_ns)
}

/// Keys of the `entries` that the XDP program no longer applies at `now_ns`. An LPM trie keeps them
/// for ever: they fill it up, and hide a wider prefix, which is looked up only without a longer match.
pub fn expired_xdp_keys<K>(entries: impl IntoIterator<Item = (K, BlockEntry)>, now_ns: u64) -> Vec<K> {
    entries.into_iter().filter(|(_, entry)| now_ns >= entry.expires_ns).map(|(key, _)| key).collect()
}

fn plan_xdp_cidr_update(
    cidr: IpNet,
    action_ttl: u64,
    cmd_ttl: u64,
    action_code: u32,
    allowlist: &[IpNet],
    now_ns: u64,
) -> Option<XdpMapUpdate> {
    let canon = canonicalize_net(cidr).trunc();
    if allowlist.iter().any(|&net| canonicalize_net(net).contains(&canon)) {
        return None;
    }
    let effective_ttl = if action_ttl > 0 { action_ttl } else { cmd_ttl };
    if effective_ttl == 0 {
        return None;
    }
    let expires_ns = now_ns.saturating_add(effective_ttl.saturating_mul(1_000_000_000));
    let entry = BlockEntry::new(action_code, expires_ns);
    match canon {
        IpNet::V4(v4) => {
            let prefix_len = u32::from(v4.prefix_len());
            let net_addr = v4.network();
            let primary = XdpMapWrite {
                key: XdpMapKey::CidrV4 { prefix_len, octets: net_addr.octets() },
                entry,
            };
            let mapped_v6 = XdpMapWrite {
                key: XdpMapKey::CidrV6 {
                    prefix_len: 96 + prefix_len,
                    key: Ipv6Key { octets: net_addr.to_ipv6_mapped().octets() },
                },
                entry,
            };
            Some(XdpMapUpdate { primary, mapped_v6: Some(mapped_v6) })
        }
        IpNet::V6(v6) => Some(XdpMapUpdate {
            primary: XdpMapWrite {
                key: XdpMapKey::CidrV6 {
                    prefix_len: u32::from(v6.prefix_len()),
                    key: Ipv6Key { octets: v6.network().octets() },
                },
                entry,
            },
            mapped_v6: None,
        }),
    }
}
