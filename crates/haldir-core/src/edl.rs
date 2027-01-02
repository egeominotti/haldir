//! Pure Sans-IO External Dynamic List (EDL) / URL-Table blocklist feed formatter.
//!
//! Produces deterministic, allowlist-safe plain-text IP/CIDR blocklists consumable by OPNsense
//! URL Table Aliases, pfSense pfBlockerNG, MikroTik `/tool/fetch`, Palo Alto EDL, FortiGate
//! Threat Feeds, HAProxy ACLs, and Nginx `deny` includes.

use std::cmp::Ordering;
use std::fmt::Write as _;

use ipnet::IpNet;

use crate::actor::canonical_net;

/// Address-family filter for the EDL blocklist feed (`?family=all|v4|v6`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EdlFamily {
    #[default]
    All,
    V4,
    V6,
}

impl EdlFamily {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "v4" | "ipv4" => Some(Self::V4),
            "v6" | "ipv6" => Some(Self::V6),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::V4 => "v4",
            Self::V6 => "v6",
        }
    }
}

/// Verdict filter for the EDL blocklist feed (`?verdict=drop|all`).
///
/// Defaults to [`Self::DropOnly`] so upstream perimeter firewalls never drop tarpitted AI agents,
/// preserving `InvTarpitReachable` unless an operator explicitly opts into `all`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EdlVerdictFilter {
    #[default]
    DropOnly,
    All,
}

impl EdlVerdictFilter {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "drop" => Some(Self::DropOnly),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

/// Wire output format for the EDL blocklist feed (`?format=plain|cidr|nginx|haproxy`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EdlFormat {
    #[default]
    Plain,
    Cidr,
    Nginx,
    Haproxy,
}

impl EdlFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "plain" => Some(Self::Plain),
            "cidr" => Some(Self::Cidr),
            "nginx" => Some(Self::Nginx),
            "haproxy" => Some(Self::Haproxy),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Cidr => "cidr",
            Self::Nginx => "nginx",
            Self::Haproxy => "haproxy",
        }
    }
}

/// Parsed query options controlling EDL blocklist feed rendering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EdlQuery {
    pub family: EdlFamily,
    pub verdict: EdlVerdictFilter,
    pub format: EdlFormat,
    pub include_comments: bool,
}

/// Minimal active ban entry supplied by `BanTable` for EDL feed rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdlEntry {
    pub net: IpNet,
    pub is_drop: bool,
}

/// Pure predicate deciding whether `entry` may be emitted into an upstream perimeter EDL feed.
///
/// Rejects:
/// - any non-drop (`tarpit`) entry when `verdict == EdlVerdictFilter::DropOnly`;
/// - any entry whose family does not match `family`;
/// - any canonicalized CIDR covered by an allowlisted CIDR OR *containing* an allowlisted CIDR
///   (preventing a `/24` or `/64` block on an upstream firewall from blocking an allowlisted host).
pub fn edl_entry_permitted(
    entry: EdlEntry,
    allowlist: &[IpNet],
    family: EdlFamily,
    verdict: EdlVerdictFilter,
) -> Option<IpNet> {
    if verdict == EdlVerdictFilter::DropOnly && !entry.is_drop {
        return None;
    }
    let canon = canonical_net(entry.net).trunc();
    let family_ok = match family {
        EdlFamily::All => true,
        EdlFamily::V4 => matches!(canon, IpNet::V4(_)),
        EdlFamily::V6 => matches!(canon, IpNet::V6(_)),
    };
    if !family_ok {
        return None;
    }
    let overlaps_allowlist = allowlist.iter().any(|raw| {
        let allowed = canonical_net(*raw).trunc();
        allowed.contains(&canon) || canon.contains(&allowed)
    });
    (!overlaps_allowlist).then_some(canon)
}

/// Renders a deterministic, deduplicated, allowlist-safe EDL blocklist feed alongside a BLAKE3
/// 8-byte ETag digest and exact emitted entry count.
pub fn render_edl_feed(
    entries: &[EdlEntry],
    allowlist: &[IpNet],
    query: EdlQuery,
) -> (String, [u8; 8], usize) {
    let mut nets: Vec<IpNet> = entries
        .iter()
        .filter_map(|&entry| edl_entry_permitted(entry, allowlist, query.family, query.verdict))
        .collect();
    nets.sort_unstable_by(compare_nets);
    nets.dedup();

    let count = nets.len();
    let mut out = String::with_capacity(count.saturating_mul(24).saturating_add(64));
    if query.include_comments {
        let _ = writeln!(
            out,
            "# haldir blocklist feed (family={}, format={}, entries={})",
            query.family.as_str(),
            query.format.as_str(),
            count
        );
    }
    for net in &nets {
        match query.format {
            EdlFormat::Plain => write_plain(&mut out, *net),
            EdlFormat::Cidr | EdlFormat::Haproxy => {
                let _ = writeln!(out, "{net}");
            }
            EdlFormat::Nginx => {
                out.push_str("deny ");
                write_plain_inline(&mut out, *net);
                out.push_str(";\n");
            }
        }
    }
    let digest = blake3::hash(out.as_bytes());
    let mut etag = [0u8; 8];
    etag.copy_from_slice(&digest.as_bytes()[..8]);
    (out, etag, count)
}

fn write_plain(out: &mut String, net: IpNet) {
    write_plain_inline(out, net);
    out.push('\n');
}

fn write_plain_inline(out: &mut String, net: IpNet) {
    if net.prefix_len() == net.max_prefix_len() {
        let _ = write!(out, "{}", net.addr());
    } else {
        let _ = write!(out, "{net}");
    }
}

fn compare_nets(a: &IpNet, b: &IpNet) -> Ordering {
    match (a, b) {
        (IpNet::V4(va), IpNet::V4(vb)) => va
            .network()
            .octets()
            .cmp(&vb.network().octets())
            .then_with(|| va.prefix_len().cmp(&vb.prefix_len())),
        (IpNet::V6(va), IpNet::V6(vb)) => va
            .network()
            .octets()
            .cmp(&vb.network().octets())
            .then_with(|| va.prefix_len().cmp(&vb.prefix_len())),
        (IpNet::V4(_), IpNet::V6(_)) => Ordering::Less,
        (IpNet::V6(_), IpNet::V4(_)) => Ordering::Greater,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use std::net::{IpAddr, Ipv4Addr};

    use ipnet::{IpNet, Ipv4Net};

    use super::{EdlEntry, EdlFamily, EdlVerdictFilter, edl_entry_permitted};

    /// Proves that `edl_entry_permitted` NEVER emits an allowlisted IPv4 host, an IPv4-mapped
    /// IPv6 alias of that host, a `/24` supernet containing that allowlisted host, or any tarpit
    /// entry under the default `EdlVerdictFilter::DropOnly`.
    #[kani::proof]
    pub fn prove_edl_never_emits_allowlisted_or_tarpit_by_default() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();
        let d: u8 = kani::any();
        let v4 = Ipv4Addr::new(a, b, c, d);
        let allow_host = IpNet::from(IpAddr::V4(v4));
        let allowlist = [allow_host];

        let exact = EdlEntry { net: allow_host, is_drop: true };
        assert!(edl_entry_permitted(exact, &allowlist, EdlFamily::All, EdlVerdictFilter::All).is_none());

        let mapped = EdlEntry { net: IpNet::from(IpAddr::V6(v4.to_ipv6_mapped())), is_drop: true };
        assert!(edl_entry_permitted(mapped, &allowlist, EdlFamily::All, EdlVerdictFilter::All).is_none());

        if let Ok(supernet) = Ipv4Net::new(Ipv4Addr::new(a, b, c, 0), 24) {
            let super_entry = EdlEntry { net: IpNet::V4(supernet), is_drop: true };
            assert!(edl_entry_permitted(super_entry, &allowlist, EdlFamily::All, EdlVerdictFilter::All).is_none());
        }

        let tarpit = EdlEntry { net: IpNet::from(IpAddr::V4(Ipv4Addr::new(203, 0, 113, d))), is_drop: false };
        assert!(edl_entry_permitted(tarpit, &[], EdlFamily::All, EdlVerdictFilter::DropOnly).is_none());
    }
}
