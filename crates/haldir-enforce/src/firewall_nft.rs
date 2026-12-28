//! Input for `nft -f -`, which applies all of it as one transaction or nothing.
//!
//! Haldir owns the table `inet haldir`. Addresses and prefixes have a set each: a set of prefixes
//! refuses elements that overlap, so an address inside a banned prefix could not be added to it.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;

use ipnet::IpNet;
use tracing::warn;

const TABLE: &str = "inet haldir";
const CHAIN: &str = "haldir_input";
/// Three years. `nft` refuses a number with many digits, and with it the ban.
const MAX_SECS: u64 = 99_999_999;
/// Most prefixes in one set, as many as the ban table holds. Splitting a wide prefix around many
/// narrow ones could need millions, more than the memory of the daemon.
const MAX_PREFIXES: usize = crate::ban_table::DEFAULT_MAX_BAN_ENTRIES;

/// Name, element type, flags and the header field compared with it.
const SETS: [(&str, &str, &str, &str); 4] = [
    ("blocked_v4", "ipv4_addr", "timeout", "ip saddr"),
    ("blocked_v6", "ipv6_addr", "timeout", "ip6 saddr"),
    ("blocked_net_v4", "ipv4_addr", "interval, timeout", "ip saddr"),
    ("blocked_net_v6", "ipv6_addr", "interval, timeout", "ip6 saddr"),
];

/// The table, sets, chain and drop rules the backend needs. Applying it again changes nothing:
/// `add` keeps what is there, blocked addresses included. Only the rules would pile up, so the
/// chain is emptied first, in the same transaction. No other table is touched.
///
/// Traffic of the host with itself is let through: a ban of 127.0.0.1, caused by a local check or a
/// proxy that does not name its client, would cut off every service that uses the loopback. So is
/// `allowlist`, because an address allowlisted after it was banned is still in its set.
pub fn render_nft_bootstrap(allowlist: &[IpNet]) -> String {
    let mut out = format!("add table {TABLE}\n");
    for (set, kind, flags, _) in SETS {
        let _ = writeln!(out, "add set {TABLE} {set} {{ type {kind}; flags {flags}; }}");
    }
    let _ = writeln!(
        out,
        "add chain {TABLE} {CHAIN} {{ type filter hook input priority -10; policy accept; }}\nflush chain {TABLE} {CHAIN}\nadd rule {TABLE} {CHAIN} iifname \"lo\" accept"
    );
    // The networks of one rule must not overlap.
    let (v4, v6): (Vec<IpNet>, Vec<IpNet>) =
        IpNet::aggregate(&allowlist.to_vec()).into_iter().partition(|net| matches!(net, IpNet::V4(_)));
    for (nets, field) in [(v4, "ip saddr"), (v6, "ip6 saddr")] {
        if !nets.is_empty() {
            let nets: Vec<String> = nets.iter().map(ToString::to_string).collect();
            let _ = writeln!(out, "add rule {TABLE} {CHAIN} {field} {{ {} }} accept", nets.join(", "));
        }
    }
    for (set, _, _, field) in SETS {
        let _ = writeln!(out, "add rule {TABLE} {CHAIN} {field} @{set} drop");
    }
    out
}

/// Fails unless the chain is there. Changes nothing.
pub(crate) const LIST_CHAIN: [&str; 5] = ["list", "chain", "inet", "haldir", CHAIN];

/// The table with all entries.
pub(crate) const LIST_TABLE: [&str; 4] = ["list", "table", "inet", "haldir"];

/// The table without its entries, and with the numbers that the kernel gave to it and its parts.
pub(crate) const LIST_HANDLE: [&str; 6] = ["-a", "-t", "list", "table", "inet", "haldir"];

/// The number of the table from the output of [`LIST_HANDLE`]. One that is made anew gets another.
pub(crate) fn listed_handle(listing: &str) -> Option<u64> {
    let table = listing.lines().find(|line| line.starts_with("table "))?;
    table.split_once("# handle ")?.1.trim().parse().ok()
}

/// The targets of the entries in the output of [`LIST_TABLE`]. Haldir gives each of them a timeout,
/// so those without one are of somebody else.
pub(crate) fn listed_targets(listing: &str) -> Vec<IpNet> {
    let sets = listing.split("elements = {").skip(1).filter_map(|rest| rest.split('}').next());
    let target = |element: &str| {
        let mut words = element.split_whitespace();
        let target = words.next().filter(|_| words.next() == Some("timeout"))?;
        target.parse().ok().or_else(|| target.parse::<IpAddr>().ok().map(IpNet::from))
    };
    sets.flat_map(|set| set.split(',')).filter_map(target).collect()
}

const fn prefix_set(v4: bool) -> &'static str {
    if v4 { "blocked_net_v4" } else { "blocked_net_v6" }
}

const fn address_set(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "blocked_v4" } else { "blocked_v6" }
}

pub(crate) fn render_block_address(ip: IpAddr, secs: u64) -> String {
    render_block(address_set(ip), &ip.to_string(), secs)
}

pub(crate) fn render_block_prefix(net: IpNet, secs: u64) -> String {
    render_block(prefix_set(matches!(net, IpNet::V4(_))), &net.to_string(), secs)
}

/// Whether `add` gives an element that is already there the new timeout depends on the kernel.
/// Removing it in between always does, and `delete` needs it to be there: hence the first `add`.
/// Packets see only the end of the transaction, so the target is never let through.
fn render_block(set: &str, target: &str, secs: u64) -> String {
    let add = render_add(set, target, secs);
    format!("{add}delete element {TABLE} {set} {{ {target} }}\n{add}")
}

/// Removes `ip` from the set of addresses, also if it is not in there: `delete` alone would refuse,
/// and with it the whole transaction.
pub(crate) fn render_release_address(ip: IpAddr) -> String {
    render_release(address_set(ip), &ip.to_string())
}

pub(crate) fn render_release_prefix(net: IpNet) -> String {
    render_release(prefix_set(matches!(net, IpNet::V4(_))), &net.to_string())
}

fn render_release(set: &str, target: &str) -> String {
    format!("{}delete element {TABLE} {set} {{ {target} }}\n", render_add(set, target, 1))
}

fn render_add(set: &str, target: &str, secs: u64) -> String {
    format!("add element {TABLE} {set} {{ {target} timeout {}s }}\n", secs.clamp(1, MAX_SECS))
}

/// Replaces the prefixes of one address family by `bans`, `(prefix, end of the ban in ms)`. For
/// prefixes that overlap, which cannot be added one by one.
pub(crate) fn render_all_prefixes(v4: bool, bans: Vec<(IpNet, u64)>, now_ms: u64) -> String {
    let set = prefix_set(v4);
    let mut out = format!("flush set {TABLE} {set}\n");
    for (net, ends_ms) in without_overlap(bans) {
        out.push_str(&render_add(set, &net.to_string(), ends_ms.saturating_sub(now_ms).div_ceil(1_000)));
    }
    out
}

/// Prefixes that cover the same addresses without overlapping, each address until its last ban ends.
fn without_overlap(mut bans: Vec<(IpNet, u64)>) -> Vec<(IpNet, u64)> {
    // The longest bans take their place first, then the others get what is left around them.
    bans.sort_by_key(|(net, ends_ms)| (std::cmp::Reverse(*ends_ms), net.prefix_len()));
    let mut placed = BTreeMap::new();
    for (net, ends_ms) in bans {
        place(net, ends_ms, &mut placed);
    }
    if placed.len() >= MAX_PREFIXES {
        warn!(
            max = MAX_PREFIXES,
            "too many overlapping banned prefixes for nftables: the bans that end first are partly enforced by the ban table only"
        );
    }
    placed.into_values().collect()
}

fn place(net: IpNet, ends_ms: u64, placed: &mut BTreeMap<IpAddr, (IpNet, u64)>) {
    if placed.len() >= MAX_PREFIXES {
        return;
    }
    let before = placed.range(..=net.network()).next_back();
    if before.is_some_and(|(_, (other, _))| other.contains(&net)) {
        return;
    }
    if placed.range(net.network()..=net.broadcast()).next().is_none() {
        placed.insert(net.network(), (net, ends_ms));
        return;
    }
    if let Ok(halves) = net.subnets(net.prefix_len().saturating_add(1)) {
        halves.for_each(|half| place(half, ends_ms, placed));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bans(list: &[(&str, u64)]) -> Vec<(IpNet, u64)> {
        list.iter().map(|(net, ends)| (net.parse().expect("net"), *ends)).collect()
    }

    #[test]
    fn overlapping_prefixes_become_separate_ones_that_block_each_address_as_long() {
        // The narrow ban inside a longer one adds nothing.
        assert_eq!(
            without_overlap(bans(&[("192.0.2.0/24", 500), ("192.0.2.64/26", 100)])),
            bans(&[("192.0.2.0/24", 500)])
        );
        // The wide one ends first: the narrow one must stay behind.
        assert_eq!(
            without_overlap(bans(&[("192.0.2.0/24", 100), ("192.0.2.64/26", 500)])),
            bans(&[("192.0.2.0/26", 100), ("192.0.2.64/26", 500), ("192.0.2.128/25", 100)])
        );

        let given = bans(&[
            ("192.0.2.0/24", 100), ("192.0.2.0/28", 300), ("192.0.2.8/29", 200), ("192.0.2.255/32", 400),
            ("192.0.2.128/25", 150), ("198.51.100.0/24", 50),
        ]);
        let pieces = without_overlap(given.clone());
        for host in 0..=255u8 {
            for ip in [IpAddr::from([192, 0, 2, host]), IpAddr::from([198, 51, 100, host])] {
                let holding: Vec<u64> = pieces.iter().filter(|(net, _)| net.contains(&ip)).map(|p| p.1).collect();
                let longest = given.iter().filter(|(net, _)| net.contains(&ip)).map(|p| p.1).max();
                assert_eq!(holding, Vec::from_iter(longest), "{ip}: {pieces:?}");
            }
        }
    }

    /// One wide ban around many narrow ones that last longer: each of them is a hole to go around.
    #[test]
    fn the_number_of_pieces_is_bounded_and_the_longest_bans_are_kept() {
        let narrow = |n: u32| IpNet::from(ipnet::Ipv6Net::new((u128::from(n) << 80 | 0x2001 << 112).into(), 64).expect("net"));
        let mut given: Vec<(IpNet, u64)> = (0..20_000).map(|n| (narrow(n), 500)).collect();
        given.push(("2001::/16".parse().expect("net"), 100));
        let pieces = without_overlap(given);
        assert_eq!(pieces.len(), MAX_PREFIXES);
        assert_eq!(pieces.iter().filter(|(_, ends)| *ends == 500).count(), 20_000);
    }

    #[test]
    fn a_listing_tells_which_table_it_is_and_what_haldir_has_blocked_in_it() {
        // Written by nft 1.1.3.
        let listing = "table inet haldir { # handle 12
\tset blocked_v4 { # handle 1
\t\ttype ipv4_addr
\t\tflags timeout
\t\telements = { 192.0.2.1 timeout 1d expires 23h59m39s780ms,
\t\t\t     192.0.2.99 }
\t}

\tset blocked_v6 { # handle 2
\t\ttype ipv6_addr
\t\tflags timeout
\t}

\tset blocked_net_v4 { # handle 3
\t\ttype ipv4_addr
\t\tflags interval,timeout
\t\telements = { 198.51.100.0/24 timeout 1d expires 23h59m39s820ms, 203.0.113.7 timeout 50s expires 49s992ms }
\t}

\tset blocked_net_v6 { # handle 4
\t\ttype ipv6_addr
\t\tflags interval,timeout
\t\telements = { 2001:db8::/33 timeout 1m40s expires 1m39s992ms }
\t}
}
";
        let blocked = ["192.0.2.1/32", "198.51.100.0/24", "203.0.113.7/32", "2001:db8::/33"];
        assert_eq!(listed_targets(listing), blocked.map(|net| net.parse::<IpNet>().expect("net")));
        assert_eq!(listed_handle(listing), Some(12));
        assert_eq!(listed_handle("table inet haldir {\n\tset blocked_v4 { # handle 1\n"), None);
    }

    #[test]
    fn a_whole_family_can_be_split_and_the_same_prefix_twice_counts_once() {
        let pieces = without_overlap(bans(&[("::/0", 1), ("2001:db8::/32", 2), ("2001:db8::/32", 1)]));
        assert_eq!(pieces.len(), 33);
        assert_eq!(pieces.iter().filter(|(_, ends)| *ends == 2).count(), 1);
    }
}
