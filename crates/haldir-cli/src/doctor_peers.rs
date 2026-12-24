//! `haldir doctor`: does this node push bans to every peer it accepts bans from?

use std::net::{IpAddr, UdpSocket};

use haldir_core::{HaldirConfig, canonical_ip};
use ipnet::IpNet;

use crate::doctor_cmd::DoctorCheck;

/// What the local configuration alone can say about one-way peering.
#[derive(Debug, Default, PartialEq, Eq)]
struct PushCoverage {
    covered: usize,
    /// Single addresses this node accepts bans from and never sends bans to.
    missing: Vec<IpAddr>,
    /// Entries that cannot be compared, with the reason.
    unknown: Vec<String>,
}

/// Compares `http.peer_allowed_cidrs` (who may push here) with `enforce.peer_urls` (who is pushed
/// to). Only single addresses against literal-address URLs of the same family are judged: a wider
/// range names no node, a host name may stand for any address, and a peer reached over IPv4 may
/// legitimately also be listed with its IPv6 address.
fn compare(allowed: &[IpNet], urls: &[String], is_own: impl Fn(IpAddr) -> bool) -> PushCoverage {
    let mut out = PushCoverage::default();
    let (mut targets, mut names) = (Vec::new(), Vec::new());
    for raw in urls {
        let host = reqwest::Url::parse(raw.trim()).ok().and_then(|u| u.host_str().map(str::to_owned));
        let host = host.unwrap_or_else(|| raw.clone());
        match host.trim_matches(['[', ']']).parse::<IpAddr>() {
            Ok(ip) => targets.push(canonical_ip(ip)),
            Err(_) => names.push(host),
        }
    }
    for net in allowed {
        let ip = canonical_ip(net.addr());
        if net.prefix_len() != net.max_prefix_len() {
            out.unknown.push(format!("{net} is a range"));
        } else if targets.contains(&ip) {
            out.covered += 1;
        } else if is_own(ip) {
            // The same list is often deployed on every node, this one included.
        } else if !names.is_empty() {
            out.unknown.push(format!("{ip} may be {}", names.join(" or ")));
        } else if targets.iter().any(|t| t.is_ipv4() != ip.is_ipv4()) {
            out.unknown.push(format!("{ip} may be a second address of a listed peer"));
        } else if !out.missing.contains(&ip) {
            out.missing.push(ip);
        }
    }
    out
}

/// Only an address of this machine can be bound. No packet is sent. With
/// `net.ipv4.ip_nonlocal_bind` every address can be, so a documentation address is tried first.
fn is_own_address(ip: IpAddr) -> bool {
    let bindable = |ip: IpAddr| UdpSocket::bind((ip, 0)).is_ok();
    bindable(ip) && !bindable(IpAddr::from([192, 0, 2, 1]))
}

pub(crate) fn check_peer_push(cfg: &HaldirConfig, checks: &mut Vec<DoctorCheck>) {
    if cfg.http.peer_listen_addr.is_none() {
        return;
    }
    let (status, detail) = describe(&compare(
        &cfg.http.peer_allowed_cidrs, &cfg.enforce.peer_urls, is_own_address,
    ));
    checks.push(DoctorCheck { name: "peer_push", status, detail });
}

fn describe(found: &PushCoverage) -> (&'static str, String) {
    if !found.missing.is_empty() {
        let list = found.missing.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", ");
        return ("warn", format!(
            "bans are accepted from {list} (http.peer_allowed_cidrs) but never sent there (enforce.peer_urls); that node learns this node's bans only from its own periodic pull. Add its URL, or ignore this if the address is this node itself or another address of a listed peer"
        ));
    }
    if !found.unknown.is_empty() {
        return ("ok", format!(
            "cannot tell from this config whether every accepted peer is also sent bans: {}", found.unknown.join("; ")
        ));
    }
    if found.covered == 0 {
        return ("ok", "cannot tell whether every accepted peer is also sent bans: http.peer_allowed_cidrs names no other node".to_owned());
    }
    ("ok", format!("bans are sent to all {} accepted peer address(es)", found.covered))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(allowed: &[&str], urls: &[&str]) -> PushCoverage {
        let allowed: Vec<IpNet> = allowed.iter().map(|c| c.parse().expect("cidr")).collect();
        let urls: Vec<String> =
            urls.iter().map(|h| format!("https://{h}:9092/_haldir/ingest/peer-sync")).collect();
        compare(&allowed, &urls, |ip| ip == IpAddr::from([192, 0, 2, 10]))
    }

    #[test]
    fn a_peer_missing_from_the_push_list_is_named() {
        let own_and_three = ["192.0.2.10/32", "192.0.2.11/32", "192.0.2.12/32", "192.0.2.13/32"];
        let found = run(&own_and_three, &["192.0.2.11", "192.0.2.12"]);
        assert_eq!(found.missing, [IpAddr::from([192, 0, 2, 13])]);
        let (status, detail) = describe(&found);
        assert_eq!(status, "warn");
        assert!(detail.contains("192.0.2.13") && !detail.contains("192.0.2.10"), "{detail}");
        assert_eq!(describe(&run(&["198.51.100.4/32"], &[])).0, "warn", "accepts but pushes nowhere");
        assert_eq!(run(&["2001:db8::2/128"], &["[2001:db8::1]"]).missing.len(), 1);
    }

    #[test]
    fn a_complete_mesh_is_ok() {
        let found = run(&["192.0.2.11/32", "2001:db8::1/128"], &["192.0.2.11", "[2001:db8::1]"]);
        assert_eq!((found.covered, describe(&found).0), (2, "ok"));
    }

    #[test]
    fn what_cannot_be_compared_is_explained_and_never_warned_about() {
        for (allowed, urls) in [
            (&["192.0.2.0/24"][..], &["192.0.2.11"][..]),
            (&["192.0.2.12/32"], &["node-b.example.com"]),
            (&["192.0.2.11/32", "2001:db8::1/128"], &["192.0.2.11"]),
            (&[], &["192.0.2.11"]),
            (&["192.0.2.10/32"], &["192.0.2.11"]),
        ] {
            let (status, detail) = describe(&run(allowed, urls));
            assert_eq!(status, "ok", "{allowed:?} {urls:?}: {detail}");
            assert!(detail.contains("cannot tell"), "{allowed:?} {urls:?}: {detail}");
        }
    }

    #[test]
    fn own_addresses_are_recognised_from_the_real_network_stack() {
        assert!(is_own_address(IpAddr::from([127, 0, 0, 1])));
        assert!(!is_own_address(IpAddr::from([198, 51, 100, 7])));
    }
}
