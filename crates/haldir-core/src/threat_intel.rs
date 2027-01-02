//! Pure Sans-IO inbound Threat-Intel EDL / IP-blocklist feed configuration and parser.
//!
//! Parses FireHOL `.netset`, Spamhaus DROP (`; SBL...`), Rogue22, MISP, and plain IP/CIDR
//! threat feeds while strictly enforcing `allowlist_cidrs` precedence, loopback safety,
//! and bounded `max_entries` caps.

use std::collections::BTreeSet;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::actor::{canonical_ip, canonical_net};
use crate::policy::ConfigError;

/// Hard cap on simultaneously configured inbound threat-intel feeds.
pub const MAX_THREAT_INTEL_FEEDS: usize = 16;
/// Hard cap on entries accepted from any single inbound feed.
pub const MAX_THREAT_INTEL_FEED_ENTRIES: usize = 100_000;
/// Hard cap on HTTP response body bytes downloaded per feed poll (4 MiB).
pub const MAX_THREAT_INTEL_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Containment action applied to IPs/CIDRs matched by an inbound threat-intel feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatIntelAction {
    #[default]
    Tarpit,
    Drop,
}

/// Declarative configuration for one inbound Threat-Intel EDL feed (`[[enforce.threat_intel_feeds]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ThreatIntelFeedConfig {
    pub name: String,
    pub url: String,
    pub token_env: Option<String>,
    pub poll_interval_secs: u64,
    pub action: ThreatIntelAction,
    pub max_entries: usize,
    pub ttl_secs: u64,
}

impl Default for ThreatIntelFeedConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            token_env: None,
            poll_interval_secs: 900,
            action: ThreatIntelAction::Tarpit,
            max_entries: 10_000,
            ttl_secs: 3_600,
        }
    }
}

/// Validates a slice of configured inbound threat-intel feeds.
pub fn validate_threat_intel_feeds(feeds: &[ThreatIntelFeedConfig]) -> Result<(), ConfigError> {
    if feeds.len() > MAX_THREAT_INTEL_FEEDS {
        return Err(ConfigError::InvalidValue {
            field: "enforce.threat_intel_feeds",
            reason: "must contain at most 16 feeds",
        });
    }
    for feed in feeds {
        if feed.name.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "enforce.threat_intel_feeds.name",
                reason: "must not be empty",
            });
        }
        let url = feed.url.trim();
        if !is_allowed_feed_url(url) {
            return Err(ConfigError::InvalidValue {
                field: "enforce.threat_intel_feeds.url",
                reason: "must use https:// (plain http:// permitted only for loopback host without userinfo)",
            });
        }
        if feed.poll_interval_secs < 10 {
            return Err(ConfigError::InvalidValue {
                field: "enforce.threat_intel_feeds.poll_interval_secs",
                reason: "must be >= 10 seconds",
            });
        }
        if feed.max_entries == 0 || feed.max_entries > MAX_THREAT_INTEL_FEED_ENTRIES {
            return Err(ConfigError::InvalidValue {
                field: "enforce.threat_intel_feeds.max_entries",
                reason: "must be within 1..=100000",
            });
        }
        if feed.ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "enforce.threat_intel_feeds.ttl_secs",
                reason: "must be > 0",
            });
        }
        if let Some(env) = feed.token_env.as_deref()
            && env.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "enforce.threat_intel_feeds.token_env",
                reason: "must not be blank when set",
            });
        }
    }
    Ok(())
}

/// Output of [`parse_threat_intel_feed`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedThreatIntelFeed {
    pub entries: Vec<IpNet>,
    pub skipped_allowlisted: usize,
    pub skipped_invalid: usize,
    pub truncated: bool,
}

/// Parses a plain-text IP/CIDR threat-intel feed (FireHOL, Spamhaus DROP, Rogue22, MISP,
/// plain EDL) into canonical, deduplicated, allowlist-filtered [`IpNet`] entries.
///
/// Unconditionally rejects:
/// - loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/0`, `::/0`), and link-local prefixes;
/// - any IP or CIDR covered by OR containing an entry in `allowlist` (including IPv4-mapped IPv6).
pub fn parse_threat_intel_feed(
    raw: &str,
    allowlist: &[IpNet],
    max_entries: usize,
) -> ParsedThreatIntelFeed {
    let cap = max_entries.min(MAX_THREAT_INTEL_FEED_ENTRIES);
    let canon_allow: Vec<IpNet> = allowlist.iter().map(|n| canonical_net(*n).trunc()).collect();
    let mut seen = BTreeSet::new();
    let mut out = ParsedThreatIntelFeed::default();

    for line in raw.lines() {
        let stripped = strip_inline_comment(line).trim();
        if stripped.is_empty() {
            continue;
        }
        let token = stripped.split_whitespace().next().unwrap_or("");
        let parsed = if let Ok(net) = token.parse::<IpNet>() {
            canonical_net(net).trunc()
        } else if let Ok(ip) = token.parse::<IpAddr>() {
            IpNet::from(canonical_ip(ip))
        } else {
            out.skipped_invalid = out.skipped_invalid.saturating_add(1);
            continue;
        };

        if is_non_routable_safety_net(parsed) {
            out.skipped_invalid = out.skipped_invalid.saturating_add(1);
            continue;
        }
        if overlaps_allowlist(parsed, &canon_allow) {
            out.skipped_allowlisted = out.skipped_allowlisted.saturating_add(1);
            continue;
        }
        if !seen.insert(parsed) {
            continue;
        }
        if out.entries.len() >= cap {
            out.truncated = true;
            break;
        }
        out.entries.push(parsed);
    }
    out
}

fn strip_inline_comment(line: &str) -> &str {
    let cut = line
        .find('#')
        .into_iter()
        .chain(line.find(';'))
        .min()
        .unwrap_or(line.len());
    &line[..cut]
}

fn overlaps_allowlist(net: IpNet, canon_allow: &[IpNet]) -> bool {
    canon_allow
        .iter()
        .any(|allowed| allowed.contains(&net) || net.contains(allowed))
}

fn is_allowed_feed_url(url: &str) -> bool {
    if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        return !authority.is_empty() && !authority.contains('@');
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        let host = if let Some(bracketed) = authority.strip_prefix('[') {
            let Some((h, tail)) = bracketed.split_once(']') else { return false };
            if !tail.is_empty() && !tail.starts_with(':') { return false; }
            h
        } else {
            authority.split(':').next().unwrap_or("")
        };
        return host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost");
    }
    false
}

pub(crate) fn is_non_routable_safety_net(net: IpNet) -> bool {
    if net.prefix_len() == 0 {
        return true;
    }
    let canon = canonical_net(net).trunc();
    match canon {
        IpNet::V4(v4) => {
            const RESERVED_V4: [([u8; 4], u8); 4] = [
                ([0, 0, 0, 0], 8),
                ([127, 0, 0, 0], 8),
                ([169, 254, 0, 0], 16),
                ([255, 255, 255, 255], 32),
            ];
            RESERVED_V4.into_iter().any(|(oct, len)| {
                ipnet::Ipv4Net::new(std::net::Ipv4Addr::from(oct), len)
                    .is_ok_and(|r| r.contains(&v4) || v4.contains(&r))
            })
        }
        IpNet::V6(v6) => {
            let unspec = ipnet::Ipv6Net::new(std::net::Ipv6Addr::UNSPECIFIED, 128);
            let loop6 = ipnet::Ipv6Net::new(std::net::Ipv6Addr::LOCALHOST, 128);
            let ll6 = ipnet::Ipv6Net::new(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10);
            [unspec, loop6, ll6]
                .into_iter()
                .flatten()
                .any(|r| r.contains(&v6) || v6.contains(&r))
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use std::net::{IpAddr, Ipv4Addr};

    use ipnet::{IpNet, Ipv4Net};

    use super::{is_non_routable_safety_net, overlaps_allowlist};
    use crate::actor::canonical_net;

    /// Proves that inbound threat-intel filtering NEVER admits an allowlisted IPv4 address,
    /// its IPv4-mapped IPv6 alias, a `/24` supernet covering it, or any loopback address.
    #[kani::proof]
    #[kani::unwind(6)]
    pub fn prove_threat_intel_never_admits_allowlisted_or_loopback() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();
        let d: u8 = kani::any();
        let v4 = Ipv4Addr::new(a, b, c, d);
        let allow = [IpNet::from(IpAddr::V4(v4))];

        assert!(overlaps_allowlist(IpNet::from(IpAddr::V4(v4)), &allow));
        assert!(overlaps_allowlist(canonical_net(IpNet::from(IpAddr::V6(v4.to_ipv6_mapped()))).trunc(), &allow));
        if let Ok(supernet) = Ipv4Net::new(Ipv4Addr::new(a, b, c, 0), 24) {
            assert!(overlaps_allowlist(IpNet::V4(supernet), &allow));
        }
        assert!(is_non_routable_safety_net(IpNet::from(IpAddr::V4(Ipv4Addr::new(127, b, c, d)))));
    }
}
