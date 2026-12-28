//! Which banned prefix an address lies in. This is asked for every request of everybody.

use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;

use super::{BanVerdict, RuleEntry};

/// So many are looked at one after the other. With more, it is faster to ask for the one prefix of each length: somebody with a
/// /48 can get 65,536 prefixes banned, and to go through them took 0.24 ms for each request of all others.
const FEW: usize = 128;

/// The verdict of the longest active prefix with `ip` in it. All `rules` are for prefixes without host bits.
pub(super) fn active_cidr_verdict(rules: &HashMap<IpNet, RuleEntry>, ip: IpAddr, now_ms: u64) -> Option<BanVerdict> {
    if rules.len() <= FEW {
        let active = rules.iter().filter(|(net, rule)| rule.is_active(now_ms) && net.contains(&ip));
        return active.max_by_key(|(net, _)| net.prefix_len()).map(|(_, rule)| rule.verdict);
    }
    let longest = if ip.is_ipv4() { 32 } else { 128 };
    (0..=longest).rev().find_map(|len| {
        let rule = rules.get(&IpNet::new(ip, len).ok()?.trunc())?;
        rule.is_active(now_ms).then_some(rule.verdict)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    /// Numbers that are the same each time.
    fn number(seed: &mut u64) -> u64 {
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        *seed >> 33
    }

    /// Few different addresses, so that many prefixes lie in one another.
    fn address(seed: &mut u64, v4: bool) -> IpAddr {
        let mut part = || number(seed) % 3;
        if v4 { IpAddr::from([198, part() as u8, (part() * 85) as u8, (part() * 127) as u8]) }
        else { IpAddr::from([0x2001, 0xdb8, part() as u16, part() as u16, part() as u16, 0, 0, part() as u16]) }
    }

    #[test]
    fn many_prefixes_give_the_same_answer_as_going_through_all_of_them() {
        let mut seed = 7;
        let mut found = 0;
        for all in [FEW, FEW + 1, 600] {
            for _ in 0..20 {
                let mut rules = HashMap::new();
                while rules.len() < all {
                    let v4 = number(&mut seed).is_multiple_of(2);
                    let len = if v4 { 15 + number(&mut seed) % 18 } else { 44 + number(&mut seed) % 85 };
                    let net = IpNet::new(address(&mut seed, v4), len as u8).expect("prefix").trunc();
                    let verdict = if number(&mut seed).is_multiple_of(2) { BanVerdict::Drop } else { BanVerdict::Tarpit };
                    let expires_at_ms = NOW + number(&mut seed) % 3 - 1;
                    rules.insert(net, RuleEntry { verdict, expires_at_ms, created_at_ms: NOW });
                }
                for n in 0..200 {
                    let ip = address(&mut seed, n % 2 == 0);
                    let expected = rules.iter().filter(|(net, rule)| net.contains(&ip) && NOW < rule.expires_at_ms)
                        .max_by_key(|(net, _)| net.prefix_len()).map(|(_, rule)| rule.verdict);
                    assert_eq!(active_cidr_verdict(&rules, ip, NOW), expected, "{ip} among {all}");
                    found += usize::from(expected.is_some());
                }
            }
        }
        assert!((2_000..11_900).contains(&found), "{found} of 12,000 lie in a banned prefix");
    }

    #[test]
    fn a_request_does_not_pay_for_every_banned_prefix() {
        let rules: HashMap<_, _> = (0..65_536u32).map(|n| {
            let net = IpNet::new(IpAddr::from([0x2001, 0xdb8, 0, n as u16, 0, 0, 0, 0]), 64).expect("prefix");
            (net, RuleEntry { verdict: BanVerdict::Drop, expires_at_ms: NOW + 1, created_at_ms: NOW })
        }).collect();
        let visitors = [IpAddr::from([198, 51, 100, 7]), IpAddr::from([0x2001, 0xdb8, 1, 0, 0, 0, 0, 7])];
        let began = std::time::Instant::now();
        for n in 0..200 { assert_eq!(active_cidr_verdict(&rules, visitors[n % 2], NOW), None); }
        let each = began.elapsed() / 200;
        assert!(each.as_micros() < 200, "{each:?}");
        assert_eq!(active_cidr_verdict(&rules, IpAddr::from([0x2001, 0xdb8, 0, 9, 0, 0, 0, 7]), NOW), Some(BanVerdict::Drop));
    }
}
