//! Finds the ban of an address among all bans in force, also when its whole network is banned.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use ipnet::IpNet;

use super::actions::extract_ip_from_target;
use super::attackers::Who;
use super::model::BanRow;
use super::timefmt::format_span;

/// A ban as far as one attacker is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hold {
    /// Fed with fake pages instead of refused.
    pub tarpit: bool,
    /// 0 for a ban without an end.
    pub until_ms: u64,
}

impl Hold {
    fn of(row: &BanRow) -> Self {
        Self { tarpit: row.is_tarpit(), until_ms: row.expires_at_ms }
    }

    pub fn is_over(self, now_ms: u64) -> bool {
        self.until_ms != 0 && self.until_ms <= now_ms
    }

    /// `banned, 52 min left`.
    pub fn text(self, now_ms: u64) -> String {
        let state = if self.tarpit { "in fake pages" } else { "banned" };
        match self.until_ms {
            0 => state.to_owned(),
            _ => format!("{state}, {}", self.left(now_ms)),
        }
    }

    /// `52 min left`.
    pub fn left(self, now_ms: u64) -> String {
        match self.until_ms {
            0 => "no end".to_owned(),
            until => format!("{} left", format_span(until.saturating_sub(now_ms))),
        }
    }

    fn lasts_longer_than(self, other: Self) -> bool {
        let end = |hold: Self| if hold.until_ms == 0 { u64::MAX } else { hold.until_ms };
        end(self) > end(other)
    }
}

/// What a row of the ban list is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Banned {
    Who(Who),
    Network(IpNet),
    Credential,
}

impl BanRow {
    pub fn banned(&self) -> Banned {
        if let Some(ip) = extract_ip_from_target(&self.target) {
            return Banned::Who(Who::Address(ip));
        }
        match self.target.trim().parse::<IpNet>() {
            Ok(net) => Banned::Network(net.trunc()),
            Err(_) if self.action == "isolate_pod" => Banned::Who(Who::Pod(self.target.clone())),
            Err(_) => Banned::Credential,
        }
    }
}

/// Bans by what they cover. Networks are few sizes, so a lookup tries each size once.
#[derive(Debug, Clone, Default)]
pub struct BanIndex {
    own: HashMap<Who, Hold>,
    networks: HashMap<IpNet, Hold>,
    sizes: BTreeSet<u8>,
}

impl BanIndex {
    pub fn new(rows: &[BanRow]) -> Self {
        let mut index = Self::default();
        for row in rows {
            let hold = Hold::of(row);
            let slot = match row.banned() {
                Banned::Who(who) => index.own.entry(who).or_insert(hold),
                Banned::Network(net) => {
                    index.sizes.insert(net.prefix_len());
                    index.networks.entry(net).or_insert(hold)
                }
                Banned::Credential => continue,
            };
            if hold.lasts_longer_than(*slot) {
                *slot = hold;
            }
        }
        index
    }

    /// The ban of this one address, all its sessions, or this pod.
    pub fn own(&self, who: &Who, now_ms: u64) -> Option<Hold> {
        self.own.get(who).copied().filter(|hold| !hold.is_over(now_ms))
    }

    /// The narrowest banned network around an address.
    pub fn around(&self, ip: IpAddr, now_ms: u64) -> Option<(IpNet, Hold)> {
        self.sizes.iter().rev().find_map(|size| {
            let net = IpNet::new(ip, *size).ok()?.trunc();
            let hold = self.networks.get(&net).copied()?;
            (!hold.is_over(now_ms)).then_some((net, hold))
        })
    }

    pub fn network(&self, net: IpNet, now_ms: u64) -> Option<Hold> {
        self.networks.get(&net).copied().filter(|hold| !hold.is_over(now_ms))
    }

    /// Its own ban, otherwise the one of its network.
    pub fn on(&self, who: &Who, now_ms: u64) -> Option<Hold> {
        self.own(who, now_ms).or_else(|| match who {
            Who::Address(ip) => self.around(*ip, now_ms).map(|(_, hold)| hold),
            Who::Pod(_) => None,
        })
    }
}
