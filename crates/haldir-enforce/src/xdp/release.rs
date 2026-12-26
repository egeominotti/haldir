use haldir_core::{EnforcementAction, EnforcementCommand};
use ipnet::IpNet;

use super::{XdpMapKey, plan_xdp_update};

/// Every map key under which a ban of `target` can be: those of the network, and for a /32 or /128
/// also those of the address.
pub fn xdp_release_keys(target: IpNet) -> Vec<XdpMapKey> {
    let network = EnforcementAction::DropCidr { cidr: target, ttl_secs: 1 };
    let host = (target.prefix_len() == target.max_prefix_len())
        .then(|| EnforcementAction::DropIp { ip: target.addr(), ttl_secs: 1 });
    std::iter::once(network)
        .chain(host)
        .filter_map(|action| plan_xdp_update(&EnforcementCommand::new(action, None, 0, 0, 1), &[], 0))
        .flat_map(|update| update.writes().map(|write| write.key).collect::<Vec<_>>())
        .collect()
}

#[cfg(test)]
mod tests {
    use haldir_core::ActorKey;

    use super::*;

    /// What a ban writes and an unban leaves behind goes on blocking.
    #[test]
    fn every_key_that_a_ban_writes_is_released() {
        let ip = |raw: &str| raw.parse().expect("ip");
        let net = |raw: &str| raw.parse().expect("net");
        for (action, target) in [
            (EnforcementAction::DropIp { ip: ip("203.0.113.7"), ttl_secs: 60 }, "203.0.113.7/32"),
            (EnforcementAction::DropIp { ip: ip("::ffff:203.0.113.7"), ttl_secs: 60 }, "203.0.113.7/32"),
            (EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip("2001:db8::7")), ttl_secs: 60 }, "2001:db8::7/128"),
            (EnforcementAction::DropCidr { cidr: net("203.0.113.7/32"), ttl_secs: 60 }, "203.0.113.7/32"),
            (EnforcementAction::DropCidr { cidr: net("203.0.113.99/24"), ttl_secs: 60 }, "203.0.113.0/24"),
            (EnforcementAction::TarpitCidr { cidr: net("2001:db8::/64"), ttl_secs: 60 }, "2001:db8::/64"),
        ] {
            let written = plan_xdp_update(&EnforcementCommand::new(action, None, 1, 0, 60), &[], 0).expect("a ban");
            let released = xdp_release_keys(net(target));
            for write in written.writes() {
                assert!(released.contains(&write.key), "{target}: {:?} stays", write.key);
            }
        }
        assert_eq!(xdp_release_keys(net("203.0.113.0/24")).len(), 2, "addresses inside keep their own bans");
        assert_eq!(xdp_release_keys(net("2001:db8::7/128")).len(), 2);
        assert_eq!(xdp_release_keys(net("203.0.113.7/32")).len(), 4);
    }
}
