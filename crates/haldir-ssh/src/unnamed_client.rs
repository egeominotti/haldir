//! A connection from one of `trusted_proxies` that does not say whom it is for. Its address stands for all
//! visitors behind the proxy, so what happens on it is recorded and never bans it.

use std::sync::atomic::{AtomicU64, Ordering};

use haldir_core::{ActorKey, AuditRecord, HaldirConfig};
use ipnet::IpNet;
use tracing::warn;

/// `policy`, by which `proxy` is recorded only, as an address of `allowlist_cidrs` is.
pub(crate) fn policy_without_ban(policy: &HaldirConfig, proxy: &ActorKey) -> HaldirConfig {
    let mut policy = policy.clone();
    policy.allowlist_cidrs.extend(proxy.ip().map(IpNet::from));
    policy
}

/// The proxy is on no list of the operator, and the audit log must not say so.
pub(crate) fn audit(record: &AuditRecord) -> AuditRecord {
    let reason = record.reason.replacen("allowlisted_", "unnamed_client_of_proxy_", 1);
    AuditRecord { reason, ..record.clone() }
}

/// Says once a minute that nobody was banned because only the address of the proxy is known.
pub(crate) fn warn_once_a_minute(policy: &HaldirConfig, proxy: &ActorKey, now_ms: u64) {
    static LAST_MINUTE: AtomicU64 = AtomicU64::new(0);
    let Some(ip) = proxy.ip().filter(|ip| !policy.shadow_mode && !policy.is_allowlisted(*ip)) else { return };
    let minute = now_ms / 60_000;
    if LAST_MINUTE.swap(minute, Ordering::Relaxed) != minute {
        warn!(
            peer = %ip,
            "an SSH client used a canary through an address of trusted_proxies, which stands for many visitors: it is recorded and nobody is banned. Let the proxy send PROXY protocol v2 and set ssh.proxy_protocol_v2 = true, or take this address out of trusted_proxies if no proxy is there"
        );
    }
}
