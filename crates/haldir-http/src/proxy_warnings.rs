//! What the operator should know about the proxies in front. A visitor never reads any of it.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use haldir_core::HaldirConfig;
use tracing::warn;

use crate::persist::now_unix_ms;

/// Says once a minute that a proxy is missing from `trusted_proxies`. Haldir must ignore its headers,
/// so all its visitors are one address and what they ask for is not seen.
pub(crate) fn warn_untrusted_proxy(peer: IpAddr) {
    static LAST_MINUTE: AtomicU64 = AtomicU64::new(0);
    if is_new_minute(&LAST_MINUTE) {
        warn!(
            peer = %peer.to_canonical(),
            "a check came from a proxy that is not in trusted_proxies: its headers are ignored, no visitor URI is checked and all its visitors share one address. Add the address to trusted_proxies"
        );
    }
}

/// Says once a minute that a trusted proxy does not name its visitor. The proxy may pass the answer on to that visitor, so the
/// reason stands here only.
pub(crate) fn warn_unnamed_client(proxy: IpAddr) {
    static LAST_MINUTE: AtomicU64 = AtomicU64::new(0);
    if is_new_minute(&LAST_MINUTE) {
        warn!(
            proxy = %proxy.to_canonical(),
            "a check from a proxy of trusted_proxies has no valid address of the visitor and got 400. Let the proxy set X-Haldir-Client-IP, X-Real-IP or X-Forwarded-For"
        );
    }
}

/// Says once a minute that a ban hits a trusted proxy. The address stands for many visitors, for example
/// that of a Kubernetes node which rewrites the source of what it passes on. Loopback is no such case.
pub(crate) fn warn_banned_proxy(banned: Option<IpAddr>, policy: &HaldirConfig) {
    static LAST_MINUTE: AtomicU64 = AtomicU64::new(0);
    let Some(ip) = banned.filter(|ip| !ip.is_loopback() && policy.trusted_proxies.iter().any(|net| net.contains(ip))) else { return };
    if is_new_minute(&LAST_MINUTE) {
        warn!(
            client = %ip,
            "a ban was set for an address of trusted_proxies, which stands for many visitors: it can hit them all. The proxy in front does not see or does not pass on the address of the visitor"
        );
    }
}

/// Counts a request in which a trusted proxy names two different visitors, and says once a minute what that can mean.
pub(crate) fn warn_client_ip_headers_differ(proxy: IpAddr, believed: &'static str, other: &'static str) {
    static LAST_MINUTE: AtomicU64 = AtomicU64::new(0);
    metrics::counter!("haldir_client_ip_headers_differ_total").increment(1);
    if is_new_minute(&LAST_MINUTE) {
        warn!(
            peer = %proxy, believed, other,
            "a proxy in trusted_proxies sent headers that name different visitors. If it does not write the believed one itself, visitors choose the address that is banned, allowed and counted. Let it overwrite or remove all of X-Haldir-Client-IP, X-Forwarded-For and X-Real-IP, or name the one it writes in http.client_ip_header"
        );
    }
}

fn is_new_minute(last: &AtomicU64) -> bool {
    let minute = now_unix_ms() / 60_000;
    last.swap(minute, Ordering::Relaxed) != minute
}
