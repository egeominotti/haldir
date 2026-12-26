use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use haldir_core::{HaldirConfig, ipv6_prefix_cidr_for_ip};

use crate::persist::is_trusted_peer;

/// The address whose sessions are counted: the client, or its prefix where bans are per prefix.
/// `None` for a trusted proxy that did not name its client, as it stands for many of them.
pub(crate) fn counted_client(tcp_peer: IpAddr, proxied: Option<IpAddr>, policy: &HaldirConfig) -> Option<IpAddr> {
    if proxied.is_none() && is_trusted_peer(tcp_peer, policy) {
        return None;
    }
    let ip = proxied.unwrap_or(tcp_peer);
    let prefix = ipv6_prefix_cidr_for_ip(ip, policy.enforce.ipv6_prefix_ban_len);
    Some(prefix.map_or(ip, |net| net.network()))
}

/// Sessions held per client address, so that one address cannot occupy every session slot.
pub(crate) struct SessionsPerIp {
    max: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl SessionsPerIp {
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self { max, counts: Mutex::new(HashMap::new()) })
    }

    /// Takes a slot for `client`, or returns `None` if it already holds its share. See
    /// [`counted_client`] for a `client` of `None`.
    pub(crate) fn try_acquire(self: &Arc<Self>, client: Option<IpAddr>) -> Option<ClientSlot> {
        if let Some(ip) = client {
            let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
            let held = counts.get(&ip).copied().unwrap_or(0);
            if held >= self.max {
                return None;
            }
            counts.insert(ip, held.saturating_add(1));
        }
        Some(ClientSlot { sessions: Arc::clone(self), client })
    }
}

pub(crate) struct ClientSlot {
    sessions: Arc<SessionsPerIp>,
    client: Option<IpAddr>,
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let Some(ip) = self.client else { return };
        let mut counts = self.sessions.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(held) = counts.get_mut(&ip) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                counts.remove(&ip);
            }
        }
    }
}

/// Resolves once `grace` has passed without a login (sshd's `LoginGraceTime`), else never.
pub(crate) async fn login_grace_expired(grace: Duration, authenticated: &AtomicBool) {
    tokio::time::sleep(grace).await;
    if authenticated.load(Ordering::Relaxed) {
        std::future::pending::<()>().await;
    }
}
