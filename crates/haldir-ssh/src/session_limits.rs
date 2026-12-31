use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use haldir_core::{HaldirConfig, ipv6_prefix_cidr_for_ip};
use socket2::SockRef;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit};
use tracing::debug;

use crate::persist::is_trusted_peer;

/// What one session may hold whatever the others do: the output of an ordinary line or two.
const FREE_PER_SESSION: usize = 128 * 1024;
/// Lines that may run at once, however many processors there are. Each has the files of its client in
/// memory, twice while it saves them.
const MAX_RUNNING_LINES: usize = 16;

/// What the kernel may hold for a connection in each direction. Linux doubles the value, for its own
/// bookkeeping.
const SOCKET_BUFFER: usize = 32 * 1024;

/// Prepares an accepted socket. Left alone, Linux lets a client leave up to 4 MiB of output and 6 MiB
/// of input in it, and counts that towards the `MemoryMax` of the service.
pub(crate) fn prepare_socket(stream: &TcpStream) {
    if let Err(err) = stream.set_nodelay(true) {
        debug!(error = %err, "failed to set TCP_NODELAY on SSH socket");
    }
    let socket = SockRef::from(stream);
    if let Err(err) = socket.set_send_buffer_size(SOCKET_BUFFER).and(socket.set_recv_buffer_size(SOCKET_BUFFER)) {
        debug!(error = %err, "failed to bound the buffers of an SSH socket");
    }
}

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

/// Memory the clients of one server can make it hold. Each session has limits of its own, but there
/// can be hundreds of them.
pub(crate) struct HeldMemory {
    /// What all sessions together hold on top of [`FREE_PER_SESSION`], and the most that may be.
    shared: AtomicUsize,
    max_shared: usize,
    running_lines: Semaphore,
}

impl HeldMemory {
    /// A line keeps a runtime worker busy, and there is one for each processor. Half of them stay
    /// free for the HTTP requests and bans that share the runtime.
    pub(crate) fn new(max_shared: usize) -> Arc<Self> {
        let workers = std::thread::available_parallelism().map_or(1, usize::from);
        let lines = (workers / 2).clamp(1, MAX_RUNNING_LINES);
        Arc::new(Self { shared: AtomicUsize::new(0), max_shared, running_lines: Semaphore::new(lines) })
    }

    /// Waits until a line may run, or its output be sanitized. Not to be held while waiting for
    /// something slow. `None` never happens, as the semaphore is not closed.
    pub(crate) async fn run_line(&self) -> Option<SemaphorePermit<'_>> {
        self.running_lines.acquire().await.ok()
    }
}

/// What one session takes of the shared memory. Given back when the session ends.
pub(crate) struct MemoryShare {
    memory: Arc<HeldMemory>,
    taken: usize,
}

impl MemoryShare {
    pub(crate) fn new(memory: &Arc<HeldMemory>) -> Self {
        Self { memory: Arc::clone(memory), taken: 0 }
    }

    /// The session now holds `bytes`. Returns false if there is no room for them.
    pub(crate) fn hold(&mut self, bytes: usize) -> bool {
        let wanted = bytes.saturating_sub(FREE_PER_SESSION);
        let taken = self.taken;
        let mut cur = self.memory.shared.load(Ordering::Relaxed);
        let held = loop {
            let shared = cur.saturating_sub(taken).saturating_add(wanted);
            if shared > self.memory.max_shared && wanted > taken {
                break false;
            }
            match self.memory.shared.compare_exchange_weak(cur, shared, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break true,
                Err(next) => cur = next,
            }
        };
        if held {
            self.taken = wanted;
        }
        held
    }
}

impl Drop for MemoryShare {
    fn drop(&mut self) {
        self.hold(0);
    }
}
