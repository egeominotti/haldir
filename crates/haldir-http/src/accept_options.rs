//! What the listeners differ in.

use std::time::Duration;

use crate::buffers::Windows;

#[derive(Debug, Clone, Copy)]
pub(crate) struct AcceptOptions {
    pub(crate) proxy_v2_enabled: bool,
    pub(crate) proxy_v2_timeout: Duration,
    pub(crate) tls_handshake_timeout: Duration,
    pub(crate) header_read_timeout: Duration,
    /// So many always fit into the memory, and so many while there is enough of it.
    pub(crate) few_connections: usize,
    pub(crate) max_connections: usize,
    pub(crate) max_connections_per_ip: Option<usize>,
    pub(crate) enable_http2: bool,
    pub(crate) idle_timeout: Duration,
    pub(crate) enforce_peer_allowlist: bool,
    pub(crate) unread_timeout: Option<Duration>,
    pub(crate) windows: Windows,
    /// One of them.
    pub(crate) protocol_window: u32,
}
