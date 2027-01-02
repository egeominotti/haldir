use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};

use crate::actor::canonical_net;
use crate::tarpit::{MazeTemplate, TarpitSinkMode};

use super::{BeaconConfig, ConfigError};
use super::surfaces_validate::{
    addrs_conflict, validate_blocklist_feed_token_env, validate_tls_pair,
    validate_unix_socket_path, validate_upstream_header_timeout,
};

/// Reads networks in the form in which addresses are compared with them, without IPv4-mapped ones.
fn canonical_nets<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<IpNet>, D::Error> {
    Ok(Vec::<IpNet>::deserialize(deserializer)?.into_iter().map(canonical_net).collect())
}

/// The headers in which a trusted proxy can name the visitor, in the order in which they are believed.
pub const CLIENT_IP_HEADERS: [&str; 3] = ["x-haldir-client-ip", "x-forwarded-for", "x-real-ip"];

/// HTTP/API/MCP and universal proxy check configuration (`[http]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub admin_listen_addr: String,
    pub check_listen_addr: Option<String>,
    pub check_unix_socket: Option<String>,
    pub peer_listen_addr: Option<String>,
    #[serde(deserialize_with = "canonical_nets")]
    pub peer_allowed_cidrs: Vec<IpNet>,
    pub peer_tls_cert_path: Option<String>,
    pub peer_tls_key_path: Option<String>,
    pub peer_tls_client_ca_path: Option<String>,
    pub peer_ml_dsa_verify_keys: Vec<String>,
    pub peer_revoked_node_ids: Vec<String>,
    pub peer_tls_revoked_serials: Vec<String>,
    pub upstream_url: Option<String>,
    pub preserve_host: bool,
    pub proxy_protocol_v2: bool,
    /// The only header in which a trusted proxy names the visitor. Unset, the first of [`CLIENT_IP_HEADERS`] counts.
    pub client_ip_header: Option<String>,
    pub inline_proxy_permits: usize,
    pub max_connections_per_ip: usize,
    pub tarpit_permits: usize,
    pub tarpit_max_body_bytes: usize,
    pub tarpit_idle_timeout_secs: u64,
    pub upstream_header_timeout_secs: u64,
    pub inject_web_canaries: bool,
    pub inject_json_canaries: bool,
    pub bait_path_prefix: Option<String>,
    pub exploit_traps: bool,
    pub wp_users_decoy: bool,
    pub maze_template: MazeTemplate,
    pub tarpit_sink: TarpitSinkMode,
    pub auto_camouflage: bool,
    pub camouflage_probe_url: Option<String>,
    pub allowed_origin: String,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    pub enable_http2: bool,
    pub enable_http3: bool,
    pub http3_listen_addr: Option<String>,
    pub enable_websocket: bool,
    pub blocklist_feed_token_env: Option<String>,
    #[serde(deserialize_with = "canonical_nets")]
    pub blocklist_feed_allowed_cidrs: Vec<IpNet>,
    pub beacon: BeaconConfig,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "0.0.0.0:8080".to_owned(),
            admin_listen_addr: "127.0.0.1:9090".to_owned(),
            check_listen_addr: None,
            check_unix_socket: None,
            peer_listen_addr: None,
            peer_allowed_cidrs: Vec::new(),
            peer_tls_cert_path: None,
            peer_tls_key_path: None,
            peer_tls_client_ca_path: None,
            peer_ml_dsa_verify_keys: Vec::new(),
            peer_revoked_node_ids: Vec::new(),
            peer_tls_revoked_serials: Vec::new(),
            upstream_url: None,
            preserve_host: false,
            proxy_protocol_v2: false,
            client_ip_header: None,
            inline_proxy_permits: 1024,
            max_connections_per_ip: 64,
            tarpit_permits: 256,
            tarpit_max_body_bytes: 32_768,
            tarpit_idle_timeout_secs: 30,
            upstream_header_timeout_secs: 15,
            inject_web_canaries: false,
            inject_json_canaries: false,
            bait_path_prefix: None,
            exploit_traps: false,
            wp_users_decoy: false,
            maze_template: MazeTemplate::Enterprise,
            tarpit_sink: TarpitSinkMode::Off,
            auto_camouflage: false,
            camouflage_probe_url: None,
            allowed_origin: "http://127.0.0.1:8080".to_owned(),
            tls_cert_path: None,
            tls_key_path: None,
            enable_http2: true,
            enable_http3: false,
            http3_listen_addr: None,
            enable_websocket: true,
            blocklist_feed_token_env: None,
            blocklist_feed_allowed_cidrs: Vec::new(),
            beacon: BeaconConfig::default(),
        }
    }
}

impl HttpConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if self.listen_addr.trim().is_empty() {
            return Err(ConfigError::InvalidValue { field: "http.listen_addr", reason: "must not be empty" });
        }
        if self.admin_listen_addr.trim().is_empty() {
            return Err(ConfigError::InvalidValue { field: "http.admin_listen_addr", reason: "must not be empty" });
        }
        if let Some(check_addr) = &self.check_listen_addr {
            let trimmed = check_addr.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "http.check_listen_addr",
                    reason: "must not be empty when set",
                });
            }
            if addrs_conflict(trimmed, &self.admin_listen_addr) {
                return Err(ConfigError::InvalidValue {
                    field: "http.check_listen_addr",
                    reason: "must differ from http.admin_listen_addr",
                });
            }
            if addrs_conflict(trimmed, &self.listen_addr) {
                return Err(ConfigError::InvalidValue {
                    field: "http.check_listen_addr",
                    reason: "must differ from http.listen_addr",
                });
            }
        }
        validate_unix_socket_path(self.check_unix_socket.as_deref())?;
        if let Some(peer_addr) = &self.peer_listen_addr {
            let trimmed = peer_addr.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "http.peer_listen_addr",
                    reason: "must not be empty when set",
                });
            }
            if addrs_conflict(trimmed, &self.admin_listen_addr)
                || addrs_conflict(trimmed, &self.listen_addr)
                || self
                    .check_listen_addr
                    .as_deref()
                    .is_some_and(|chk| addrs_conflict(trimmed, chk))
            {
                return Err(ConfigError::InvalidValue {
                    field: "http.peer_listen_addr",
                    reason: "must differ from listen_addr, admin_listen_addr, and check_listen_addr",
                });
            }
        }
        if let Some(url) = &self.upstream_url
            && url.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "http.upstream_url",
                reason: "must not be empty when set",
            });
        }
        if let Some(url) = &self.camouflage_probe_url
            && url.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "http.camouflage_probe_url",
                reason: "must not be empty when set",
            });
        }
        if self.client_ip_header.as_deref().is_some_and(|name| !CLIENT_IP_HEADERS.iter().any(|h| h.eq_ignore_ascii_case(name))) {
            return Err(ConfigError::InvalidValue {
                field: "http.client_ip_header",
                reason: "must be X-Haldir-Client-IP, X-Forwarded-For or X-Real-IP",
            });
        }
        if self.inline_proxy_permits == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.inline_proxy_permits",
                reason: "must be > 0",
            });
        }
        if self.max_connections_per_ip == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.max_connections_per_ip",
                reason: "must be > 0",
            });
        }
        if self.tarpit_permits == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.tarpit_permits",
                reason: "must be > 0",
            });
        }
        if self.tarpit_max_body_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.tarpit_max_body_bytes",
                reason: "must be > 0",
            });
        }
        if self.tarpit_idle_timeout_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.tarpit_idle_timeout_secs",
                reason: "must be > 0",
            });
        }
        validate_upstream_header_timeout(self.upstream_header_timeout_secs)?;
        if let Some(prefix) = &self.bait_path_prefix {
            let trimmed = prefix.trim();
            if trimmed.is_empty()
                || trimmed == "/"
                || trimmed.len() > 64
                || !trimmed.starts_with('/')
                || trimmed.contains("..")
                || trimmed.bytes().any(|b| {
                    b.is_ascii_control()
                        || b.is_ascii_whitespace()
                        || matches!(b, b'\\' | b'?' | b'#' | b'<' | b'>' | b'"' | b'\'')
                })
            {
                return Err(ConfigError::InvalidValue {
                    field: "http.bait_path_prefix",
                    reason: "must start with `/`, be 2..=64 safe path chars, and contain no `..` or query/whitespace",
                });
            }
        }
        validate_tls_pair(
            self.tls_cert_path.as_deref(),
            self.tls_key_path.as_deref(),
            "http.tls_cert_path",
            "http.tls_key_path",
        )?;
        validate_tls_pair(
            self.peer_tls_cert_path.as_deref(),
            self.peer_tls_key_path.as_deref(),
            "http.peer_tls_cert_path",
            "http.peer_tls_key_path",
        )?;
        if let Some(ca) = &self.peer_tls_client_ca_path {
            if ca.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "http.peer_tls_client_ca_path",
                    reason: "must not be empty when set",
                });
            }
            if self.peer_tls_cert_path.is_none() || self.peer_tls_key_path.is_none() {
                return Err(ConfigError::InvalidValue {
                    field: "http.peer_tls_client_ca_path",
                    reason: "requires both http.peer_tls_cert_path and http.peer_tls_key_path",
                });
            }
        }
        if self.peer_ml_dsa_verify_keys.iter().any(|p| p.trim().is_empty()) {
            return Err(ConfigError::InvalidValue {
                field: "http.peer_ml_dsa_verify_keys",
                reason: "must not contain blank public key paths",
            });
        }
        if self.peer_revoked_node_ids.iter().any(|id| id.trim().is_empty()) {
            return Err(ConfigError::InvalidValue { field: "http.peer_revoked_node_ids", reason: "must not contain blank node IDs" });
        }
        if self.peer_tls_revoked_serials.iter().any(|s| crate::classifier::normalize_cert_serial_hex(s).is_none()) {
            return Err(ConfigError::InvalidValue { field: "http.peer_tls_revoked_serials", reason: "must contain valid hex certificate serials" });
        }
        if let Some(h3_addr) = &self.http3_listen_addr
            && h3_addr.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "http.http3_listen_addr",
                reason: "must not be empty when set",
            });
        }
        if self.enable_http3 && (self.tls_cert_path.is_none() || self.tls_key_path.is_none()) {
            return Err(ConfigError::InvalidValue {
                field: "http.enable_http3",
                reason: "requires both http.tls_cert_path and http.tls_key_path",
            });
        }
        validate_blocklist_feed_token_env(self.blocklist_feed_token_env.as_deref())?;
        self.beacon.validate()?;
        Ok(())
    }
}
