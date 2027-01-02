//! Pure Sans-IO configuration and host routing rules for Haldir's multi-host reverse proxy
//! (`[http.proxy]`, `[[http.proxy.routes]]`, and `[http.proxy.acme]`).

use serde::{Deserialize, Serialize};

use super::ConfigError;

pub const MAX_PROXY_ROUTES: usize = 256;
pub const MAX_UPSTREAMS_PER_ROUTE: usize = 32;
pub const DEFAULT_ACME_DIRECTORY_URL: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const DEFAULT_ACME_STORAGE_DIR: &str = "data/acme";

/// One virtual-host routing rule inside `[[http.proxy.routes]]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyRouteConfig {
    /// Exact hostname (`shop.example.com`), single-label wildcard (`*.example.com`), or catch-all (`*`).
    pub host: String,
    /// One or more `http://` or `https://` backend URLs balanced via health-aware round-robin.
    pub upstreams: Vec<String>,
    /// Optional active HTTP GET health-check path (e.g. `"/healthz"`).
    pub health_path: Option<String>,
    /// Optional per-route override for `http.preserve_host`.
    pub preserve_host: Option<bool>,
    /// Optional per-route SNI PEM certificate chain path.
    pub tls_cert_path: Option<String>,
    /// Optional per-route SNI PEM private key path (`0600`).
    pub tls_key_path: Option<String>,
}

/// Opt-in automatic ACME v2 (Let's Encrypt / ZeroSSL / Pebble) HTTP-01 TLS configuration (`[http.proxy.acme]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AcmeConfig {
    pub enabled: bool,
    pub directory_url: String,
    pub contact_email: Option<String>,
    pub domains: Vec<String>,
    pub storage_dir: String,
    /// Optional dedicated HTTP-01 challenge listener (e.g. `"0.0.0.0:80"`).
    pub http01_listen_addr: Option<String>,
    pub renew_before_days: u32,
    /// Optional custom root CA PEM for private ACME servers or local testing.
    pub ca_cert_path: Option<String>,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            directory_url: DEFAULT_ACME_DIRECTORY_URL.to_owned(),
            contact_email: None,
            domains: Vec::new(),
            storage_dir: DEFAULT_ACME_STORAGE_DIR.to_owned(),
            http01_listen_addr: None,
            renew_before_days: 30,
            ca_cert_path: None,
        }
    }
}

/// Multi-host reverse proxy, upstream health-checking, compression, and ACME TLS settings (`[http.proxy]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    pub routes: Vec<ProxyRouteConfig>,
    pub compress_responses: bool,
    pub health_interval_secs: u64,
    pub unhealthy_threshold: u32,
    pub acme: AcmeConfig,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            routes: Vec::new(),
            compress_responses: false,
            health_interval_secs: 15,
            unhealthy_threshold: 3,
            acme: AcmeConfig::default(),
        }
    }
}

impl ProxyConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if self.routes.len() > MAX_PROXY_ROUTES {
            return Err(ConfigError::InvalidValue {
                field: "http.proxy.routes",
                reason: "must not exceed 256 routes",
            });
        }
        if !(2..=300).contains(&self.health_interval_secs) {
            return Err(ConfigError::InvalidValue {
                field: "http.proxy.health_interval_secs",
                reason: "must be in 2..=300 seconds",
            });
        }
        if !(1..=20).contains(&self.unhealthy_threshold) {
            return Err(ConfigError::InvalidValue {
                field: "http.proxy.unhealthy_threshold",
                reason: "must be in 1..=20",
            });
        }
        for route in &self.routes {
            validate_route(route)?;
        }
        self.acme.validate()?;
        Ok(())
    }
}

impl AcmeConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        let dir = self.directory_url.trim();
        if !(dir.starts_with("https://") || dir.starts_with("http://")) {
            return Err(ConfigError::InvalidValue {
                field: "http.proxy.acme.directory_url",
                reason: "must start with https:// or http://",
            });
        }
        if self.domains.is_empty() || self.domains.len() > 64 {
            return Err(ConfigError::InvalidValue {
                field: "http.proxy.acme.domains",
                reason: "must contain 1..=64 domains when acme.enabled = true",
            });
        }
        for d in &self.domains {
            if !is_valid_acme_domain(d) {
                return Err(ConfigError::InvalidValue {
                    field: "http.proxy.acme.domains",
                    reason: "must contain valid non-wildcard ASCII DNS hostnames",
                });
            }
        }
        if self.storage_dir.trim().is_empty() || self.storage_dir.contains("..") {
            return Err(ConfigError::InvalidValue {
                field: "http.proxy.acme.storage_dir",
                reason: "must be a non-empty path without `..`",
            });
        }
        if !(1..=60).contains(&self.renew_before_days) {
            return Err(ConfigError::InvalidValue {
                field: "http.proxy.acme.renew_before_days",
                reason: "must be in 1..=60 days",
            });
        }
        Ok(())
    }
}

fn validate_route(route: &ProxyRouteConfig) -> Result<(), ConfigError> {
    let host = route.host.trim();
    if !is_valid_route_host(host) {
        return Err(ConfigError::InvalidValue {
            field: "http.proxy.routes.host",
            reason: "must be a valid hostname, `*.domain`, or `*`",
        });
    }
    if route.upstreams.is_empty() || route.upstreams.len() > MAX_UPSTREAMS_PER_ROUTE {
        return Err(ConfigError::InvalidValue {
            field: "http.proxy.routes.upstreams",
            reason: "must contain 1..=32 backend URLs",
        });
    }
    for u in &route.upstreams {
        let trimmed = u.trim();
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('@')
        {
            return Err(ConfigError::InvalidValue {
                field: "http.proxy.routes.upstreams",
                reason: "each upstream must be a clean http:// or https:// URL without query/fragment/userinfo",
            });
        }
    }
    if let Some(hp) = route.health_path.as_deref()
        && (!hp.starts_with('/') || hp.len() > 128 || hp.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()))
    {
        return Err(ConfigError::InvalidValue {
            field: "http.proxy.routes.health_path",
            reason: "must start with `/` and be <= 128 safe chars",
        });
    }
    if route.tls_cert_path.is_some() != route.tls_key_path.is_some() {
        return Err(ConfigError::InvalidValue {
            field: "http.proxy.routes.tls_cert_path",
            reason: "tls_cert_path and tls_key_path must be set together",
        });
    }
    Ok(())
}

/// Normalizes an HTTP `Host` header or TLS SNI hostname (lowercase, port stripped, trailing dot stripped).
pub fn normalize_vhost(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let without_port = if trimmed.starts_with('[') {
        trimmed.split(']').next().map_or(trimmed.as_str(), |s| &s[1..])
    } else {
        trimmed.split(':').next().unwrap_or(trimmed.as_str())
    };
    without_port.trim_end_matches('.').to_owned()
}

/// Pure Sans-IO virtual-host route matcher: exact host > single-label wildcard (`*.domain`) > `*`.
pub fn match_proxy_route_index(routes: &[ProxyRouteConfig], raw_host: Option<&str>) -> Option<usize> {
    let host = raw_host.map(normalize_vhost).unwrap_or_default();
    let mut wildcard_match: Option<usize> = None;
    let mut fallback_match: Option<usize> = None;

    for (idx, route) in routes.iter().enumerate() {
        let pattern = route.host.trim().to_ascii_lowercase();
        if pattern == "*" {
            if fallback_match.is_none() {
                fallback_match = Some(idx);
            }
            continue;
        }
        if !host.is_empty() && pattern == host {
            return Some(idx);
        }
        if wildcard_match.is_none()
            && let Some(suffix) = pattern.strip_prefix("*.")
            && let Some(prefix) = host.strip_suffix(suffix)
            && let Some(label) = prefix.strip_suffix('.')
            && !label.is_empty()
            && !label.contains('.')
        {
            wildcard_match = Some(idx);
        }
    }
    wildcard_match.or(fallback_match)
}

fn is_valid_route_host(host: &str) -> bool {
    if host == "*" {
        return true;
    }
    if let Some(rest) = host.strip_prefix("*.") {
        return is_valid_acme_domain(rest) && rest.contains('.');
    }
    is_valid_acme_domain(host)
}

fn is_valid_acme_domain(raw: &str) -> bool {
    let d = raw.trim().trim_end_matches('.');
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
