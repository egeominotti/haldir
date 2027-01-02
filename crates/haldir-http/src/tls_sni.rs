//! Dynamic multi-host SNI certificate store backed by `ArcSwap` + `aws-lc-rs` TLS 1.3 (`X25519MLKEM768`).

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::sync::Arc;

use arc_swap::ArcSwap;
use haldir_core::{HaldirConfig, normalize_vhost};
use rustls::crypto::aws_lc_rs;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;

use crate::state::HttpError;

const MAX_SNI_PEM_BYTES: u64 = 1024 * 1024;

#[derive(Default, Clone)]
struct SniCertSnapshot {
    default_cert: Option<Arc<CertifiedKey>>,
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcards: Vec<(String, Arc<CertifiedKey>)>,
}

/// Lock-free dynamic SNI certificate resolver supporting global default certs, per-route
/// virtual-host certs, and live zero-downtime ACME certificate insertion/renewal.
#[derive(Debug)]
pub(crate) struct SniCertStore {
    inner: ArcSwap<SniCertSnapshot>,
}

impl Default for SniCertStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SniCertStore {
    pub(crate) fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(SniCertSnapshot::default()),
        }
    }

    /// Loads default (`http.tls_*`) and per-route (`http.proxy.routes[].tls_*`) PEM certs.
    pub(crate) fn load_from_policy(&self, cfg: &HaldirConfig) -> Result<bool, HttpError> {
        let mut snap = SniCertSnapshot::default();
        if let (Some(cert), Some(key)) = (
            cfg.http.tls_cert_path.as_deref(),
            cfg.http.tls_key_path.as_deref(),
        ) {
            snap.default_cert = Some(load_certified_key_from_files(cert.trim(), key.trim())?);
        }
        for route in &cfg.http.proxy.routes {
            if let (Some(cert), Some(key)) = (
                route.tls_cert_path.as_deref(),
                route.tls_key_path.as_deref(),
            ) {
                let ck = load_certified_key_from_files(cert.trim(), key.trim())?;
                insert_host_cert(&mut snap, &route.host, ck);
            }
        }
        let has_any = snap.default_cert.is_some()
            || !snap.exact.is_empty()
            || !snap.wildcards.is_empty()
            || cfg.http.proxy.acme.enabled;
        self.inner.store(Arc::new(snap));
        Ok(has_any)
    }

    /// Atomically inserts or updates a certificate for `host` (used by live ACME issuance/renewal).
    pub(crate) fn upsert_domain_cert(&self, host: &str, cert: Arc<CertifiedKey>) {
        let current = self.inner.load();
        let mut next = (**current).clone();
        insert_host_cert(&mut next, host, Arc::clone(&cert));
        if next.default_cert.is_none() {
            next.default_cert = Some(cert);
        }
        self.inner.store(Arc::new(next));
    }

    /// Builds a TLS 1.3 `TlsAcceptor` (`aws-lc-rs`, hybrid PQ `X25519MLKEM768`) backed by this dynamic store.
    pub(crate) fn build_tls_acceptor(
        self: &Arc<Self>,
        enable_http2: bool,
    ) -> Result<TlsAcceptor, HttpError> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|err| HttpError::TlsConfig(format!("failed to enable TLS 1.3: {err}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        server_cfg.alpn_protocols = if enable_http2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        server_cfg.ticketer = aws_lc_rs::Ticketer::new()
            .map_err(|err| HttpError::TlsConfig(format!("no key for session tickets: {err}")))?;
        Ok(TlsAcceptor::from(Arc::new(server_cfg)))
    }
}

impl std::fmt::Debug for SniCertSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniCertSnapshot")
            .field("has_default", &self.default_cert.is_some())
            .field("exact_count", &self.exact.len())
            .field("wildcard_count", &self.wildcards.len())
            .finish()
    }
}

impl ResolvesServerCert for SniCertStore {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let snap = self.inner.load();
        if let Some(sni) = client_hello.server_name() {
            let host = normalize_vhost(sni);
            if let Some(cert) = snap.exact.get(&host) {
                return Some(Arc::clone(cert));
            }
            for (suffix, cert) in &snap.wildcards {
                if let Some(prefix) = host.strip_suffix(suffix.as_str())
                    && let Some(label) = prefix.strip_suffix('.')
                    && !label.is_empty()
                    && !label.contains('.')
                {
                    return Some(Arc::clone(cert));
                }
            }
        }
        snap.default_cert
            .clone()
            .or_else(|| snap.exact.values().next().cloned())
    }
}

/// Parses PEM certificate chain + PEM private key bytes into a rustls `aws-lc-rs` [`CertifiedKey`].
pub(crate) fn load_certified_key_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
    label: &str,
) -> Result<Arc<CertifiedKey>, HttpError> {
    let mut certs = Vec::new();
    for entry in CertificateDer::pem_slice_iter(cert_pem) {
        let cert = entry
            .map_err(|err| HttpError::TlsConfig(format!("invalid PEM cert `{label}`: {err}")))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(HttpError::TlsConfig(format!("no PEM certs found in `{label}`")));
    }
    let key_der = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| HttpError::TlsConfig(format!("invalid PEM private key `{label}`")))?;
    let signing_key = aws_lc_rs::sign::any_supported_type(&key_der)
        .map_err(|err| HttpError::TlsConfig(format!("unsupported private key `{label}`: {err}")))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

pub(crate) fn load_certified_key_from_files(
    cert_path: &str,
    key_path: &str,
) -> Result<Arc<CertifiedKey>, HttpError> {
    let cert_bytes = read_bounded(cert_path)?;
    let key_bytes = read_bounded(key_path)?;
    load_certified_key_from_pem(&cert_bytes, &key_bytes, cert_path)
}

fn insert_host_cert(snap: &mut SniCertSnapshot, host: &str, cert: Arc<CertifiedKey>) {
    let norm = host.trim().to_ascii_lowercase();
    if norm == "*" {
        snap.default_cert = Some(cert);
    } else if let Some(suffix) = norm.strip_prefix("*.") {
        if let Some(slot) = snap.wildcards.iter_mut().find(|(s, _)| s == suffix) {
            slot.1 = cert;
        } else {
            snap.wildcards.push((suffix.to_owned(), cert));
        }
    } else if !norm.is_empty() {
        snap.exact.insert(normalize_vhost(&norm), cert);
    }
}

fn read_bounded(path: &str) -> Result<Vec<u8>, HttpError> {
    let file = File::open(path)
        .map_err(|err| HttpError::TlsConfig(format!("failed to open TLS file `{path}`: {err}")))?;
    let mut buf = Vec::new();
    let n = file
        .take(MAX_SNI_PEM_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| HttpError::TlsConfig(format!("failed to read TLS file `{path}`: {err}")))?;
    if (n as u64) > MAX_SNI_PEM_BYTES {
        return Err(HttpError::TlsConfig(format!(
            "TLS file `{path}` exceeds {MAX_SNI_PEM_BYTES} bytes"
        )));
    }
    Ok(buf)
}
