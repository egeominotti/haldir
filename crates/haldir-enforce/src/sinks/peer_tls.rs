use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::is_private_or_mesh_peer_ip;
use reqwest::redirect::Policy;
use rustls::crypto::aws_lc_rs;
use rustls::version::TLS13;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::EnforceError;

const MAX_PEER_PEM_BYTES: u64 = 1024 * 1024;

/// Optional outbound PQ-TLS 1.3 mesh CA pinning and mutual-TLS (mTLS) client credentials
/// for [`PeerSyncEnforcer`](crate::PeerSyncEnforcer).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerTlsClientConfig {
    /// Custom Mesh CA PEM path (when set, pins peer verification exclusively to this CA).
    pub ca_cert_path: Option<String>,
    /// Client certificate chain PEM path for mutual TLS (mTLS) authentication.
    pub client_cert_path: Option<String>,
    /// Client private key PEM path paired with `client_cert_path`.
    pub client_key_path: Option<String>,
}

/// Rejects plaintext `http://` peer URLs targeting publicly routable IPs or public DNS hosts.
///
/// Plain `http://` is permitted ONLY for `localhost` or private/mesh IP networks
/// (loopback, RFC 1918, RFC 6598 CGNAT/Tailscale `100.64.0.0/10`, link-local, IPv6 ULA).
/// Public IPs and public hostnames MUST use `https://` (PQ-TLS 1.3 / mTLS).
pub(crate) fn validate_peer_url_transport(parsed: &reqwest::Url) -> Result<(), EnforceError> {
    if parsed.scheme().eq_ignore_ascii_case("https") {
        return Ok(());
    }
    let host_str = parsed.host_str().unwrap_or("").trim();
    if host_str.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    let bare = host_str.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>()
        && is_private_or_mesh_peer_ip(ip)
    {
        return Ok(());
    }
    Err(EnforceError::InvalidConfig(format!(
        "plain http:// peer_url `{host_str}` is forbidden for non-private hosts; configure https:// with PQ-TLS 1.3 (peer_tls_cert_path / peer_ca_cert_path)"
    )))
}

/// Builds a TLS 1.3-only `reqwest::Client` backed by `aws-lc-rs` (hybrid PQ `X25519MLKEM768`
/// preferred first), supporting private Mesh CA pinning and mandatory mutual TLS (mTLS).
pub(crate) fn build_peer_http_client(
    timeout: Duration,
    tls_cfg: &PeerTlsClientConfig,
) -> Result<reqwest::Client, EnforceError> {
    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = tls_cfg.ca_cert_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let ca_certs = read_pem_certs(ca_path, "peer CA certificate")?;
        let (added, _) = roots.add_parsable_certificates(ca_certs);
        if added == 0 {
            return Err(EnforceError::InvalidConfig(format!(
                "no valid CA certificates found in `{ca_path}`"
            )));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let provider = Arc::new(aws_lc_rs::default_provider());
    let base = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|err| EnforceError::InvalidConfig(format!("failed to enable TLS 1.3: {err}")))?
        .with_root_certificates(roots);

    let mut client_cfg = match (
        tls_cfg.client_cert_path.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        tls_cfg.client_key_path.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(cert_path), Some(key_path)) => {
            let certs = read_pem_certs(cert_path, "peer client certificate")?;
            let key = read_pem_private_key(key_path, "peer client private key")?;
            base.with_client_auth_cert(certs, key).map_err(|err| {
                EnforceError::InvalidConfig(format!("invalid peer mTLS client credentials: {err}"))
            })?
        }
        (None, None) => base.with_no_client_auth(),
        _ => {
            return Err(EnforceError::InvalidConfig(
                "enforce.peer_client_cert_path and enforce.peer_client_key_path must be set together"
                    .to_owned(),
            ));
        }
    };
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    reqwest::Client::builder()
        .redirect(Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .tls_backend_preconfigured(client_cfg)
        .build()
        .map_err(|err| {
            EnforceError::InvalidConfig(format!("failed to build peer_sync PQ-TLS HTTP client: {err}"))
        })
}

fn read_pem_certs(path: &str, label: &str) -> Result<Vec<CertificateDer<'static>>, EnforceError> {
    let bytes = read_bounded_pem(path, label)?;
    let mut certs = Vec::new();
    for entry in CertificateDer::pem_slice_iter(&bytes) {
        let cert = entry.map_err(|err| {
            EnforceError::InvalidConfig(format!("invalid PEM in {label} `{path}`: {err}"))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(EnforceError::InvalidConfig(format!(
            "no PEM certificates found in {label} `{path}`"
        )));
    }
    Ok(certs)
}

fn read_pem_private_key(path: &str, label: &str) -> Result<PrivateKeyDer<'static>, EnforceError> {
    let bytes = read_bounded_pem(path, label)?;
    PrivateKeyDer::from_pem_slice(&bytes).map_err(|_| {
        EnforceError::InvalidConfig(format!("invalid or unsupported PEM in {label} `{path}`"))
    })
}

fn read_bounded_pem(path: &str, label: &str) -> Result<Vec<u8>, EnforceError> {
    let file = File::open(path).map_err(|err| {
        EnforceError::InvalidConfig(format!("failed to open {label} `{path}`: {err}"))
    })?;
    let mut buf = Vec::new();
    let read = file
        .take(MAX_PEER_PEM_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            EnforceError::InvalidConfig(format!("failed to read {label} `{path}`: {err}"))
        })?;
    if (read as u64) > MAX_PEER_PEM_BYTES {
        return Err(EnforceError::InvalidConfig(format!(
            "{label} `{path}` exceeds {MAX_PEER_PEM_BYTES} bytes"
        )));
    }
    Ok(buf)
}
