use std::fs::File;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::QuicServerConfig;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::version::TLS13;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;

use crate::state::HttpError;

const MAX_TLS_PEM_BYTES: u64 = 1024 * 1024;
const QUIC_MAX_CONCURRENT_BIDI_STREAMS: u32 = 128;
const QUIC_IDLE_TIMEOUT_SECS: u64 = 30;

/// Loads a PEM certificate chain and private key and constructs a TLS 1.3-only
/// [`TlsAcceptor`] backed by `aws-lc-rs` (with hybrid post-quantum `X25519MLKEM768`
/// preferred by default) advertising `h2` + `http/1.1` (when `enable_http2`) or `http/1.1`.
pub(crate) fn load_tls_acceptor(
    cert_path: &str,
    key_path: &str,
    enable_http2: bool,
) -> Result<TlsAcceptor, HttpError> {
    let alpn = if enable_http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let server_cfg = build_rustls_server_config(cert_path, key_path, alpn)?;
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Loads a PEM certificate chain and private key and constructs a QUIC/HTTP/3
/// [`quinn::ServerConfig`] backed by `aws-lc-rs` TLS 1.3 (`X25519MLKEM768`, ALPN `h3`).
pub(crate) fn load_quic_server_config(
    cert_path: &str,
    key_path: &str,
) -> Result<quinn::ServerConfig, HttpError> {
    let mut rustls_cfg = build_rustls_server_config(cert_path, key_path, vec![b"h3".to_vec()])?;
    rustls_cfg.max_early_data_size = 0;
    let quic_crypto = QuicServerConfig::try_from(Arc::new(rustls_cfg)).map_err(|err| {
        HttpError::TlsConfig(format!("failed to construct QUIC PQ-TLS config: {err}"))
    })?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(QUIC_MAX_CONCURRENT_BIDI_STREAMS.into());
    if let Ok(idle) = Duration::from_secs(QUIC_IDLE_TIMEOUT_SECS).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    server_cfg.transport_config(Arc::new(transport));
    Ok(server_cfg)
}

fn build_rustls_server_config(
    cert_path: &str,
    key_path: &str,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig, HttpError> {
    let cert_bytes = read_bounded_pem(cert_path, "certificate")?;
    let mut certs = Vec::new();
    for entry in CertificateDer::pem_slice_iter(&cert_bytes) {
        let cert = entry.map_err(|err| {
            HttpError::TlsConfig(format!("invalid PEM certificate in `{cert_path}`: {err}"))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(HttpError::TlsConfig(format!(
            "no PEM certificates found in `{cert_path}`"
        )));
    }

    let key_bytes = read_bounded_pem(key_path, "private key")?;
    let private_key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|_| {
        HttpError::TlsConfig(format!("invalid or unsupported PEM private key in `{key_path}`"))
    })?;

    // `aws_lc_rs::default_provider()` places hybrid PQ `X25519MLKEM768` first in `kx_groups`.
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|err| HttpError::TlsConfig(format!("failed to enable TLS 1.3: {err}")))?
        .with_no_client_auth()
        .with_single_cert(certs, private_key)
        .map_err(|err| {
            HttpError::TlsConfig(format!("TLS certificate/key configuration rejected: {err}"))
        })?;
    server_cfg.alpn_protocols = alpn_protocols;
    Ok(server_cfg)
}

fn read_bounded_pem(path: &str, label: &str) -> Result<Vec<u8>, HttpError> {
    let file = File::open(path).map_err(|err| {
        HttpError::TlsConfig(format!("failed to open TLS {label} file `{path}`: {err}"))
    })?;
    let mut buf = Vec::new();
    let read = file
        .take(MAX_TLS_PEM_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            HttpError::TlsConfig(format!("failed to read TLS {label} file `{path}`: {err}"))
        })?;
    if (read as u64) > MAX_TLS_PEM_BYTES {
        return Err(HttpError::TlsConfig(format!(
            "TLS {label} file `{path}` exceeds {MAX_TLS_PEM_BYTES} bytes"
        )));
    }
    Ok(buf)
}
