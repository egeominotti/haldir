use std::fs::File;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::QuicServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::server::WebPkiClientVerifier;
use rustls::version::TLS13;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;

use crate::buffers::{LEAST_WINDOW, STREAM_WINDOW};
use crate::peer_tls_verify::RevokingClientCertVerifier;
use crate::state::HttpError;

const MAX_TLS_PEM_BYTES: u64 = 1024 * 1024;
/// No less is recommended, and browsers ask for no more at once.
const QUIC_MAX_CONCURRENT_BIDI_STREAMS: u32 = 100;
const QUIC_IDLE_TIMEOUT_SECS: u64 = 30;
/// Before a connection is accepted, `quinn` keeps what arrives for it, uncounted: by default 10 MiB, 100 MiB for all, and 65,536
/// connections. No client may send more than ten packets before it hears something, and lost ones it sends again.
const QUIC_NOT_ACCEPTED: u64 = 16 * 1024;
/// The first message of a browser takes two packets, so this is the second one of more visitors than the next number.
const QUIC_NOT_ACCEPTED_ALL: u64 = 2 * 1024 * 1024;
/// So many visitors may come at the same moment. Whoever finds no room tries again after a second.
const QUIC_NOT_ACCEPTED_CONNECTIONS: usize = 1024;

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
    // HTTP/3 needs three. What comes on one waits, with its packets, until somebody looks at it.
    transport.max_concurrent_uni_streams(8_u32.into());
    // For the many: `handle_quic_connection` gives more to the first few, and to those whose line can
    // take it. The defaults are 10 MiB to send and, over all streams, 125 MiB to receive.
    transport.receive_window(LEAST_WINDOW.into()).stream_receive_window(STREAM_WINDOW.into()).send_window(LEAST_WINDOW.into());
    // Nobody here reads any, and those of each connection may take more than 1 MiB.
    transport.datagram_receive_buffer_size(None);
    if let Ok(idle) = Duration::from_secs(QUIC_IDLE_TIMEOUT_SECS).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    server_cfg.transport_config(Arc::new(transport));
    server_cfg.incoming_buffer_size(QUIC_NOT_ACCEPTED).incoming_buffer_size_total(QUIC_NOT_ACCEPTED_ALL).max_incoming(QUIC_NOT_ACCEPTED_CONNECTIONS);
    Ok(server_cfg)
}

/// Loads a PEM certificate chain and private key and constructs a TLS 1.3-only
/// [`TlsAcceptor`] for the isolated peer-federation listener (`aws-lc-rs`, hybrid PQ
/// `X25519MLKEM768`, ALPN `http/1.1`). When `client_ca_path` is set, enforces strict
/// mutual TLS (mTLS) client certificate verification against the Mesh CA.
pub(crate) fn load_peer_tls_acceptor(
    cert_path: &str,
    key_path: &str,
    client_ca_path: Option<&str>,
    revoked_serials: &[String],
) -> Result<TlsAcceptor, HttpError> {
    let server_cfg = build_rustls_server_config_with_client_ca(
        cert_path,
        key_path,
        client_ca_path,
        revoked_serials,
        vec![b"http/1.1".to_vec()],
    )?;
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Whether the listeners could start with these two files: readable, valid, and the key belongs to the certificate.
pub fn check_certificate_and_key(cert_path: &str, key_path: &str) -> Result<(), HttpError> {
    build_rustls_server_config(cert_path, key_path, Vec::new()).map(drop)
}

fn build_rustls_server_config(
    cert_path: &str,
    key_path: &str,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig, HttpError> {
    let mut server_cfg = build_rustls_server_config_with_client_ca(cert_path, key_path, None, &[], alpn_protocols)?;
    // A visitor who comes back spares the signature, the most expensive part of a new connection. By
    // default the server remembers the last 256 sessions, two for each connection, so on a site with
    // more visitors than that hardly any could. Tickets keep the session with the client instead.
    server_cfg.ticketer = aws_lc_rs::Ticketer::new()
        .map_err(|err| HttpError::TlsConfig(format!("no key for session tickets: {err}")))?;
    Ok(server_cfg)
}

fn build_rustls_server_config_with_client_ca(
    cert_path: &str,
    key_path: &str,
    client_ca_path: Option<&str>,
    revoked_serials: &[String],
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig, HttpError> {
    let certs = read_pem_certs(cert_path, "certificate")?;
    let key_bytes = read_bounded_pem(key_path, "private key")?;
    let private_key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|_| {
        HttpError::TlsConfig(format!("invalid or unsupported PEM private key in `{key_path}`"))
    })?;

    // `aws_lc_rs::default_provider()` places hybrid PQ `X25519MLKEM768` first in `kx_groups`.
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|err| HttpError::TlsConfig(format!("failed to enable TLS 1.3: {err}")))?;

    let mut server_cfg = match client_ca_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ca_path) => {
            let ca_certs = read_pem_certs(ca_path, "client CA certificate")?;
            let mut roots = RootCertStore::empty();
            let (added, _) = roots.add_parsable_certificates(ca_certs);
            if added == 0 {
                return Err(HttpError::TlsConfig(format!(
                    "no valid client CA certificates found in `{ca_path}`"
                )));
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|err| {
                    HttpError::TlsConfig(format!("failed to build mTLS client verifier: {err}"))
                })?;
            let final_verifier: Arc<dyn rustls::server::danger::ClientCertVerifier> =
                if revoked_serials.is_empty() {
                    verifier
                } else {
                    Arc::new(RevokingClientCertVerifier::new(verifier, revoked_serials))
                };
            builder.with_client_cert_verifier(final_verifier)
        }
        None => builder.with_no_client_auth(),
    }
    .with_single_cert(certs, private_key)
    .map_err(|err| {
        HttpError::TlsConfig(format!("TLS certificate/key configuration rejected: {err}"))
    })?;
    server_cfg.alpn_protocols = alpn_protocols;
    Ok(server_cfg)
}

fn read_pem_certs(path: &str, label: &str) -> Result<Vec<CertificateDer<'static>>, HttpError> {
    let cert_bytes = read_bounded_pem(path, label)?;
    let mut certs = Vec::new();
    for entry in CertificateDer::pem_slice_iter(&cert_bytes) {
        let cert = entry.map_err(|err| {
            HttpError::TlsConfig(format!("invalid PEM {label} in `{path}`: {err}"))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(HttpError::TlsConfig(format!(
            "no PEM certificates found in `{path}`"
        )));
    }
    Ok(certs)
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
