use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Extension, Request, State};
use axum::http::header::CONNECTION;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use haldir_core::{HttpConfig, is_peer_cert_serial_revoked};
use rustls_pki_types::CertificateDer;

use crate::admin_guard::reject_cross_origin;
use crate::peer_tls_verify::parse_x509_serial_and_not_after_unix;
use crate::state::{HttpState, PeerInfo};

/// Serial of the client certificate a peer connection was opened with, `None` if unreadable.
#[derive(Debug, Clone)]
struct PeerCertSerial(Option<Arc<str>>);

/// Gives every request of one TLS connection the serial of its client certificate, if it sent one.
pub(crate) fn with_client_cert(router: Router, chain: Option<&[CertificateDer<'_>]>) -> Router {
    let Some(leaf) = chain.and_then(|certs| certs.first()) else {
        return router;
    };
    let serial = parse_x509_serial_and_not_after_unix(leaf).map(|(serial, _)| Arc::from(serial));
    router.layer(Extension(PeerCertSerial(serial)))
}

/// Returns `true` iff `http.peer_allowed_cidrs` admits `ip`. An empty list admits every address.
pub(crate) fn is_peer_address_allowed(http: &HttpConfig, ip: IpAddr) -> bool {
    http.peer_allowed_cidrs.is_empty() || http.peer_allowed_cidrs.iter().any(|net| net.contains(&ip))
}

/// Peer listener middleware. Blocks cross-origin browser requests, and checks again on every
/// request what was checked when the connection opened, so that a revoked certificate or a removed
/// address also ends connections that are already open.
///
/// Unlike the control plane it accepts any `Host`: peers may be configured by DNS name, and a
/// rebound browser request has no valid signature.
pub(crate) async fn peer_security_guard(State(state): State<HttpState>, req: Request, next: Next) -> Response {
    if let Err(resp) = reject_cross_origin(req.headers()) {
        return resp;
    }
    let peer = req.extensions().get::<PeerInfo>().map(|info| info.tcp_peer);
    let serial = req.extensions().get::<PeerCertSerial>();
    if is_shut_out(&state.policy().http, peer, serial) {
        metrics::counter!("haldir_peer_sync_revoked_rejected_total", "layer" => "connection").increment(1);
        let mut resp = (StatusCode::FORBIDDEN, "peer is revoked").into_response();
        resp.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
        return resp;
    }
    next.run(req).await
}

fn is_shut_out(http: &HttpConfig, peer: Option<IpAddr>, serial: Option<&PeerCertSerial>) -> bool {
    let missing_required_cert = http.peer_tls_client_ca_path.is_some() && serial.is_none();
    let revoked = &http.peer_tls_revoked_serials;
    let cert_revoked = !revoked.is_empty()
        && serial.is_some_and(|PeerCertSerial(serial)| {
            // As in the handshake, an unreadable serial cannot be cleared of revocation.
            serial.as_deref().is_none_or(|serial| is_peer_cert_serial_revoked(serial, revoked))
        });
    missing_required_cert || cert_revoked || peer.is_some_and(|ip| !is_peer_address_allowed(http, ip))
}
