//! Startup and background runtime wiring for multi-host SNI TLS, active upstream health probes,
//! and optional ACME v2 HTTP-01 challenge listener + certificate auto-renewal.

use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;

use haldir_core::HaldirConfig;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::acme::run_acme_manager;
use crate::acme_store::{AcmeChallengeStore, build_acme_http01_router, preload_stored_acme_certs};
use crate::conn::{AcceptOptions, accept_loop};
use crate::proxy_pool::run_health_probes;
use crate::state::{HttpError, HttpState};
use crate::tls::{load_quic_server_config, load_tls_acceptor};
use crate::tls_sni::SniCertStore;

/// Initializes either the legacy single-cert TLS acceptor or the dynamic multi-host SNI + ACME store.
pub(crate) fn init_main_tls(
    cfg: &HaldirConfig,
    sni_certs: &Arc<SniCertStore>,
) -> Result<(Option<TlsAcceptor>, Option<quinn::ServerConfig>), HttpError> {
    let has_route_tls = cfg.http.proxy.routes.iter().any(|r| r.tls_cert_path.is_some());
    let use_sni = has_route_tls || cfg.http.proxy.acme.enabled;

    let quic_cfg = match (
        cfg.http.tls_cert_path.as_deref(),
        cfg.http.tls_key_path.as_deref(),
    ) {
        (Some(cert), Some(key)) => cfg
            .http
            .enable_http3
            .then(|| load_quic_server_config(cert.trim(), key.trim()))
            .transpose()?,
        (None, None) => None,
        _ => {
            return Err(HttpError::InvalidConfig(
                "both http.tls_cert_path and http.tls_key_path must be set together".to_owned(),
            ));
        }
    };

    if use_sni {
        sni_certs.load_from_policy(cfg)?;
        preload_stored_acme_certs(&cfg.http.proxy.acme, sni_certs);
        let acc = sni_certs.build_tls_acceptor(cfg.http.enable_http2)?;
        return Ok((Some(acc), quic_cfg));
    }

    let tls_acc = match (
        cfg.http.tls_cert_path.as_deref(),
        cfg.http.tls_key_path.as_deref(),
    ) {
        (Some(cert), Some(key)) => Some(load_tls_acceptor(
            cert.trim(),
            key.trim(),
            cfg.http.enable_http2,
        )?),
        _ => None,
    };
    Ok((tls_acc, quic_cfg))
}

/// Runs active health probes, optional dedicated ACME HTTP-01 listener, and ACME renewal loop.
pub(crate) async fn run_proxy_background_tasks(
    state: HttpState,
    policy: Arc<HaldirConfig>,
    acme_http01_listener: Option<StdTcpListener>,
    internal_opts: AcceptOptions,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    let (state_for_acme, state_for_mgr, policy_for_acme) =
        (state.clone(), state.clone(), Arc::clone(&policy));
    let (health_rx, http01_rx) = (shutdown_rx.clone(), shutdown_rx.clone());
    let health_fut = async move {
        if !state.route_table.load().is_empty() {
            run_health_probes(
                Arc::clone(&state.route_table),
                state.http_client.clone(),
                policy.http.proxy.health_interval_secs,
                health_rx,
            )
            .await
        } else {
            Ok(())
        }
    };
    let acme_http01_fut = async move {
        if let Some(std_l) = acme_http01_listener {
            let tcp = TcpListener::from_std(std_l)?;
            let router = build_acme_http01_router(Arc::clone(&state_for_acme.acme_challenges));
            accept_loop(tcp, router, state_for_acme, None, internal_opts, http01_rx).await
        } else {
            Ok(())
        }
    };
    let acme_mgr_fut = run_acme_manager(
        policy_for_acme.http.proxy.acme.clone(),
        Arc::clone(&state_for_mgr.acme_challenges),
        Arc::clone(&state_for_mgr.sni_certs),
        shutdown_rx,
    );
    tokio::try_join!(health_fut, acme_http01_fut, acme_mgr_fut)?;
    Ok(())
}

/// Helper keeping `AcmeChallengeStore` re-usable from `listener.rs`.
pub(crate) fn new_acme_challenge_store() -> Arc<AcmeChallengeStore> {
    Arc::new(AcmeChallengeStore::default())
}
