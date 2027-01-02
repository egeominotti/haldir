//! Bounded ACME HTTP-01 challenge responder and atomic `0600` PEM storage helpers.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use haldir_core::AcmeConfig;

use crate::acme_csr::generate_p256_pkcs8;
use crate::state::HttpError;
use crate::tls_sni::{SniCertStore, load_certified_key_from_pem};

const MAX_ACTIVE_CHALLENGES: usize = 128;

/// Bounded in-memory HTTP-01 challenge responder shared between port 80 and main HTTP listeners.
#[derive(Default)]
pub(crate) struct AcmeChallengeStore {
    tokens: Mutex<HashMap<String, String>>,
}

impl AcmeChallengeStore {
    pub(crate) fn insert(&self, token: String, key_auth: String) {
        if let Ok(mut guard) = self.tokens.lock() {
            if guard.len() >= MAX_ACTIVE_CHALLENGES && !guard.contains_key(&token) {
                guard.clear();
            }
            guard.insert(token, key_auth);
        }
    }

    pub(crate) fn remove(&self, token: &str) {
        if let Ok(mut guard) = self.tokens.lock() {
            guard.remove(token);
        }
    }

    pub(crate) fn lookup(&self, token: &str) -> Option<String> {
        self.tokens.lock().ok()?.get(token).cloned()
    }

    /// Serves `GET /.well-known/acme-challenge/<token>` inline when a matching token exists.
    pub(crate) fn maybe_serve_path(&self, raw_path: &str) -> Option<Response> {
        let token = raw_path.strip_prefix("/.well-known/acme-challenge/")?;
        if token.is_empty() || token.len() > 128 || token.contains('/') {
            return None;
        }
        let body = self.lookup(token)?;
        Some(
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, "text/plain; charset=utf-8"),
                    (CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response(),
        )
    }
}

/// Builds a minimal HTTP-01 challenge responder router for dedicated port-80 listening.
pub(crate) fn build_acme_http01_router(store: Arc<AcmeChallengeStore>) -> Router {
    Router::new()
        .route(
            "/.well-known/acme-challenge/{token}",
            get(
                |State(store): State<Arc<AcmeChallengeStore>>, AxumPath(token): AxumPath<String>| async move {
                    match store.lookup(&token) {
                        Some(body) => (
                            StatusCode::OK,
                            [(CONTENT_TYPE, "text/plain; charset=utf-8"), (CACHE_CONTROL, "no-store")],
                            body,
                        )
                            .into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .with_state(store)
}

/// Preloads any valid persisted ACME PEM certificates from `storage_dir` into `sni_store` on startup.
pub(crate) fn preload_stored_acme_certs(cfg: &AcmeConfig, sni_store: &SniCertStore) {
    if !cfg.enabled {
        return;
    }
    let dir = Path::new(&cfg.storage_dir);
    for domain in &cfg.domains {
        let (cert_path, key_path) = domain_pem_paths(dir, domain);
        if let (Ok(cert_pem), Ok(key_pem)) = (fs::read(&cert_path), fs::read(&key_path))
            && let Ok(ck) = load_certified_key_from_pem(&cert_pem, &key_pem, domain)
        {
            sni_store.upsert_domain_cert(domain, ck);
        }
    }
}

pub(crate) fn domain_pem_paths(dir: &Path, domain: &str) -> (PathBuf, PathBuf) {
    let safe = domain.trim().to_ascii_lowercase();
    (dir.join(format!("{safe}.crt.pem")), dir.join(format!("{safe}.key.pem")))
}

pub(crate) fn load_or_create_account_key(dir: &Path) -> Result<Vec<u8>, HttpError> {
    let path = dir.join("account.key.der");
    if let Ok(bytes) = fs::read(&path) {
        return Ok(bytes);
    }
    let der = generate_p256_pkcs8()?;
    write_atomic_file(&path, &der, true)?;
    Ok(der)
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), HttpError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub(crate) fn write_atomic_file(path: &Path, bytes: &[u8], secret: bool) -> Result<(), HttpError> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}
