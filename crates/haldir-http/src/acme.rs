//! Pure Safe Rust RFC 8555 ACME v2 HTTP-01 certificate issuance, live SNI hot-swap,
//! and periodic background auto-renewal loop.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use haldir_core::AcmeConfig;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::acme_csr::{
    build_pkcs10_csr_der, generate_p256_pkcs8, p256_jwk_and_thumbprint, pkcs8_der_to_pem,
    sign_acme_jws,
};
use crate::acme_store::{
    AcmeChallengeStore, domain_pem_paths, ensure_private_dir, load_or_create_account_key,
    write_atomic_file,
};
use crate::peer_tls_verify::pem_cert_serial_and_not_after;
use crate::state::HttpError;
use crate::tls_sni::{SniCertStore, load_certified_key_from_pem};

const RENEW_CHECK_INTERVAL: Duration = Duration::from_secs(12 * 3600);
const POLL_MAX_ATTEMPTS: usize = 30;
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Runs the background ACME v2 issuance & periodic renewal loop until `shutdown_rx` fires.
pub(crate) async fn run_acme_manager(
    cfg: AcmeConfig,
    challenges: Arc<AcmeChallengeStore>,
    sni_store: Arc<SniCertStore>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    if !cfg.enabled {
        return Ok(());
    }
    let client = build_acme_http_client(cfg.ca_cert_path.as_deref())?;
    let mut ticker = tokio::time::interval(RENEW_CHECK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                if let Err(err) = ensure_all_domains(&client, &cfg, &challenges, &sni_store).await {
                    warn!(error = %err, "ACME certificate issuance/renewal pass failed; will retry");
                }
            }
        }
    }
    Ok(())
}

/// Executes one complete issuance/renewal check across all configured `cfg.domains`.
pub(crate) async fn ensure_all_domains(
    client: &reqwest::Client,
    cfg: &AcmeConfig,
    challenges: &AcmeChallengeStore,
    sni_store: &SniCertStore,
) -> Result<(), HttpError> {
    let dir = Path::new(&cfg.storage_dir);
    ensure_private_dir(dir)?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let renew_margin = i64::from(cfg.renew_before_days) * 86_400;

    let mut needed = Vec::new();
    for domain in &cfg.domains {
        let (cert_path, key_path) = domain_pem_paths(dir, domain);
        let fresh = cert_path.to_str().and_then(|p| {
            let (_, not_after) = pem_cert_serial_and_not_after(p)?;
            (not_after > now_secs + renew_margin && key_path.exists())
                .then(|| fs::read(&cert_path).ok())
                .flatten()
        });
        if let Some(cert_pem) = fresh
            && let Ok(key_pem) = fs::read(&key_path)
            && let Ok(ck) = load_certified_key_from_pem(&cert_pem, &key_pem, domain)
        {
            sni_store.upsert_domain_cert(domain, ck);
            continue;
        }
        needed.push(domain.clone());
    }
    if needed.is_empty() {
        return Ok(());
    }

    let account_key = load_or_create_account_key(dir)?;
    let (_, thumbprint) = p256_jwk_and_thumbprint(&account_key)?;
    let directory: AcmeDirectory = client
        .get(cfg.directory_url.trim())
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| HttpError::TlsConfig(format!("ACME directory fetch failed: {e}")))?
        .json()
        .await
        .map_err(|e| HttpError::TlsConfig(format!("ACME directory parse failed: {e}")))?;

    let mut nonce = fetch_nonce(client, &directory.new_nonce).await?;
    let mut contact = Vec::new();
    if let Some(email) = cfg.contact_email.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        contact.push(format!("mailto:{email}"));
    }
    let acct_payload = json!({"termsOfServiceAgreed": true, "contact": contact}).to_string();
    let acct_resp = acme_post(
        client, &account_key, &directory.new_account, &mut nonce, None, Some(&acct_payload),
    )
    .await?;
    let kid = header_str(&acct_resp, "location")
        .ok_or_else(|| HttpError::TlsConfig("ACME newAccount missing Location kid".to_owned()))?;

    for domain in needed {
        issue_domain_cert(
            client, &account_key, &thumbprint, &kid, &directory.new_order,
            &mut nonce, &domain, dir, challenges, sni_store,
        )
        .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn issue_domain_cert(
    client: &reqwest::Client, account_key: &[u8], thumbprint: &str, kid: &str,
    new_order_url: &str, nonce: &mut String, domain: &str, storage_dir: &Path,
    challenges: &AcmeChallengeStore, sni_store: &SniCertStore,
) -> Result<(), HttpError> {
    let order_payload = json!({"identifiers": [{"type": "dns", "value": domain}]}).to_string();
    let order_resp = acme_post(client, account_key, new_order_url, nonce, Some(kid), Some(&order_payload)).await?;
    let order_url = header_str(&order_resp, "location").unwrap_or_else(|| new_order_url.to_owned());
    let mut order: AcmeOrder = order_resp
        .json().await.map_err(|e| HttpError::TlsConfig(format!("ACME order parse failed: {e}")))?;

    let authz_urls = order.authorizations.clone();
    for authz_url in &authz_urls {
        let authz: AcmeAuthz = acme_post(client, account_key, authz_url, nonce, Some(kid), None)
            .await?.json().await.map_err(|e| HttpError::TlsConfig(format!("ACME authz parse: {e}")))?;
        if authz.status == "valid" { continue; }
        let ch = authz.challenges.into_iter().find(|c| c.kind == "http-01")
            .ok_or_else(|| HttpError::TlsConfig("ACME authz missing http-01 challenge".to_owned()))?;
        let key_auth = format!("{}.{thumbprint}", ch.token);
        challenges.insert(ch.token.clone(), key_auth);
        let trigger = acme_post(client, account_key, &ch.url, nonce, Some(kid), Some("{}")).await;
        if let Err(err) = trigger {
            challenges.remove(&ch.token);
            return Err(err);
        }
        for _ in 0..POLL_MAX_ATTEMPTS {
            tokio::time::sleep(POLL_INTERVAL).await;
            order = acme_post(client, account_key, &order_url, nonce, Some(kid), None)
                .await?.json().await.map_err(|e| HttpError::TlsConfig(format!("ACME poll: {e}")))?;
            if matches!(order.status.as_str(), "ready" | "valid" | "invalid") { break; }
        }
        challenges.remove(&ch.token);
        if order.status == "invalid" {
            return Err(HttpError::TlsConfig(format!("ACME order became invalid for `{domain}`")));
        }
    }

    let leaf_pkcs8 = generate_p256_pkcs8()?;
    let csr_der = build_pkcs10_csr_der(&leaf_pkcs8, &[domain.to_owned()])?;
    if order.status != "valid" {
        let fin_payload = json!({"csr": B64_URL.encode(&csr_der)}).to_string();
        order = acme_post(client, account_key, &order.finalize, nonce, Some(kid), Some(&fin_payload))
            .await?.json().await.map_err(|e| HttpError::TlsConfig(format!("ACME finalize: {e}")))?;
        for _ in 0..POLL_MAX_ATTEMPTS {
            if order.status == "valid" && order.certificate.is_some() { break; }
            tokio::time::sleep(POLL_INTERVAL).await;
            order = acme_post(client, account_key, &order_url, nonce, Some(kid), None)
                .await?.json().await.map_err(|e| HttpError::TlsConfig(format!("ACME finalize poll: {e}")))?;
        }
    }
    let cert_url = order.certificate
        .ok_or_else(|| HttpError::TlsConfig(format!("ACME order missing cert URL for `{domain}`")))?;
    let cert_pem = acme_post(client, account_key, &cert_url, nonce, Some(kid), None)
        .await?.bytes().await.map_err(|e| HttpError::TlsConfig(format!("ACME cert download: {e}")))?;
    let key_pem = pkcs8_der_to_pem(&leaf_pkcs8);
    let ck = load_certified_key_from_pem(&cert_pem, key_pem.as_bytes(), domain)?;

    let (cert_path, key_path) = domain_pem_paths(storage_dir, domain);
    write_atomic_file(&key_path, key_pem.as_bytes(), true)?;
    write_atomic_file(&cert_path, &cert_pem, false)?;
    sni_store.upsert_domain_cert(domain, ck);
    info!(domain, "ACME certificate issued and hot-swapped into live SNI store");
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcmeDirectory { new_nonce: String, new_account: String, new_order: String }
#[derive(Deserialize)]
struct AcmeOrder { status: String, authorizations: Vec<String>, finalize: String, certificate: Option<String> }
#[derive(Deserialize)]
struct AcmeAuthz { status: String, challenges: Vec<AcmeChallenge> }
#[derive(Deserialize)]
struct AcmeChallenge { #[serde(rename = "type")] kind: String, url: String, token: String }

fn build_acme_http_client(ca_cert_path: Option<&str>) -> Result<reqwest::Client, HttpError> {
    let mut b = reqwest::Client::builder().timeout(Duration::from_secs(20)).user_agent("haldir-acme/0.3");
    if let Some(path) = ca_cert_path.map(str::trim).filter(|s| !s.is_empty()) {
        let pem = fs::read(path).map_err(|e| HttpError::TlsConfig(format!("read ACME CA `{path}`: {e}")))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|e| HttpError::TlsConfig(format!("parse ACME CA `{path}`: {e}")))?;
        b = b.add_root_certificate(cert);
    }
    b.build().map_err(|e| HttpError::ClientBuild(e.to_string()))
}

async fn fetch_nonce(client: &reqwest::Client, url: &str) -> Result<String, HttpError> {
    let resp = client.head(url).send().await.map_err(|e| HttpError::TlsConfig(format!("ACME nonce: {e}")))?;
    header_str(&resp, "replay-nonce")
        .ok_or_else(|| HttpError::TlsConfig("ACME newNonce missing Replay-Nonce header".to_owned()))
}

async fn acme_post(
    client: &reqwest::Client, key: &[u8], url: &str, nonce: &mut String,
    kid: Option<&str>, payload: Option<&str>,
) -> Result<reqwest::Response, HttpError> {
    let body = sign_acme_jws(key, url, nonce, kid, payload)?;
    let resp = client
        .post(url)
        .header("content-type", "application/jose+json")
        .body(body)
        .send().await.map_err(|e| HttpError::TlsConfig(format!("ACME POST `{url}` failed: {e}")))?;
    if let Some(next_nonce) = header_str(&resp, "replay-nonce") {
        *nonce = next_nonce;
    }
    resp.error_for_status().map_err(|e| HttpError::TlsConfig(format!("ACME `{url}` error: {e}")))
}

fn header_str(resp: &reqwest::Response, name: &str) -> Option<String> {
    resp.headers().get(name)?.to_str().ok().map(str::to_owned)
}
