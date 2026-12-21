use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use haldir_core::{
    EnforcementCommand, PEER_SYNC_VERSION, PeerSyncEnvelope, canonicalize_peer_action,
    is_peer_sync_action_permitted,
};
use ipnet::IpNet;
use reqwest::header::{CONTENT_TYPE, HeaderValue};

use crate::pq_sign::{
    PqSigningKeyPair, build_peer_v2_signing_payload, compute_peer_ml_dsa_65_header,
};
use crate::sinks::peer_tls::{
    PeerTlsClientConfig, build_peer_http_client, validate_peer_url_transport,
};
use crate::sinks::{read_redacted_error_preview, sanitize_secret, validate_http_url};
use crate::webhook::{
    HEADER_IDEMPOTENCY_KEY, HEADER_SIGNATURE_256, HEADER_SIGNATURE_ML_DSA_65,
    compute_hmac_sha256_header,
};
use crate::{EnforceError, Enforcer, encode_hex_lower};

/// Canonical control-plane ingest path for peer-to-peer threat federation.
pub const PEER_SYNC_PATH: &str = "/_haldir/ingest/peer-sync";
/// HTTP header carrying the Unix-seconds timestamp bound into `v2` HMAC-SHA256 signatures.
pub const HEADER_TIMESTAMP: &str = "X-Haldir-Timestamp";

/// Computes the timestamp-bound `v2` HMAC-SHA256 header (`sha256=<hex>`) over
/// `v2\n<ts_secs>\n<method>\n<path>\n<body>`.
pub fn compute_v2_hmac_header(
    secret: &[u8],
    ts_secs: u64,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<String, EnforceError> {
    let payload = build_peer_v2_signing_payload(ts_secs, method, path, body);
    compute_hmac_sha256_header(secret, &payload)
}

/// Outbound peer-to-peer threat-federation driver propagating confirmed IP/session/CIDR bans
/// to configured Haldir peers over PQ-TLS 1.3 / mTLS + `v2` HMAC-SHA256 + NIST FIPS 204 `ML-DSA-65`.
pub struct PeerSyncEnforcer {
    client: reqwest::Client,
    peer_endpoints: Vec<(String, String)>,
    peer_secret: Vec<u8>,
    ml_dsa_keypair: Option<Arc<PqSigningKeyPair>>,
    origin_node_id: String,
    allowlist: Arc<ArcSwap<Vec<IpNet>>>,
}

impl fmt::Debug for PeerSyncEnforcer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerSyncEnforcer")
            .field("peer_count", &self.peer_endpoints.len())
            .field("origin_node_id", &self.origin_node_id)
            .field("peer_secret", &"<redacted>")
            .finish()
    }
}

impl PeerSyncEnforcer {
    /// Validates peer URLs and secret material and builds a bounded [`PeerSyncEnforcer`].
    pub fn new(
        peer_urls: &[String],
        peer_secret: Vec<u8>,
        origin_node_id: String,
        timeout: Duration,
    ) -> Result<Self, EnforceError> {
        Self::new_with_tls(
            peer_urls,
            peer_secret,
            origin_node_id,
            timeout,
            &PeerTlsClientConfig::default(),
        )
    }

    /// Validates peer URLs, transport security (rejecting plaintext `http://` to public hosts),
    /// optional Mesh CA pinning / mTLS client credentials, and builds a bounded [`PeerSyncEnforcer`].
    pub fn new_with_tls(
        peer_urls: &[String],
        peer_secret: Vec<u8>,
        origin_node_id: String,
        timeout: Duration,
        tls_cfg: &PeerTlsClientConfig,
    ) -> Result<Self, EnforceError> {
        if peer_urls.is_empty() {
            return Err(EnforceError::InvalidConfig(
                "peer_urls must not be empty".to_owned(),
            ));
        }
        if peer_secret.is_empty() {
            return Err(EnforceError::InvalidConfig(
                "peer_secret must not be empty".to_owned(),
            ));
        }
        if origin_node_id.trim().is_empty() {
            return Err(EnforceError::InvalidConfig(
                "origin_node_id must not be empty".to_owned(),
            ));
        }
        if timeout.is_zero() {
            return Err(EnforceError::InvalidConfig(
                "peer_timeout_ms must be > 0".to_owned(),
            ));
        }

        let mut peer_endpoints = Vec::with_capacity(peer_urls.len());
        for raw in peer_urls {
            let mut parsed = validate_http_url(raw, "peer_sync")?;
            validate_peer_url_transport(&parsed)?;
            if parsed.path().is_empty() || parsed.path() == "/" {
                parsed.set_path(PEER_SYNC_PATH);
            }
            let sign_path = parsed.path().to_owned();
            let full_url = parsed.to_string();
            if !peer_endpoints.iter().any(|(u, _)| u == &full_url) {
                peer_endpoints.push((full_url, sign_path));
            }
        }

        let client = build_peer_http_client(timeout, tls_cfg)?;

        Ok(Self {
            client,
            peer_endpoints,
            peer_secret,
            ml_dsa_keypair: None,
            origin_node_id,
            allowlist: Arc::new(ArcSwap::from_pointee(Vec::new())),
        })
    }

    /// Attaches a NIST FIPS 204 `ML-DSA-65` keypair to dual-sign every outbound peer-sync request.
    pub fn with_shared_ml_dsa_keypair(mut self, keypair: Arc<PqSigningKeyPair>) -> Self {
        self.ml_dsa_keypair = Some(keypair);
        self
    }

    /// Attaches initial defense-in-depth `allowlist_cidrs` (atomically updated on `SIGHUP`).
    pub fn with_allowlist(self, allowlist: Vec<IpNet>) -> Self {
        self.allowlist.store(Arc::new(allowlist));
        self
    }

    async fn fan_out_command(&self, cmd: &EnforcementCommand) -> Result<(), EnforceError> {
        let Some(action) = canonicalize_peer_action(&cmd.action, u64::MAX) else {
            return Ok(());
        };
        let allowlist = self.allowlist.load();
        if !is_peer_sync_action_permitted(&action, allowlist.as_slice()) {
            return Ok(());
        }

        let idem_hex = encode_hex_lower(&cmd.idempotency_key);
        let envelope = PeerSyncEnvelope {
            version: PEER_SYNC_VERSION,
            origin_node_id: self.origin_node_id.clone(),
            idempotency_key_hex: idem_hex.clone(),
            action,
            created_at_ms: cmd.created_at_ms,
            ttl_secs: cmd.ttl_secs,
        };
        let body = serde_json::to_vec(&envelope)?;
        let ts_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let ts_header = ts_secs.to_string();
        let secret_str = std::str::from_utf8(&self.peer_secret).unwrap_or("");

        let mut failures: Vec<String> = Vec::new();
        for (url, sign_path) in &self.peer_endpoints {
            let signing_payload = build_peer_v2_signing_payload(ts_secs, "POST", sign_path, &body);
            let sig = compute_hmac_sha256_header(&self.peer_secret, &signing_payload)?;
            let mut sig_val = HeaderValue::from_str(&sig).map_err(|err| {
                EnforceError::InvalidConfig(format!("invalid HMAC header: {err}"))
            })?;
            sig_val.set_sensitive(true);

            let mut req = self
                .client
                .post(url)
                .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                .header(HEADER_TIMESTAMP, &ts_header)
                .header(HEADER_SIGNATURE_256, sig_val)
                .header(HEADER_IDEMPOTENCY_KEY, &idem_hex);
            if let Some(kp) = self.ml_dsa_keypair.as_deref() {
                let pq_hdr = compute_peer_ml_dsa_65_header(kp, &signing_payload)?;
                req = req.header(HEADER_SIGNATURE_ML_DSA_65, pq_hdr);
            }
            let send_res = req.body(body.clone()).send().await;

            match send_res {
                Ok(resp) if resp.status().is_success() => {}
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let preview = read_redacted_error_preview(resp, secret_str).await;
                    failures.push(format!("{url} -> HTTP {status}: {preview}"));
                }
                Err(err) => {
                    let msg = sanitize_secret(&err.to_string(), secret_str);
                    failures.push(format!("{url} -> {msg}"));
                }
            }
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(EnforceError::Transport(failures.join("; ")))
        }
    }
}

impl Enforcer for PeerSyncEnforcer {
    fn name(&self) -> &'static str {
        "peer_sync"
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(self.fan_out_command(cmd))
    }

    fn replace_allowlist(&self, allowlist: &[IpNet]) {
        self.allowlist.store(Arc::new(allowlist.to_vec()));
    }
}
