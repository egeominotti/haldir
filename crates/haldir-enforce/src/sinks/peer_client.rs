use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use haldir_core::{
    AuditRecord, PEER_AUDIT_PATH, PEER_HEALTH_PATH, PEER_SNAPSHOT_PATH, PeerAuditResponse,
    PeerHealthResponse, PeerSnapshotResponse,
};
use reqwest::header::{CONTENT_TYPE, HeaderValue};
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;

use crate::{EnforceError, OutboundSecrets};
use crate::pq_sign::{
    PqSigningKeyPair, build_peer_v2_signing_payload, compute_peer_ml_dsa_65_header,
};
use crate::signing_secrets::RotatingKeys;
use crate::sinks::peer_sync::{HEADER_TIMESTAMP, PEER_SYNC_PATH};
use crate::sinks::peer_tls::{
    PeerTlsClientConfig, build_peer_http_client, validate_peer_url_transport,
};
use crate::sinks::{read_redacted_error_preview, sanitize_secret, validate_http_url};
use crate::webhook::{
    HEADER_SIGNATURE_256, HEADER_SIGNATURE_ML_DSA_65, compute_hmac_sha256_header,
};

#[path = "peer_unban.rs"]
mod unban;

const MAX_PEER_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
struct PeerBaseEndpoint {
    display_url: String,
    base_url: reqwest::Url,
}

/// Outcome of a single peer RPC call during cluster fan-out (e.g. `haldir unban --cluster`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerCallOutcome {
    pub peer_url: String,
    pub ok: bool,
    pub detail: String,
}

/// Authenticated PQ-TLS 1.3 / mTLS + `v2` HMAC-SHA256 + NIST `ML-DSA-65` client for autonomous
/// peer mesh operations (anti-entropy snapshot pull, cluster unban, fleet health & audit).
pub struct PeerMeshClient {
    client: reqwest::Client,
    peers: Vec<PeerBaseEndpoint>,
    keys: RotatingKeys,
    origin_node_id: String,
}

impl fmt::Debug for PeerMeshClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerMeshClient")
            .field("peer_count", &self.peers.len())
            .field("origin_node_id", &self.origin_node_id)
            .field("peer_secret", &"<redacted>")
            .finish()
    }
}

impl PeerMeshClient {
    /// Builds a validated [`PeerMeshClient`] pinning the configured Mesh CA and client cert/key.
    pub fn new(
        peer_urls: &[String],
        peer_secret: Vec<u8>,
        origin_node_id: String,
        timeout: Duration,
        tls_cfg: &PeerTlsClientConfig,
        ml_dsa_keypair: Option<Arc<PqSigningKeyPair>>,
    ) -> Result<Self, EnforceError> {
        if peer_urls.is_empty() {
            return Err(EnforceError::InvalidConfig("peer_urls must not be empty".to_owned()));
        }
        if peer_secret.is_empty() {
            return Err(EnforceError::InvalidConfig("peer_secret must not be empty".to_owned()));
        }
        if origin_node_id.trim().is_empty() {
            return Err(EnforceError::InvalidConfig("origin_node_id must not be empty".to_owned()));
        }
        if timeout.is_zero() {
            return Err(EnforceError::InvalidConfig("peer_timeout_ms must be > 0".to_owned()));
        }
        let mut peers = Vec::with_capacity(peer_urls.len());
        for raw in peer_urls {
            let mut parsed = validate_http_url(raw, "peer_mesh")?;
            validate_peer_url_transport(&parsed)?;
            let base_path = parsed
                .path()
                .strip_suffix(PEER_SYNC_PATH)
                .unwrap_or(parsed.path())
                .trim_end_matches('/')
                .to_owned();
            parsed.set_path(&base_path);
            parsed.set_query(None);
            parsed.set_fragment(None);
            let display_url = parsed.to_string().trim_end_matches('/').to_owned();
            if !peers.iter().any(|p: &PeerBaseEndpoint| p.display_url == display_url) {
                peers.push(PeerBaseEndpoint {
                    display_url,
                    base_url: parsed,
                });
            }
        }
        let client = build_peer_http_client(timeout, tls_cfg)?;
        Ok(Self {
            client,
            peers,
            keys: RotatingKeys::new(peer_secret, ml_dsa_keypair),
            origin_node_id,
        })
    }

    /// Returns deduplicated normalized base URLs for all configured peers.
    pub fn peer_urls(&self) -> Vec<String> {
        self.peers.iter().map(|p| p.display_url.clone()).collect()
    }

    /// Replaces the keys that sign outgoing requests on hot-reload (`SIGHUP`).
    pub fn replace_secrets(&self, secrets: OutboundSecrets<'_>) {
        self.keys.rotate(secrets.peer, secrets.ml_dsa);
    }

    /// Fetches the active unexpired ban snapshot from `peer_url` for anti-entropy catch-up.
    pub async fn fetch_snapshot(&self, peer_url: &str) -> Result<PeerSnapshotResponse, EnforceError> {
        let peer = self.find_peer(peer_url)?;
        self.signed_get(peer, PEER_SNAPSHOT_PATH).await
    }

    /// Fetches authenticated health & certificate expiry telemetry from `peer_url` with RTT ms.
    pub async fn fetch_health(
        &self,
        peer_url: &str,
    ) -> Result<(PeerHealthResponse, u64), EnforceError> {
        let peer = self.find_peer(peer_url)?;
        let started = Instant::now();
        let health: PeerHealthResponse = self.signed_get(peer, PEER_HEALTH_PATH).await?;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok((health, latency_ms))
    }

    /// Fetches bounded recent audit events from `peer_url` for cross-server `haldir report --fleet`.
    /// Decodes records individually so a newer peer emitting an unknown future action/variant skips
    /// only that record (counted in [`PeerAuditResponse::skipped_events`]) instead of failing the peer.
    pub async fn fetch_audit(&self, peer_url: &str) -> Result<PeerAuditResponse, EnforceError> {
        #[derive(Deserialize)]
        struct RawPeerAuditResponse {
            version: u8,
            origin_node_id: String,
            generated_at_ms: u64,
            #[serde(default)]
            events: Vec<serde_json::Value>,
        }
        let peer = self.find_peer(peer_url)?;
        let resp = self.signed_request(peer, "GET", PEER_AUDIT_PATH, None).await?;
        let bytes = read_bounded_bytes(resp, MAX_PEER_RESPONSE_BYTES).await?;
        let raw: RawPeerAuditResponse = serde_json::from_slice(&bytes)?;
        let mut events = Vec::with_capacity(raw.events.len());
        let mut skipped_events = 0usize;
        for item in raw.events {
            match serde_json::from_value::<AuditRecord>(item) {
                Ok(record) => events.push(record),
                Err(_) => skipped_events += 1,
            }
        }
        Ok(PeerAuditResponse {
            version: raw.version,
            origin_node_id: raw.origin_node_id,
            generated_at_ms: raw.generated_at_ms,
            events,
            skipped_events,
        })
    }

    /// Finds the configured peer that `peer_url` is, or is a path below. One base URL can be the
    /// start of another (`/n1` and `/n10`, or `/` and `/n1`), so the longest whole match wins.
    fn find_peer(&self, peer_url: &str) -> Result<&PeerBaseEndpoint, EnforceError> {
        let needle = peer_url.trim();
        self.peers
            .iter()
            .filter(|p| {
                needle.strip_prefix(&p.display_url).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
            .max_by_key(|p| p.display_url.len())
            .ok_or_else(|| EnforceError::InvalidConfig(format!("unknown peer URL `{peer_url}`")))
    }

    fn endpoint_for(&self, peer: &PeerBaseEndpoint, path: &str) -> (String, String) {
        let mut u = peer.base_url.clone();
        let prefix = u.path().trim_end_matches('/');
        let full_path = if prefix.is_empty() {
            path.to_owned()
        } else {
            format!("{prefix}{path}")
        };
        u.set_path(&full_path);
        (u.to_string(), full_path)
    }

    async fn signed_request(
        &self,
        peer: &PeerBaseEndpoint,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<reqwest::Response, EnforceError> {
        let (url, sign_path) = self.endpoint_for(peer, path);
        let ts_secs = now_unix_secs();
        let payload_bytes = body.unwrap_or(b"");
        let signing_payload = build_peer_v2_signing_payload(ts_secs, method, &sign_path, payload_bytes);
        let keys = self.keys.load();
        let sig = compute_hmac_sha256_header(&keys.hmac, &signing_payload)?;
        let mut sig_val = HeaderValue::from_str(&sig)
            .map_err(|err| EnforceError::InvalidConfig(format!("invalid HMAC header: {err}")))?;
        sig_val.set_sensitive(true);
        let mut req = match body {
            Some(bytes) => self
                .client
                .post(&url)
                .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                .body(bytes.to_vec()),
            None => self.client.get(&url),
        }
        .header(HEADER_TIMESTAMP, ts_secs.to_string())
        .header(HEADER_SIGNATURE_256, sig_val);
        if let Some(kp) = keys.ml_dsa.as_deref() {
            req = req.header(HEADER_SIGNATURE_ML_DSA_65, compute_peer_ml_dsa_65_header(kp, &signing_payload)?);
        }
        let secret_str = std::str::from_utf8(&keys.hmac).unwrap_or("");
        let resp = req
            .send()
            .await
            .map_err(|err| EnforceError::Transport(sanitize_secret(&err.to_string(), secret_str)))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let preview = read_redacted_error_preview(resp, secret_str).await;
            return Err(EnforceError::WebhookStatus { status, body_preview: preview });
        }
        Ok(resp)
    }

    async fn signed_get<T: DeserializeOwned>(
        &self,
        peer: &PeerBaseEndpoint,
        path: &str,
    ) -> Result<T, EnforceError> {
        let resp = self.signed_request(peer, "GET", path, None).await?;
        let bytes = read_bounded_bytes(resp, MAX_PEER_RESPONSE_BYTES).await?;
        serde_json::from_slice(&bytes).map_err(EnforceError::from)
    }
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, EnforceError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| EnforceError::Transport(err.to_string()))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(EnforceError::Transport(format!(
                "peer response exceeded {max_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
