use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use haldir_core::EnforcementCommand;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{CONTENT_TYPE, HeaderValue};
use reqwest::redirect::Policy;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::entries::EntryKeeper;
use crate::pq_sign::PqSigningKeyPair;
use crate::signing_secrets::RotatingKeys;
use crate::{EnforceError, Enforcer, OutboundSecrets, encode_hex_lower};

#[path = "webhook_release.rs"]
mod release;

/// HTTP header carrying the HMAC-SHA256 signature (`sha256=<hex>`) over raw body bytes.
pub const HEADER_SIGNATURE_256: &str = "X-Haldir-Signature-256";
/// HTTP header carrying the optional NIST FIPS 204 `ML-DSA-65` signature (base64url no-pad).
pub const HEADER_SIGNATURE_ML_DSA_65: &str = "X-Haldir-Signature-ML-DSA-65";
/// HTTP header carrying the deterministic hex-encoded idempotency key.
pub const HEADER_IDEMPOTENCY_KEY: &str = "Idempotency-Key";

const MAX_ERROR_BODY_BYTES: usize = 4096;
const ERROR_PREVIEW_CHARS: usize = 256;

/// Configuration for [`WebhookEnforcer`].
#[derive(Clone)]
pub struct WebhookEnforcerConfig {
    pub url: String,
    pub webhook_secret: Vec<u8>,
    pub timeout: Duration,
    pub ml_dsa_keypair: Option<Arc<PqSigningKeyPair>>,
    pub send_unbans: bool,
}

impl fmt::Debug for WebhookEnforcerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookEnforcerConfig")
            .field("url", &self.url)
            .field("webhook_secret", &"<redacted>")
            .field("timeout", &self.timeout)
            .field("ml_dsa_keypair", &self.ml_dsa_keypair)
            .field("send_unbans", &self.send_unbans)
            .finish()
    }
}

impl WebhookEnforcerConfig {
    /// Creates a webhook configuration signed with HMAC-SHA256.
    pub fn new(url: impl Into<String>, webhook_secret: Vec<u8>, timeout: Duration) -> Self {
        Self {
            url: url.into(),
            webhook_secret,
            timeout,
            ml_dsa_keypair: None,
            send_unbans: false,
        }
    }

    /// Opts into signed unban notifications (`EntryKeeper`) when an operator lifts a ban.
    pub fn with_send_unbans(mut self, send_unbans: bool) -> Self {
        self.send_unbans = send_unbans;
        self
    }

    /// Enables dual post-quantum `ML-DSA-65` request signing alongside HMAC-SHA256.
    pub fn with_ml_dsa_keypair(mut self, keypair: PqSigningKeyPair) -> Self {
        self.ml_dsa_keypair = Some(Arc::new(keypair));
        self
    }

    /// Enables dual post-quantum `ML-DSA-65` request signing with a shared keypair handle.
    pub fn with_shared_ml_dsa_keypair(mut self, keypair: Arc<PqSigningKeyPair>) -> Self {
        self.ml_dsa_keypair = Some(keypair);
        self
    }
}

/// Outbound HTTP/PQ-TLS webhook enforcement driver (`reqwest` + `rustls` + `aws-lc-rs`).
///
/// Disables HTTP redirects (`Policy::none()`), authenticates every payload with
/// `X-Haldir-Signature-256` (`sha256=<hex>`), emits `Idempotency-Key`, and when configured
/// attaches a post-quantum `X-Haldir-Signature-ML-DSA-65` signature over the exact raw body.
pub struct WebhookEnforcer {
    client: reqwest::Client,
    url: String,
    keys: RotatingKeys,
    send_unbans: bool,
}

impl fmt::Debug for WebhookEnforcer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookEnforcer")
            .field("url", &self.url)
            .field("webhook_secret", &"<redacted>")
            .field("ml_dsa_keypair", &self.keys.load().ml_dsa)
            .field("send_unbans", &self.send_unbans)
            .finish()
    }
}

impl WebhookEnforcer {
    /// Validates `cfg` and constructs a new [`WebhookEnforcer`].
    pub fn new(cfg: WebhookEnforcerConfig) -> Result<Self, EnforceError> {
        let parsed = reqwest::Url::parse(&cfg.url)
            .map_err(|err| EnforceError::InvalidConfig(format!("invalid webhook URL: {err}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(EnforceError::InvalidConfig(format!(
                "unsupported webhook URL scheme '{}'",
                parsed.scheme()
            )));
        }
        if cfg.webhook_secret.is_empty() {
            return Err(EnforceError::InvalidConfig(
                "webhook_secret must not be empty".to_owned(),
            ));
        }
        if cfg.timeout.is_zero() {
            return Err(EnforceError::InvalidConfig(
                "webhook timeout must be > 0".to_owned(),
            ));
        }

        // `reqwest` is compiled with `default-features = false, features = ["rustls"]`,
        // negotiating `aws-lc-rs` (with hybrid PQ `X25519MLKEM768`) by default.
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(cfg.timeout)
            .timeout(cfg.timeout)
            .build()
            .map_err(|err| {
                EnforceError::InvalidConfig(format!("failed to build webhook HTTP client: {err}"))
            })?;

        Ok(Self {
            client,
            url: parsed.to_string(),
            keys: RotatingKeys::new(cfg.webhook_secret, cfg.ml_dsa_keypair),
            send_unbans: cfg.send_unbans,
        })
    }

    async fn send_command(&self, cmd: &EnforcementCommand) -> Result<(), EnforceError> {
        let body = serde_json::to_vec(cmd)?;
        let idem_key = encode_hex_lower(&cmd.idempotency_key);
        self.post_signed_json(body, &idem_key).await
    }

    pub(crate) async fn post_signed_json(
        &self,
        body: Vec<u8>,
        idem_key: &str,
    ) -> Result<(), EnforceError> {
        let keys = self.keys.load();
        let sig_256 = compute_hmac_sha256_header(&keys.hmac, &body)?;

        let mut req = self
            .client
            .post(&self.url)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .header(HEADER_SIGNATURE_256, sig_256)
            .header(HEADER_IDEMPOTENCY_KEY, idem_key);

        if let Some(keypair) = &keys.ml_dsa {
            let sig = keypair.sign(&body)?;
            let encoded = URL_SAFE_NO_PAD.encode(sig);
            req = req.header(HEADER_SIGNATURE_ML_DSA_65, encoded);
        }

        let resp = req
            .body(body)
            .send()
            .await
            .map_err(|err| EnforceError::Transport(sanitize_secret(&err.to_string(), &keys.hmac)))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }

        let preview = read_redacted_error_preview(resp, &keys.hmac).await;
        Err(EnforceError::WebhookStatus {
            status: status.as_u16(),
            body_preview: preview,
        })
    }
}

impl Enforcer for WebhookEnforcer {
    fn name(&self) -> &'static str {
        "webhook"
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(self.send_command(cmd))
    }

    fn replace_secrets(&self, secrets: OutboundSecrets<'_>) {
        self.keys.rotate(secrets.webhook, secrets.ml_dsa);
    }

    fn entries(&self) -> Option<&dyn EntryKeeper> {
        self.send_unbans.then_some(self)
    }
}

/// Computes `sha256=<lowercase hex HMAC-SHA256(secret, body)>`.
pub fn compute_hmac_sha256_header(secret: &[u8], body: &[u8]) -> Result<String, EnforceError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|err| EnforceError::InvalidConfig(format!("invalid HMAC key: {err}")))?;
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    Ok(format!("sha256={}", encode_hex_lower(&digest)))
}

/// Constant-time verification for an `X-Haldir-Signature-256` header (`sha256=<hex>`).
pub fn verify_hmac_sha256_header(secret: &[u8], body: &[u8], header: &str) -> bool {
    let Ok(expected) = compute_hmac_sha256_header(secret, body) else {
        return false;
    };
    expected.as_bytes().ct_eq(header.as_bytes()).into()
}

async fn read_redacted_error_preview(mut resp: reqwest::Response, secret: &[u8]) -> String {
    let mut buf = Vec::new();
    while buf.len() < MAX_ERROR_BODY_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = MAX_ERROR_BODY_BYTES - buf.len();
                let take = remaining.min(chunk.len());
                buf.extend_from_slice(&chunk[..take]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    // Redact before truncating so a secret straddling the preview boundary is never partially exposed.
    let redacted = sanitize_secret(&text, secret);
    let truncated: String = redacted.chars().take(ERROR_PREVIEW_CHARS).collect();
    truncated
}

fn sanitize_secret(input: &str, secret: &[u8]) -> String {
    if secret.is_empty() {
        return input.to_owned();
    }
    if let Ok(secret_str) = std::str::from_utf8(secret)
        && !secret_str.is_empty()
    {
        return input.replace(secret_str, "<redacted>");
    }
    input.to_owned()
}
