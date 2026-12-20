use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use arc_swap::ArcSwap;
use haldir_core::{EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};

use crate::ban_table::{canonicalize_net, is_allowlisted};
use crate::sinks::{
    build_sink_http_client, effective_ttl_secs, read_redacted_error_preview, sanitize_secret,
    validate_http_url,
};
use crate::{EnforceError, Enforcer, encode_hex_lower};

/// Default Cloudflare REST API v4 base URL.
pub const DEFAULT_CLOUDFLARE_API_BASE_URL: &str = "https://api.cloudflare.com/client/v4";

/// Pushes confirmed `DropIp` addresses into a Cloudflare WAF custom IP list.
pub struct CloudflareListEnforcer {
    client: reqwest::Client,
    items_url: String,
    account_id: String,
    list_id: String,
    api_token: String,
    auth_header: HeaderValue,
    allowlist: Arc<ArcSwap<Vec<IpNet>>>,
}

impl fmt::Debug for CloudflareListEnforcer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareListEnforcer")
            .field("items_url", &self.items_url)
            .field("account_id", &self.account_id)
            .field("list_id", &self.list_id)
            .field("api_token", &"<redacted>")
            .field("allowlist_len", &self.allowlist.load().len())
            .finish()
    }
}

impl CloudflareListEnforcer {
    /// Validates coordinates and constructs a new [`CloudflareListEnforcer`].
    pub fn new(
        account_id: impl Into<String>,
        list_id: impl Into<String>,
        api_token: impl Into<String>,
        base_url: Option<&str>,
    ) -> Result<Self, EnforceError> {
        let account_id = validate_id_segment(&account_id.into(), "cloudflare_account_id")?;
        let list_id = validate_id_segment(&list_id.into(), "cloudflare_list_id")?;
        let api_token = api_token.into().trim().to_owned();
        if api_token.is_empty() {
            return Err(EnforceError::InvalidConfig(
                "cloudflare api token must not be empty".to_owned(),
            ));
        }

        let mut auth_header = HeaderValue::from_str(&format!("Bearer {api_token}")).map_err(|_| {
            EnforceError::InvalidConfig(
                "cloudflare api token contains invalid HTTP header bytes".to_owned(),
            )
        })?;
        auth_header.set_sensitive(true);

        let raw_base = base_url.unwrap_or(DEFAULT_CLOUDFLARE_API_BASE_URL);
        let parsed = validate_http_url(raw_base, "cloudflare_api_base_url")?;
        let base = parsed.as_str().trim_end_matches('/');
        let items_url = format!("{base}/accounts/{account_id}/rules/lists/{list_id}/items");
        let client = build_sink_http_client("cloudflare")?;

        Ok(Self {
            client,
            items_url,
            account_id,
            list_id,
            api_token,
            auth_header,
            allowlist: Arc::new(ArcSwap::from_pointee(Vec::new())),
        })
    }

    /// Configures defense-in-depth allowlist CIDRs skipped before issuing API calls.
    pub fn with_allowlist(self, allowlist: Vec<IpNet>) -> Self {
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        self.allowlist.store(Arc::new(normalized));
        self
    }

    async fn send_command(&self, cmd: &EnforcementCommand) -> Result<(), EnforceError> {
        let (target_str, action_ttl) = match &cmd.action {
            EnforcementAction::DropIp { ip, ttl_secs } => {
                let canon = canonical_ip(*ip);
                if is_allowlisted(&self.allowlist.load(), canon) {
                    return Ok(());
                }
                (canon.to_string(), *ttl_secs)
            }
            EnforcementAction::DropCidr { cidr, ttl_secs } => {
                let canon = canonicalize_net(*cidr).trunc();
                if self.allowlist.load().iter().any(|a| a.contains(&canon)) {
                    return Ok(());
                }
                (canon.to_string(), *ttl_secs)
            }
            _ => return Ok(()),
        };

        let ttl = effective_ttl_secs(cmd.ttl_secs, Some(action_ttl));
        if ttl == 0 {
            return Ok(());
        }
        let key_prefix = encode_hex_lower(&cmd.idempotency_key[..8]);
        let payload = serde_json::json!([{
            "ip": target_str,
            "comment": format!("haldir:{key_prefix} ttl={ttl}s"),
        }]);
        let body = serde_json::to_vec(&payload)?;

        let resp = self
            .client
            .post(&self.items_url)
            .header(AUTHORIZATION, self.auth_header.clone())
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(body)
            .send()
            .await
            .map_err(|err| {
                EnforceError::Transport(sanitize_secret(&err.to_string(), &self.api_token))
            })?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }

        let preview = read_redacted_error_preview(resp, &self.api_token).await;
        Err(EnforceError::WebhookStatus {
            status: status.as_u16(),
            body_preview: preview,
        })
    }
}

impl Enforcer for CloudflareListEnforcer {
    fn name(&self) -> &'static str {
        "cloudflare_waf_list"
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(self.send_command(cmd))
    }

    fn replace_allowlist(&self, allowlist: &[IpNet]) {
        let normalized: Vec<IpNet> = allowlist.iter().copied().map(canonicalize_net).collect();
        self.allowlist.store(Arc::new(normalized));
    }
}

fn validate_id_segment(raw: &str, field: &str) -> Result<String, EnforceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EnforceError::InvalidConfig(format!(
            "{field} must not be empty"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(EnforceError::InvalidConfig(format!(
            "{field} must contain only ASCII letters, digits, '-' or '_'"
        )));
    }
    Ok(trimmed.to_owned())
}
