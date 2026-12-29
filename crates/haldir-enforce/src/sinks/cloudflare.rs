use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use haldir_core::{EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;
use reqwest::header::HeaderValue;
use tokio::time::Instant;

use crate::ban_table::{canonicalize_net, is_allowlisted, is_prefix_exempt};
use crate::sinks::{build_sink_http_client, effective_ttl_secs, validate_http_url};
use crate::{EnforceError, Enforcer, EntryKeeper};

#[path = "cloudflare_change.rs"]
mod change;
#[path = "cloudflare_release.rs"]
mod release;

use change::Change;

/// Default Cloudflare REST API v4 base URL.
pub const DEFAULT_CLOUDFLARE_API_BASE_URL: &str = "https://api.cloudflare.com/client/v4";

/// How the comment of every item begins that Haldir adds. No other item is ever removed.
const ITEM_MARK: &str = "haldir:";
/// How long to wait for one change of the list, less than the worker gives to a driver.
const PATIENCE: Duration = Duration::from_secs(12);

/// Pushes confirmed `DropIp` addresses into a Cloudflare WAF custom IP list, and removes them when
/// the ban ends or is lifted.
pub struct CloudflareListEnforcer {
    client: reqwest::Client,
    lists_url: String,
    items_url: String,
    /// The last change of the list that may not be finished yet.
    last_change: Mutex<Option<Change>>,
    /// When the next one may be sent.
    next_change: Mutex<Instant>,
    /// Requests since the last pause, see [`EntryKeeper::pause`].
    requests: AtomicU64,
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
        let lists_url = format!("{base}/accounts/{account_id}/rules/lists");
        let items_url = format!("{lists_url}/{list_id}/items");
        let client = build_sink_http_client("cloudflare")?;

        Ok(Self {
            client,
            lists_url,
            items_url,
            last_change: Mutex::new(None),
            next_change: Mutex::new(Instant::now()),
            requests: AtomicU64::new(0),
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

    /// What `cmd` puts on the list, and for how many seconds.
    fn target(&self, cmd: &EnforcementCommand) -> Option<(String, u64)> {
        let (target, action_ttl) = match &cmd.action {
            EnforcementAction::DropIp { ip, ttl_secs } => {
                let canon = canonical_ip(*ip);
                if is_allowlisted(&self.allowlist.load(), canon) {
                    return None;
                }
                (canon.to_string(), *ttl_secs)
            }
            EnforcementAction::DropCidr { cidr, ttl_secs } => {
                let canon = canonicalize_net(*cidr).trunc();
                if is_prefix_exempt(&self.allowlist.load(), canon, self.name()) {
                    return None;
                }
                (canon.to_string(), *ttl_secs)
            }
            _ => return None,
        };
        let ttl = effective_ttl_secs(cmd.ttl_secs, Some(action_ttl));
        (ttl > 0).then_some((target, ttl))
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
        Box::pin(async move {
            let mut answers = self.put_on_list(std::slice::from_ref(cmd), PATIENCE).await;
            answers.pop().unwrap_or(Ok(()))
        })
    }

    fn entries(&self) -> Option<&dyn EntryKeeper> {
        Some(self)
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
