use std::fmt;
use std::future::Future;
use std::pin::Pin;

use haldir_core::{EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;
use reqwest::header::{CONTENT_TYPE, HeaderValue};

use crate::ban_table::{canonicalize_net, is_allowlisted};
use crate::sinks::{
    build_sink_http_client, effective_ttl_secs, format_rfc3339_utc, read_redacted_error_preview,
    sanitize_secret, validate_http_url,
};
use crate::{EnforceError, Enforcer, encode_hex_lower};

const CROWDSEC_SCENARIO: &str = "haldir/active-deception";

/// Publishes confirmed `DropIp` and IP-backed `TarpitIp` directives to a CrowdSec LAPI `/v1/alerts` endpoint.
pub struct CrowdSecLapiEnforcer {
    client: reqwest::Client,
    alerts_url: String,
    api_key: String,
    api_key_header: HeaderValue,
    allowlist: Vec<IpNet>,
}

impl fmt::Debug for CrowdSecLapiEnforcer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrowdSecLapiEnforcer")
            .field("alerts_url", &self.alerts_url)
            .field("api_key", &"<redacted>")
            .field("allowlist_len", &self.allowlist.len())
            .finish()
    }
}

impl CrowdSecLapiEnforcer {
    /// Validates `lapi_url` and `api_key` and constructs a new [`CrowdSecLapiEnforcer`].
    pub fn new(
        lapi_url: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Result<Self, EnforceError> {
        let raw_url = lapi_url.into();
        let parsed = validate_http_url(&raw_url, "crowdsec_lapi_url")?;
        let base = parsed.as_str().trim_end_matches('/');
        let alerts_url = format!("{base}/v1/alerts");

        let api_key = api_key.into().trim().to_owned();
        if api_key.is_empty() {
            return Err(EnforceError::InvalidConfig(
                "crowdsec api key must not be empty".to_owned(),
            ));
        }

        let mut api_key_header = HeaderValue::from_str(&api_key).map_err(|_| {
            EnforceError::InvalidConfig(
                "crowdsec api key contains invalid HTTP header bytes".to_owned(),
            )
        })?;
        api_key_header.set_sensitive(true);

        let client = build_sink_http_client("crowdsec")?;
        Ok(Self {
            client,
            alerts_url,
            api_key,
            api_key_header,
            allowlist: Vec::new(),
        })
    }

    /// Configures defense-in-depth allowlist CIDRs skipped before issuing LAPI requests.
    pub fn with_allowlist(mut self, allowlist: Vec<IpNet>) -> Self {
        self.allowlist = allowlist.into_iter().map(canonicalize_net).collect();
        self
    }

    async fn send_command(&self, cmd: &EnforcementCommand) -> Result<(), EnforceError> {
        let (ip, ttl_secs) = match &cmd.action {
            EnforcementAction::DropIp { ip, ttl_secs } => (
                canonical_ip(*ip),
                effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)),
            ),
            EnforcementAction::TarpitIp { actor, ttl_secs } => {
                let Some(ip) = actor.ip() else {
                    return Ok(());
                };
                (ip, effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)))
            }
            _ => return Ok(()),
        };
        if is_allowlisted(&self.allowlist, ip) {
            return Ok(());
        }

        let ip_str = ip.to_string();
        let duration = format!("{ttl_secs}s");
        let start_at = format_rfc3339_utc(cmd.created_at_ms);
        let stop_at =
            format_rfc3339_utc(cmd.created_at_ms.saturating_add(ttl_secs.saturating_mul(1000)));
        let key_prefix = encode_hex_lower(&cmd.idempotency_key[..8]);
        let message = format!(
            "haldir:{key_prefix} action={} ip={ip_str}",
            cmd.action.discriminant()
        );

        let payload = serde_json::json!([{
            "scenario": CROWDSEC_SCENARIO,
            "scenario_hash": "",
            "scenario_version": "0.1",
            "message": message,
            "events_count": 1,
            "start_at": start_at,
            "stop_at": stop_at,
            "capacity": 1,
            "leaked": false,
            "simulated": false,
            "events": [],
            "source": {
                "scope": "ip",
                "value": ip_str,
            },
            "decisions": [{
                "origin": "haldir",
                "type": "ban",
                "scope": "Ip",
                "value": ip_str,
                "duration": duration,
                "scenario": CROWDSEC_SCENARIO,
            }],
        }]);
        let body = serde_json::to_vec(&payload)?;

        let resp = self
            .client
            .post(&self.alerts_url)
            .header("X-Api-Key", self.api_key_header.clone())
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(body)
            .send()
            .await
            .map_err(|err| {
                EnforceError::Transport(sanitize_secret(&err.to_string(), &self.api_key))
            })?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }

        let preview = read_redacted_error_preview(resp, &self.api_key).await;
        Err(EnforceError::WebhookStatus {
            status: status.as_u16(),
            body_preview: preview,
        })
    }
}

impl Enforcer for CrowdSecLapiEnforcer {
    fn name(&self) -> &'static str {
        "crowdsec_lapi"
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(self.send_command(cmd))
    }
}
