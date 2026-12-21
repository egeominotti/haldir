use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use arc_swap::ArcSwap;
use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;

use crate::ban_table::{canonicalize_net, is_allowlisted};
use crate::sinks::crowdsec_auth::CrowdSecAuth;
use crate::sinks::{
    build_sink_http_client, effective_ttl_secs, format_rfc3339_utc, validate_http_url,
};
use crate::{EnforceError, Enforcer, encode_hex_lower};

const CROWDSEC_SCENARIO: &str = "haldir/active-deception";

/// Publishes confirmed `DropIp` and IP-scoped `TarpitIp` directives to a CrowdSec LAPI
/// `/v1/alerts` endpoint using either Watcher JWT (`machine_id:password`) or `X-Api-Key` auth.
///
/// NAT-safe: `TarpitIp` directives scoped to `ActorKey::Session` are intentionally skipped so a
/// single session trap never bans an entire shared NAT IP in CrowdSec.
pub struct CrowdSecLapiEnforcer {
    client: reqwest::Client,
    alerts_url: String,
    auth: CrowdSecAuth,
    allowlist: Arc<ArcSwap<Vec<IpNet>>>,
}

impl fmt::Debug for CrowdSecLapiEnforcer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrowdSecLapiEnforcer")
            .field("alerts_url", &self.alerts_url)
            .field("auth_mode", &self.auth.mode_label())
            .field("api_key", &"<redacted>")
            .field("allowlist_len", &self.allowlist.load().len())
            .finish()
    }
}

impl CrowdSecLapiEnforcer {
    /// Validates `lapi_url` and `api_key` and constructs a new [`CrowdSecLapiEnforcer`].
    ///
    /// If `api_key` contains `:` (`machine_id:password`), the enforcer authenticates against
    /// `POST {lapi_url}/v1/watchers/login` and sends `Authorization: Bearer <jwt>` on alerts
    /// (refreshing automatically on HTTP 401). Otherwise it sends `X-Api-Key`.
    pub fn new(
        lapi_url: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Result<Self, EnforceError> {
        let raw_url = lapi_url.into();
        let parsed = validate_http_url(&raw_url, "crowdsec_lapi_url")?;
        let base = parsed.as_str().trim_end_matches('/');
        let alerts_url = format!("{base}/v1/alerts");

        let auth = CrowdSecAuth::parse(base, &api_key.into())?;
        let client = build_sink_http_client("crowdsec")?;
        Ok(Self {
            client,
            alerts_url,
            auth,
            allowlist: Arc::new(ArcSwap::from_pointee(Vec::new())),
        })
    }

    /// Configures defense-in-depth allowlist CIDRs skipped before issuing LAPI requests.
    pub fn with_allowlist(self, allowlist: Vec<IpNet>) -> Self {
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        self.allowlist.store(Arc::new(normalized));
        self
    }

    async fn send_command(&self, cmd: &EnforcementCommand) -> Result<(), EnforceError> {
        let (source_scope, decision_scope, value_str, ttl_secs) = match &cmd.action {
            EnforcementAction::DropIp { ip, ttl_secs } => {
                let canon = canonical_ip(*ip);
                if is_allowlisted(&self.allowlist.load(), canon) {
                    return Ok(());
                }
                (
                    "ip",
                    "Ip",
                    canon.to_string(),
                    effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)),
                )
            }
            EnforcementAction::DropCidr { cidr, ttl_secs }
            | EnforcementAction::TarpitCidr { cidr, ttl_secs } => {
                let canon = canonicalize_net(*cidr).trunc();
                if self.allowlist.load().iter().any(|a| a.contains(&canon)) {
                    return Ok(());
                }
                (
                    "range",
                    "Range",
                    canon.to_string(),
                    effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)),
                )
            }
            EnforcementAction::TarpitIp {
                actor: ActorKey::Ip(ip),
                ttl_secs,
            } => {
                let canon = canonical_ip(*ip);
                if is_allowlisted(&self.allowlist.load(), canon) {
                    return Ok(());
                }
                (
                    "ip",
                    "Ip",
                    canon.to_string(),
                    effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)),
                )
            }
            // NAT-safe: never ban an entire shared NAT IP for a session-scoped tarpit or
            // non-IP workload/credential/audit directive.
            _ => return Ok(()),
        };
        if ttl_secs == 0 {
            return Ok(());
        }

        let duration = format!("{ttl_secs}s");
        let start_at = format_rfc3339_utc(cmd.created_at_ms);
        let stop_at =
            format_rfc3339_utc(cmd.created_at_ms.saturating_add(ttl_secs.saturating_mul(1000)));
        let key_prefix = encode_hex_lower(&cmd.idempotency_key[..8]);
        let message = format!(
            "haldir:{key_prefix} action={} target={value_str}",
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
                "scope": source_scope,
                "value": value_str,
            },
            "decisions": [{
                "origin": "haldir",
                "type": "ban",
                "scope": decision_scope,
                "value": value_str,
                "duration": duration,
                "scenario": CROWDSEC_SCENARIO,
            }],
        }]);
        let body = serde_json::to_vec(&payload)?;

        self.auth
            .post_alerts(&self.client, &self.alerts_url, body)
            .await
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

    fn replace_allowlist(&self, allowlist: &[IpNet]) {
        let normalized: Vec<IpNet> = allowlist.iter().copied().map(canonicalize_net).collect();
        self.allowlist.store(Arc::new(normalized));
    }
}
