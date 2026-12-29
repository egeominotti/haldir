use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use arc_swap::ArcSwap;
use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;
use reqwest::Method;
use tracing::warn;

use crate::ban_table::{canonicalize_net, is_allowlisted, is_prefix_exempt};
use crate::sinks::crowdsec_auth::CrowdSecAuth;
use crate::sinks::{
    build_sink_http_client, effective_ttl_secs, format_rfc3339_utc, validate_http_url,
};
use crate::{EnforceError, Enforcer, EntryKeeper, encode_hex_lower};

#[path = "crowdsec_release.rs"]
mod release;

const CROWDSEC_SCENARIO: &str = "haldir/active-deception";

/// Publishes confirmed `DropIp` and IP-scoped `TarpitIp` directives to a CrowdSec LAPI
/// `/v1/alerts` endpoint using either Watcher JWT (`machine_id:password`) or `X-Api-Key` auth.
///
/// NAT-safe: `TarpitIp` directives scoped to `ActorKey::Session` are intentionally skipped so a
/// single session trap never bans an entire shared NAT IP in CrowdSec.
pub struct CrowdSecLapiEnforcer {
    client: reqwest::Client,
    alerts_url: String,
    decisions_url: String,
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
        let decisions_url = format!("{base}/v1/decisions");

        let auth = CrowdSecAuth::parse(base, &api_key.into())?;
        if auth.mode_label() == "api_key" {
            warn!(
                "CrowdSec credentials are a plain API key. CrowdSec is expected to accept alerts from machines only, so bans may not reach it: use `machine_id:password` from `cscli machines add`"
            );
        }
        let client = build_sink_http_client("crowdsec")?;
        Ok(Self {
            client,
            alerts_url,
            decisions_url,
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

    /// The decision that `cmd` causes: its scope, its value and its time in seconds.
    fn decision(&self, cmd: &EnforcementCommand) -> Option<(&'static str, String, u64)> {
        let (scope, value, ttl_secs) = match &cmd.action {
            EnforcementAction::DropIp { ip, ttl_secs } => {
                let canon = canonical_ip(*ip);
                if is_allowlisted(&self.allowlist.load(), canon) {
                    return None;
                }
                (
                    "Ip",
                    canon.to_string(),
                    effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)),
                )
            }
            EnforcementAction::DropCidr { cidr, ttl_secs }
            | EnforcementAction::TarpitCidr { cidr, ttl_secs } => {
                let canon = canonicalize_net(*cidr).trunc();
                if is_prefix_exempt(&self.allowlist.load(), canon, self.name()) {
                    return None;
                }
                (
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
                    return None;
                }
                (
                    "Ip",
                    canon.to_string(),
                    effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)),
                )
            }
            // NAT-safe: never ban an entire shared NAT IP for a session-scoped tarpit or
            // non-IP workload/credential/audit directive.
            _ => return None,
        };
        (ttl_secs > 0).then_some((scope, value, ttl_secs))
    }

    async fn send_command(&self, cmd: &EnforcementCommand) -> Result<(), EnforceError> {
        let Some((decision_scope, value_str, ttl_secs)) = self.decision(cmd) else {
            return Ok(());
        };

        let duration = format!("{ttl_secs}s");
        let start_at = format_rfc3339_utc(cmd.created_at_ms);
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
            // LAPI ends the decision at `stop_at` + `duration`.
            "stop_at": start_at,
            "capacity": 1,
            "leakspeed": "0",
            "simulated": false,
            "events": [],
            "source": {
                "scope": decision_scope.to_ascii_lowercase(),
                "value": value_str,
            },
            "decisions": [{
                // `cscli decisions list` of CrowdSec 1.4 hides the decisions of any other origin.
                "origin": "crowdsec",
                "type": "ban",
                "scope": decision_scope,
                "value": value_str,
                "duration": duration,
                "scenario": CROWDSEC_SCENARIO,
            }],
        }]);
        let body = serde_json::to_vec(&payload)?;

        self.auth.send(&self.client, &Method::POST, &self.alerts_url, body).await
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

    fn entries(&self) -> Option<&dyn EntryKeeper> {
        Some(self)
    }

    fn replace_allowlist(&self, allowlist: &[IpNet]) {
        let normalized: Vec<IpNet> = allowlist.iter().copied().map(canonicalize_net).collect();
        self.allowlist.store(Arc::new(normalized));
    }
}
