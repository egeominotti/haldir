use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use reqwest::header::{CONTENT_TYPE, HeaderValue};
use serde_json::{Value, json};

use crate::sinks::{
    build_sink_http_client, effective_ttl_secs, format_rfc3339_utc, read_redacted_error_preview,
    sanitize_secret, validate_http_url,
};
use crate::{EnforceError, Enforcer, encode_hex_lower};

/// Wire payload format emitted by [`AlertSinkEnforcer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertFormat {
    Slack,
    Discord,
    Ocsf,
}

impl AlertFormat {
    /// Parses a declarative format name (`"slack"`, `"discord"`, or `"ocsf"`).
    pub fn parse(raw: &str) -> Result<Self, EnforceError> {
        match raw.trim() {
            "slack" => Ok(Self::Slack),
            "discord" => Ok(Self::Discord),
            "ocsf" => Ok(Self::Ocsf),
            other => Err(EnforceError::InvalidConfig(format!(
                "unsupported alert format '{other}' (expected \"slack\", \"discord\", or \"ocsf\")"
            ))),
        }
    }

    /// Returns the canonical lowercase string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Ocsf => "ocsf",
        }
    }
}

/// Outbound Slack, Discord, or OCSF v1.1 Detection Finding webhook driver.
pub struct AlertSinkEnforcer {
    client: reqwest::Client,
    webhook_url: String,
    redacted_url: String,
    format: AlertFormat,
}

impl fmt::Debug for AlertSinkEnforcer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertSinkEnforcer")
            .field("webhook_url", &self.redacted_url)
            .field("format", &self.format)
            .finish()
    }
}

impl AlertSinkEnforcer {
    /// Validates `webhook_url` and constructs a new [`AlertSinkEnforcer`].
    pub fn new(webhook_url: impl Into<String>, format: AlertFormat) -> Result<Self, EnforceError> {
        let raw = webhook_url.into();
        let parsed = validate_http_url(&raw, "alert_webhook_url")?;
        let redacted_url = redact_url_path(&parsed);
        let client = build_sink_http_client("alert_sink")?;

        Ok(Self {
            client,
            webhook_url: parsed.to_string(),
            redacted_url,
            format,
        })
    }

    /// Formats `cmd` into the configured Slack, Discord, or OCSF v1.1 JSON payload.
    pub fn build_payload(&self, cmd: &EnforcementCommand) -> Value {
        let summary = summarize_command(cmd);
        match self.format {
            AlertFormat::Slack => format_slack(&summary),
            AlertFormat::Discord => format_discord(&summary, cmd.created_at_ms),
            AlertFormat::Ocsf => format_ocsf(&summary, cmd.created_at_ms),
        }
    }

    async fn send_command(&self, cmd: &EnforcementCommand) -> Result<(), EnforceError> {
        let payload = self.build_payload(cmd);
        let body = serde_json::to_vec(&payload)?;

        let resp = self
            .client
            .post(&self.webhook_url)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(body)
            .send()
            .await
            .map_err(|err| {
                EnforceError::Transport(sanitize_secret(&err.to_string(), &self.webhook_url))
            })?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }

        let preview = read_redacted_error_preview(resp, &self.webhook_url).await;
        Err(EnforceError::WebhookStatus {
            status: status.as_u16(),
            body_preview: preview,
        })
    }
}

impl Enforcer for AlertSinkEnforcer {
    fn name(&self) -> &'static str {
        "alert_sink"
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(self.send_command(cmd))
    }
}

struct CommandSummary {
    action: &'static str,
    disposition: &'static str,
    target: String,
    src_ip: Option<IpAddr>,
    ttl_secs: u64,
    severity_id: u8,
    discord_color: u32,
    idem_hex: String,
    idem_prefix: String,
}

fn summarize_command(cmd: &EnforcementCommand) -> CommandSummary {
    let idem_hex = encode_hex_lower(&cmd.idempotency_key);
    let idem_prefix = encode_hex_lower(&cmd.idempotency_key[..8]);
    let (action, disposition, target, src_ip, ttl_secs, severity_id, discord_color) =
        match &cmd.action {
            EnforcementAction::DropIp { ip, ttl_secs } => {
                let ip = canonical_ip(*ip);
                ("drop_ip", "Blocked", ip.to_string(), Some(ip), effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)), 4, 0x00E7_4C3C)
            }
            EnforcementAction::TarpitIp { actor, ttl_secs } => (
                "tarpit_ip", "Tarpitted", describe_actor(actor), actor.ip(),
                effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)), 3, 0x00F3_9C12,
            ),
            EnforcementAction::RevokeCredential { canary_id, .. } => (
                "revoke_credential", "Revoked", format!("canary:{}", encode_hex_lower(&canary_id.0)),
                None, cmd.ttl_secs, 3, 0x00F3_9C12,
            ),
            EnforcementAction::IsolateWorkload { cluster, namespace, pod, pod_ip } => (
                "isolate_workload", "Isolated", format!("{cluster}/{namespace}/{pod}"),
                pod_ip.map(canonical_ip), cmd.ttl_secs, 4, 0x00E7_4C3C,
            ),
            EnforcementAction::AuditOnly { reason } => (
                "audit_only", "Logged", reason.clone(), None, cmd.ttl_secs, 1, 0x0034_98DB,
            ),
        };
    CommandSummary { action, disposition, target, src_ip, ttl_secs, severity_id, discord_color, idem_hex, idem_prefix }
}

fn describe_actor(actor: &ActorKey) -> String {
    match actor {
        ActorKey::Ip(ip) => canonical_ip(*ip).to_string(),
        ActorKey::Session { ip, fingerprint } => {
            format!("{} (session:{})", canonical_ip(*ip), encode_hex_lower(&fingerprint[..4]))
        }
        ActorKey::Workload { cluster, namespace, pod, .. } => format!("{cluster}/{namespace}/{pod}"),
    }
}

fn format_slack(s: &CommandSummary) -> Value {
    let text = format!(
        "Haldir enforcement: {} on {} (ttl={}s, key={})",
        s.action, s.target, s.ttl_secs, s.idem_prefix
    );
    json!({
        "text": text,
        "blocks": [
            { "type": "section", "text": { "type": "mrkdwn", "text": format!("*Haldir Enforcement: `{}`*", s.action) } },
            { "type": "section", "fields": [
                { "type": "mrkdwn", "text": format!("*Action:*\n`{}`", s.action) },
                { "type": "mrkdwn", "text": format!("*Target:*\n`{}`", s.target) },
                { "type": "mrkdwn", "text": format!("*TTL:*\n`{}s`", s.ttl_secs) },
                { "type": "mrkdwn", "text": format!("*Idempotency Key:*\n`{}`", s.idem_prefix) }
            ]}
        ]
    })
}

fn format_discord(s: &CommandSummary, created_at_ms: u64) -> Value {
    json!({
        "content": format!("Haldir enforcement: {} on {} (ttl={}s)", s.action, s.target, s.ttl_secs),
        "embeds": [{
            "title": "Haldir Enforcement",
            "color": s.discord_color,
            "fields": [
                { "name": "Action", "value": s.action, "inline": true },
                { "name": "Target", "value": s.target, "inline": true },
                { "name": "TTL", "value": format!("{}s", s.ttl_secs), "inline": true },
                { "name": "Idempotency Key", "value": s.idem_prefix, "inline": false }
            ],
            "timestamp": format_rfc3339_utc(created_at_ms),
        }]
    })
}

fn format_ocsf(s: &CommandSummary, created_at_ms: u64) -> Value {
    let src_endpoint = s.src_ip.map_or_else(|| json!({}), |ip| json!({ "ip": ip.to_string() }));
    json!({
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": s.severity_id,
        "time": created_at_ms,
        "metadata": {
            "product": { "name": "Haldir", "vendor_name": "Haldir" },
            "version": "1.1.0"
        },
        "finding_info": {
            "uid": s.idem_hex,
            "title": format!("Haldir Enforcement: {}", s.action),
        },
        "src_endpoint": src_endpoint,
        "action": s.action,
        "disposition": s.disposition,
    })
}

fn redact_url_path(url: &reqwest::Url) -> String {
    let host = url.host_str().unwrap_or("<unknown>");
    match url.port() {
        Some(port) => format!("{}://{host}:{port}/<redacted>", url.scheme()),
        None => format!("{}://{host}/<redacted>", url.scheme()),
    }
}
