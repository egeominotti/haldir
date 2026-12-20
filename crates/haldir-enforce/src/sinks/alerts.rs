use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{EnforcementAction, EnforcementCommand};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde_json::Value;

use crate::sinks::alerts_format::{format_discord, format_ocsf, format_slack, summarize_command};
use crate::sinks::{
    build_sink_http_client, read_redacted_error_preview_multi, sanitize_secrets, validate_http_url,
};
use crate::{EnforceError, Enforcer};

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
    auth_header: Option<HeaderValue>,
    auth_secret: Option<String>,
    auth_header_invalid: bool,
    format: AlertFormat,
}

impl fmt::Debug for AlertSinkEnforcer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertSinkEnforcer")
            .field("webhook_url", &self.redacted_url)
            .field(
                "auth_header",
                &self.auth_secret.as_ref().map(|_| "<redacted>"),
            )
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
            auth_header: None,
            auth_secret: None,
            auth_header_invalid: false,
            format,
        })
    }

    /// Configures an outbound `Authorization` header (e.g. `Splunk <token>`, `Bearer <token>`,
    /// or `ApiKey <key>`) for SIEM/OCSF endpoints. Invalid header bytes fail closed on send.
    pub fn with_auth_header(mut self, header_value: String) -> Self {
        let trimmed = header_value.trim().to_owned();
        if trimmed.is_empty() {
            self.auth_header = None;
            self.auth_secret = None;
            self.auth_header_invalid = false;
            return self;
        }
        match HeaderValue::from_str(&trimmed) {
            Ok(mut val) => {
                val.set_sensitive(true);
                self.auth_header = Some(val);
                self.auth_secret = Some(trimmed);
                self.auth_header_invalid = false;
            }
            Err(_) => {
                self.auth_header = None;
                self.auth_secret = Some(trimmed);
                self.auth_header_invalid = true;
            }
        }
        self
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

    /// Dispatches a synthetic connectivity-check alert and returns the HTTP status code on 2xx.
    pub async fn send_test_alert(&self) -> Result<u16, EnforceError> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let cmd = EnforcementCommand::new(
            EnforcementAction::AuditOnly {
                reason: "haldir test-alert verification".to_owned(),
            },
            None,
            0,
            now_ms,
            0,
        );
        self.send_command_status(&cmd).await
    }

    async fn send_command_status(&self, cmd: &EnforcementCommand) -> Result<u16, EnforceError> {
        if self.auth_header_invalid {
            return Err(EnforceError::InvalidConfig(
                "alert auth header contains invalid HTTP header bytes".to_owned(),
            ));
        }

        let payload = self.build_payload(cmd);
        let body = serde_json::to_vec(&payload)?;
        let secrets = self.redaction_secrets();

        let mut req = self
            .client
            .post(&self.webhook_url)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(auth) = &self.auth_header {
            req = req.header(AUTHORIZATION, auth.clone());
        }

        let resp = req.body(body).send().await.map_err(|err| {
            EnforceError::Transport(sanitize_secrets(&err.to_string(), &secrets))
        })?;

        let status = resp.status();
        if status.is_success() {
            return Ok(status.as_u16());
        }

        let preview = read_redacted_error_preview_multi(resp, &secrets).await;
        Err(EnforceError::WebhookStatus {
            status: status.as_u16(),
            body_preview: preview,
        })
    }

    fn redaction_secrets(&self) -> Vec<&str> {
        let mut secrets = vec![self.webhook_url.as_str()];
        if let Some(auth) = self.auth_secret.as_deref() {
            secrets.push(auth);
        }
        secrets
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
        Box::pin(async move {
            let _ = self.send_command_status(cmd).await?;
            Ok(())
        })
    }
}

fn redact_url_path(url: &reqwest::Url) -> String {
    let host = url.host_str().unwrap_or("<unknown>");
    match url.port() {
        Some(port) => format!("{}://{host}:{port}/<redacted>", url.scheme()),
        None => format!("{}://{host}/<redacted>", url.scheme()),
    }
}
