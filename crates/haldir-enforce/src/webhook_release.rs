//! Opt-in signed webhook unban notifications (`enforce.webhook_send_unbans = true`).

use std::future::Future;
use std::pin::Pin;

use haldir_core::EnforcementCommand;
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::WebhookEnforcer;
use crate::entries::{EntryKeeper, Release, StillBanned, banned_target};
use crate::{EnforceError, encode_hex_lower};

#[derive(Serialize)]
struct WebhookUnbanPayload<'a> {
    event: &'static str,
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    reason: &'a str,
}

impl EntryKeeper for WebhookEnforcer {
    fn keeps(&self, cmd: &EnforcementCommand) -> bool {
        banned_target(&cmd.action).is_some()
    }

    fn batch(&self) -> usize {
        50
    }

    fn release<'a>(
        &'a self,
        releases: &'a [Release],
    ) -> Pin<Box<dyn Future<Output = Result<StillBanned, EnforceError>> + Send + 'a>> {
        Box::pin(async move {
            for release in releases {
                if !release.unban {
                    continue;
                }
                let net = release.target;
                let target = net.to_string();
                let ip = (net.prefix_len() == net.max_prefix_len())
                    .then(|| net.addr().to_string());
                let payload = WebhookUnbanPayload {
                    event: "unban",
                    target: target.clone(),
                    ip,
                    reason: "operator_unban",
                };
                let body = serde_json::to_vec(&payload)?;
                let mut h = Sha256::new();
                h.update(b"haldir-webhook-unban-v1\0");
                h.update(target.as_bytes());
                let idem_key = encode_hex_lower(&h.finalize());
                self.post_signed_json(body, &idem_key).await?;
            }
            Ok(Vec::new())
        })
    }
}
