//! Taking addresses off the Cloudflare list, which has no expiry of its own.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::time::Duration;

use haldir_core::EnforcementCommand;
use ipnet::IpNet;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use reqwest::{RequestBuilder, StatusCode, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tracing::warn;

use super::{CloudflareListEnforcer, ITEM_MARK, validate_id_segment};
use crate::EnforceError;
use crate::ban_table::canonicalize_net;
use crate::entries::{EntryKeeper, Release, StillBanned};
use crate::sinks::{read_redacted_error_preview, sanitize_secret};
use crate::worker::current_unix_ms;

const ITEMS_PER_PAGE: &str = "500";
/// More items than a list can have, in case the service keeps returning the same cursor.
const MAX_PAGES: usize = 1_000;
const ITEMS_PER_DELETE: usize = 1_000;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// How long to wait for a change of the list before asking again: at first, and at most.
const OPERATION_POLL: Duration = Duration::from_millis(250);
const MAX_OPERATION_POLL: Duration = Duration::from_secs(5);
/// Cloudflare refuses everything for five minutes after 1,200 requests in five minutes, new bans
/// included. Removing ended bans, which reads the whole list, takes no more than half of that.
const MS_PER_REQUEST: u64 = 500;
const MAX_PAUSE: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
struct Reply<T> {
    result: Option<T>,
    result_info: Option<ResultInfo>,
}

#[derive(Deserialize)]
struct ResultInfo {
    cursors: Option<Cursors>,
}

#[derive(Deserialize)]
struct Cursors {
    after: Option<String>,
}

#[derive(Deserialize)]
struct Item {
    id: String,
    ip: Option<String>,
    comment: Option<String>,
}

#[derive(Deserialize)]
struct Operation {
    operation_id: Option<String>,
    status: Option<String>,
    error: Option<String>,
}

impl CloudflareListEnforcer {
    /// The list changes some time after a request for it was accepted. Remembers the operation, so
    /// that a release does not look for an item that is still on its way.
    pub(super) async fn remember_operation(&self, accepted: reqwest::Response) {
        let reply = self.read_json::<Reply<Operation>>(accepted).await.ok();
        let id = reply.and_then(|reply| reply.result?.operation_id);
        *self.operation.lock().unwrap_or_else(PoisonError::into_inner) =
            id.and_then(|id| validate_id_segment(&id, "operation_id").ok());
    }

    /// Waits for the last change of the list. Returns why it failed, if it did.
    async fn last_operation_failed(&self) -> Result<Option<String>, EnforceError> {
        let mut poll = OPERATION_POLL;
        loop {
            let id = self.operation.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let Some(id) = id else { return Ok(None) };
            let request = self.client.get(format!("{}/bulk_operations/{id}", self.lists_url));
            let operation = match self.send(request).await {
                Ok(resp) => self.read_json::<Reply<Operation>>(resp).await?.result,
                // Finished operations are not kept for ever.
                Err(EnforceError::WebhookStatus { status, .. }) if status == StatusCode::NOT_FOUND.as_u16() => None,
                Err(err) => return Err(err),
            };
            let status = operation.as_ref().and_then(|op| op.status.as_deref());
            if matches!(status, Some("pending" | "running")) {
                tokio::time::sleep(poll).await;
                poll = poll.saturating_mul(2).min(MAX_OPERATION_POLL);
                continue;
            }
            let failed = status == Some("failed");
            *self.operation.lock().unwrap_or_else(PoisonError::into_inner) = None;
            return Ok(failed.then(|| operation.and_then(|op| op.error).unwrap_or_default()));
        }
    }

    async fn release_items(&self, releases: &[Release]) -> Result<StillBanned, EnforceError> {
        // Usually a ban, for which there was no room on the list.
        if let Some(reason) = self.last_operation_failed().await? {
            warn!(reason = %sanitize_secret(&reason, &self.api_token), "Cloudflare accepted a change of the list and did not carry it out: the last ban is in force here, but not at Cloudflare");
        }
        let targets: HashMap<IpNet, bool> = releases.iter().map(|r| (r.target, r.unban)).collect();
        let (ids, kept) = self.find_items(&targets).await?;
        for ids in ids.chunks(ITEMS_PER_DELETE) {
            let items: Vec<_> = ids.iter().map(|id| serde_json::json!({ "id": id })).collect();
            let body = serde_json::to_vec(&serde_json::json!({ "items": items }))?;
            let request = self.client.delete(&self.items_url);
            let request = request.header(CONTENT_TYPE, HeaderValue::from_static("application/json")).body(body);
            self.remember_operation(self.send(request).await?).await;
            if let Some(reason) = self.last_operation_failed().await? {
                return Err(EnforceError::Transport(format!("Cloudflare did not remove the items: {reason}")));
            }
        }
        Ok(kept)
    }

    /// The items of Haldir for `targets`, whose value tells an unban from a ban that ended: the ids of
    /// those that have to go, and the targets of the others with the end of their ban.
    async fn find_items(
        &self,
        targets: &HashMap<IpNet, bool>,
    ) -> Result<(Vec<String>, StillBanned), EnforceError> {
        let now_ms = current_unix_ms();
        let (mut found, mut kept) = (Vec::new(), Vec::new());
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut url = Url::parse(&self.items_url)
                .map_err(|err| EnforceError::InvalidConfig(format!("invalid Cloudflare items URL: {err}")))?;
            url.query_pairs_mut().append_pair("per_page", ITEMS_PER_PAGE);
            if let Some(cursor) = &cursor {
                url.query_pairs_mut().append_pair("cursor", cursor);
            }
            let page: Reply<Vec<Item>> = self.read_json(self.send(self.client.get(url)).await?).await?;
            let items = page.result.unwrap_or_default();
            for item in items {
                match banned_until_ms(&item, targets) {
                    Some((target, until_ms)) if until_ms > now_ms => kept.push((target, until_ms)),
                    Some(_) => found.push(item.id),
                    None => {}
                }
            }
            cursor = page.result_info.and_then(|info| info.cursors?.after).filter(|after| !after.is_empty());
            if cursor.is_none() {
                break;
            }
        }
        Ok((found, kept))
    }

    pub(super) async fn send(&self, request: RequestBuilder) -> Result<reqwest::Response, EnforceError> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let resp = request
            .header(AUTHORIZATION, self.auth_header.clone())
            .send()
            .await
            .map_err(|err| EnforceError::Transport(sanitize_secret(&err.to_string(), &self.api_token)))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let body_preview = read_redacted_error_preview(resp, &self.api_token).await;
        Err(EnforceError::WebhookStatus { status: status.as_u16(), body_preview })
    }

    async fn read_json<T: DeserializeOwned>(&self, mut resp: reqwest::Response) -> Result<T, EnforceError> {
        let failed = |reason: String| EnforceError::Transport(sanitize_secret(&reason, &self.api_token));
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| failed(err.to_string()))? {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(failed(format!("Cloudflare response exceeded {MAX_RESPONSE_BYTES} bytes")));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&body)?)
    }
}

/// If Haldir made `item`, by its comment, for one of `targets`: which, and the time from which it has
/// to go, 0 after an unban. Nodes that share the list replace each other's items, so one with a later
/// end belongs to a ban that is in force elsewhere. It goes then, should that node not remove it.
fn banned_until_ms(item: &Item, targets: &HashMap<IpNet, bool>) -> Option<(IpNet, u64)> {
    let comment = item.comment.as_deref().filter(|comment| comment.starts_with(ITEM_MARK))?;
    let ip = item.ip.as_deref()?;
    let net = ip.parse::<IpNet>().ok().or_else(|| ip.parse::<IpAddr>().ok().map(IpNet::from))?;
    let target = canonicalize_net(net).trunc();
    let unban = *targets.get(&target)?;
    let until_secs = comment.split(' ').find_map(|part| part.strip_prefix("until=")?.parse::<u64>().ok());
    Some((target, until_secs.filter(|_| !unban).map_or(0, |until| until.saturating_mul(1_000))))
}

impl EntryKeeper for CloudflareListEnforcer {
    fn is_lasting(&self) -> bool {
        true
    }

    fn pause(&self) -> Duration {
        let spent = self.requests.swap(0, Ordering::Relaxed).saturating_mul(MS_PER_REQUEST);
        Duration::from_millis(spent).clamp(Duration::from_secs(1), MAX_PAUSE)
    }

    fn keeps(&self, cmd: &EnforcementCommand) -> bool {
        self.target(cmd).is_some()
    }

    fn release<'a>(
        &'a self,
        releases: &'a [Release],
    ) -> Pin<Box<dyn Future<Output = Result<StillBanned, EnforceError>> + Send + 'a>> {
        Box::pin(self.release_items(releases))
    }
}
