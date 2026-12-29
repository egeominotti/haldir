//! Taking addresses off the Cloudflare list, which has no expiry of its own.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::time::Duration;

use haldir_core::EnforcementCommand;
use ipnet::IpNet;
use reqwest::header::AUTHORIZATION;
use reqwest::{Method, RequestBuilder, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::time::Instant;

use super::{CloudflareListEnforcer, ITEM_MARK, PATIENCE};
use crate::EnforceError;
use crate::ban_table::canonicalize_net;
use crate::entries::{Answers, EntryKeeper, Release, StillBanned};
use crate::sinks::{read_redacted_error_preview, sanitize_secret};
use crate::worker::current_unix_ms;

const ITEMS_PER_PAGE: &str = "500";
/// More items than a list can have, in case the service keeps returning the same cursor.
const MAX_PAGES: usize = 1_000;
const ITEMS_PER_DELETE: usize = 1_000;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Cloudflare refuses everything for five minutes after 1,200 requests in five minutes, new bans
/// included. Removing ended bans, which reads the whole list, takes no more than half of that.
const MS_PER_REQUEST: u64 = 500;
const MAX_PAUSE: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
pub(super) struct Reply<T> {
    pub(super) result: Option<T>,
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

impl CloudflareListEnforcer {
    async fn release_items(&self, releases: &[Release]) -> Result<StillBanned, EnforceError> {
        let until = Instant::now() + PATIENCE;
        // Usually a ban, for which there was no room on the list.
        if let Some((_, Err(reason))) = self.finish_change(until).await? {
            self.warn_of_lost_bans(&reason);
        }
        let targets: HashMap<IpNet, bool> = releases.iter().map(|r| (r.target, r.unban)).collect();
        let (ids, kept) = self.find_items(&targets).await?;
        for ids in ids.chunks(ITEMS_PER_DELETE) {
            let items: Vec<_> = ids.iter().map(|id| serde_json::json!({ "id": id })).collect();
            let body = serde_json::to_vec(&serde_json::json!({ "items": items }))?;
            let until = Instant::now() + PATIENCE;
            self.change(Method::DELETE, body, Vec::new(), until).await?;
            if let Some((_, Err(reason))) = self.finish_change(until).await? {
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

    pub(super) async fn read_json<T: DeserializeOwned>(&self, mut resp: reqwest::Response) -> Result<T, EnforceError> {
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

    fn takes_many(&self) -> bool {
        true
    }

    fn tell_all<'a>(&'a self, cmds: &'a [EnforcementCommand], within: Duration) -> Answers<'a> {
        Box::pin(self.put_on_list(cmds, within))
    }

    fn release<'a>(
        &'a self,
        releases: &'a [Release],
    ) -> Pin<Box<dyn Future<Output = Result<StillBanned, EnforceError>> + Send + 'a>> {
        Box::pin(self.release_items(releases))
    }
}
