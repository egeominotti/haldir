//! Changing the Cloudflare list. Each change is an operation that ends some time after the request for it
//! was accepted, well or badly, and until then Cloudflare refuses every other change of the account. So
//! all bans that are due go into one request, and the next one waits for its end.

use std::collections::{HashMap, VecDeque};
use std::sync::PoisonError;
use std::time::Duration;

use haldir_core::EnforcementCommand;
use reqwest::header::{CONTENT_TYPE, HeaderValue};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::Instant;
use tracing::warn;

use super::release::Reply;
use super::{CloudflareListEnforcer, ITEM_MARK, validate_id_segment};
use crate::sinks::sanitize_secret;
use crate::{EnforceError, encode_hex_lower};

const ITEMS_PER_CHANGE: usize = 1_000;
/// How long to wait for a change of the list before asking again: at first, and at most.
const FIRST_POLL: Duration = Duration::from_millis(250);
const MAX_POLL: Duration = Duration::from_secs(5);
/// Bans that come one by one share a change every second. Each takes a few requests, and 1,200 in five
/// minutes are the limit for everything.
const CHANGE_EVERY: Duration = Duration::from_secs(1);

/// Names a command: its key and creation time.
type Key = ([u8; 32], u64);
/// The bans of a change that has ended, and why it failed if it did.
type Finished = (Vec<Key>, Result<(), String>);

pub(super) struct Change {
    operation: String,
    /// The bans it puts on the list.
    bans: Vec<Key>,
}

/// An item to put on the list, and the commands that ask for it, as places in the slice of them.
struct NewItem {
    json: Value,
    until: u64,
    asked_by: Vec<usize>,
}

#[derive(Deserialize)]
struct Operation {
    operation_id: Option<String>,
    status: Option<String>,
    error: Option<String>,
}

const fn key(cmd: &EnforcementCommand) -> Key {
    (cmd.idempotency_key, cmd.created_at_ms)
}

impl CloudflareListEnforcer {
    /// See [`EntryKeeper::tell_all`](crate::EntryKeeper::tell_all). A ban counts as delivered when the
    /// operation that puts it on the list has completed.
    pub(super) async fn put_on_list(
        &self,
        cmds: &[EnforcementCommand],
        within: Duration,
    ) -> Vec<Result<(), EnforceError>> {
        let (until, wait_until) = (Instant::now() + within, Instant::now() + within / 3);
        let mut answers: Vec<Option<Result<(), EnforceError>>> =
            cmds.iter().map(|cmd| self.target(cmd).is_none().then_some(Ok(()))).collect();
        if answers.iter().all(Option::is_some) {
            return answers.into_iter().flatten().collect();
        }

        // An earlier change may carry some of these.
        match self.finish_change(wait_until).await {
            Ok(Some((bans, result))) => {
                for (_, answer) in cmds.iter().zip(&mut answers).filter(|(cmd, _)| bans.contains(&key(cmd))) {
                    *answer = Some(result.clone().map_err(|reason| not_put(&reason)));
                }
                if let Err(reason) = &result
                    && bans.iter().any(|ban| !cmds.iter().any(|cmd| key(cmd) == *ban))
                {
                    self.warn_of_lost_bans(reason);
                }
            }
            Ok(None) => {}
            Err(err) => {
                return answers.into_iter().map(|answer| answer.unwrap_or_else(|| Err(again(&err)))).collect();
            }
        }

        let mut open = self.new_items(cmds, &answers);
        while let Some(mut items) = open.pop_front() {
            if Instant::now() >= until {
                break;
            }
            let bans = items.iter().flat_map(|item| &item.asked_by).filter_map(|at| cmds.get(*at)).map(key).collect();
            let put = tokio::time::timeout_at(until, self.put(&items, bans, wait_until)).await;
            let result = match put.unwrap_or_else(|_| Err(EnforceError::TimedOut(within.as_millis()))) {
                Ok(()) => match self.finish_change(until).await {
                    Ok(Some((_, Err(reason)))) => Err(not_put(&reason)),
                    Ok(_) => Ok(()),
                    Err(err) => Err(err),
                },
                // One of them may be to blame, for example a network that is too large for Cloudflare.
                Err(err) if items.len() > 1 && is_about_items(&err) => {
                    let half = items.split_off(items.len() / 2);
                    open.push_front(half);
                    open.push_front(items);
                    continue;
                }
                Err(err) => Err(err),
            };
            for at in items.iter().flat_map(|item| &item.asked_by) {
                if let Some(answer) = answers.get_mut(*at) {
                    *answer = Some(result.as_ref().copied().map_err(again));
                }
            }
            // The others have the same to expect.
            if result.as_ref().is_err_and(|err| !is_about_items(err)) {
                break;
            }
        }
        let no_time = || Err(EnforceError::TryLater("Cloudflare is still at work on other bans".to_owned()));
        answers.into_iter().map(|answer| answer.unwrap_or_else(no_time)).collect()
    }

    /// The items for those of `cmds` without an answer, in as many parts as there have to be requests.
    /// An address is on the list once, so of several bans the one that ends last counts.
    fn new_items<T>(&self, cmds: &[EnforcementCommand], answers: &[Option<T>]) -> VecDeque<Vec<NewItem>> {
        let mut places: HashMap<String, usize> = HashMap::new();
        let mut items: Vec<NewItem> = Vec::new();
        for (at, (cmd, _)) in cmds.iter().zip(answers).enumerate().filter(|(_, (_, answer))| answer.is_none()) {
            let Some((target, ttl)) = self.target(cmd) else { continue };
            let until = (cmd.created_at_ms / 1_000).saturating_add(ttl);
            let mark = encode_hex_lower(&cmd.idempotency_key[..8]);
            let json = json!({ "ip": target, "comment": format!("{ITEM_MARK}{mark} ttl={ttl}s until={until}") });
            match places.get(&target).and_then(|place| items.get_mut(*place)) {
                Some(item) => {
                    item.asked_by.push(at);
                    if until > item.until {
                        (item.json, item.until) = (json, until);
                    }
                }
                None => {
                    places.insert(target, items.len());
                    items.push(NewItem { json, until, asked_by: vec![at] });
                }
            }
        }
        let mut parts = VecDeque::new();
        while items.len() > ITEMS_PER_CHANGE {
            let rest = items.split_off(ITEMS_PER_CHANGE);
            parts.push_back(std::mem::replace(&mut items, rest));
        }
        if !items.is_empty() {
            parts.push_back(items);
        }
        parts
    }

    async fn put(&self, items: &[NewItem], bans: Vec<Key>, wait_until: Instant) -> Result<(), EnforceError> {
        let body = serde_json::to_vec(&items.iter().map(|item| &item.json).collect::<Vec<_>>())?;
        self.change(Method::POST, body, bans, wait_until).await
    }

    /// Sends a change of the list. While another one is under way, which another node or tool may have
    /// asked for, it goes on trying until `wait_until`.
    pub(super) async fn change(
        &self,
        method: Method,
        body: Vec<u8>,
        bans: Vec<Key>,
        wait_until: Instant,
    ) -> Result<(), EnforceError> {
        let next = *self.next_change.lock().unwrap_or_else(PoisonError::into_inner);
        tokio::time::sleep_until(next).await;
        let mut poll = FIRST_POLL;
        loop {
            let request = self.client.request(method.clone(), &self.items_url);
            let request = request.header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            match self.send(request.body(body.clone())).await {
                Ok(accepted) => {
                    let next = Instant::now() + CHANGE_EVERY;
                    *self.next_change.lock().unwrap_or_else(PoisonError::into_inner) = next;
                    let reply = self.read_json::<Reply<Operation>>(accepted).await.ok();
                    let operation = reply.and_then(|reply| reply.result?.operation_id);
                    let operation = operation.and_then(|id| validate_id_segment(&id, "operation_id").ok());
                    *self.last_change.lock().unwrap_or_else(PoisonError::into_inner) =
                        operation.map(|operation| Change { operation, bans });
                    return Ok(());
                }
                Err(err) if is_busy(&err) && Instant::now() + poll < wait_until => tokio::time::sleep(poll).await,
                Err(err) if is_busy(&err) => return Err(EnforceError::TryLater(err.to_string())),
                Err(err) => return Err(err),
            }
            poll = poll.saturating_mul(2).min(MAX_POLL);
        }
    }

    /// Waits for the end of the last change, if there is one that nobody has waited for.
    pub(super) async fn finish_change(&self, until: Instant) -> Result<Option<Finished>, EnforceError> {
        let id = |change: &Change| change.operation.clone();
        let Some(id) = self.last_change.lock().unwrap_or_else(PoisonError::into_inner).as_ref().map(id) else {
            return Ok(None);
        };
        let mut poll = FIRST_POLL;
        loop {
            let request = self.client.get(format!("{}/bulk_operations/{id}", self.lists_url));
            let answer = async { self.read_json::<Reply<Operation>>(self.send(request).await?).await };
            let operation = match tokio::time::timeout_at(until, answer).await {
                Ok(Ok(reply)) => reply.result,
                Ok(Err(err)) if is_busy(&err) => return Err(EnforceError::TryLater(err.to_string())),
                // Finished operations are not kept for ever.
                Ok(Err(EnforceError::WebhookStatus { status: 400..=499, .. })) => None,
                Ok(Err(err)) => return Err(err),
                Err(_) => return Err(still_at_work()),
            };
            let status = operation.as_ref().and_then(|op| op.status.as_deref());
            if !matches!(status, Some("pending" | "running")) {
                let result = if status == Some("failed") {
                    let reason = operation.and_then(|op| op.error).unwrap_or_default();
                    Err(sanitize_secret(&reason, &self.api_token))
                } else {
                    Ok(())
                };
                let change = self.last_change.lock().unwrap_or_else(PoisonError::into_inner).take();
                return Ok(change.map(|change| (change.bans, result)));
            }
            if Instant::now() + poll >= until {
                return Err(still_at_work());
            }
            tokio::time::sleep(poll).await;
            poll = poll.saturating_mul(2).min(MAX_POLL);
        }
    }

    pub(super) fn warn_of_lost_bans(&self, reason: &str) {
        warn!(reason, "Cloudflare accepted a change of the list and did not carry it out: the last bans are in force here, but maybe not at Cloudflare");
    }
}

fn still_at_work() -> EnforceError {
    EnforceError::TryLater("Cloudflare is still at work on the last change of the list".to_owned())
}

fn not_put(reason: &str) -> EnforceError {
    EnforceError::Transport(format!("Cloudflare did not put it on the list: {reason}"))
}

/// Another change of the account is under way (code 10040), or there were too many requests.
fn is_busy(err: &EnforceError) -> bool {
    let EnforceError::WebhookStatus { status, body_preview } = err else { return false };
    *status == StatusCode::TOO_MANY_REQUESTS.as_u16()
        || ((400..500).contains(status)
            && (body_preview.contains("10040") || body_preview.contains("bulk operation")))
}

const fn is_about_items(err: &EnforceError) -> bool {
    matches!(err, EnforceError::WebhookStatus { status: 400 | 413 | 422, .. })
}

/// The same error for another ban of the same request.
fn again(err: &EnforceError) -> EnforceError {
    match err {
        EnforceError::TryLater(reason) => EnforceError::TryLater(reason.clone()),
        EnforceError::TimedOut(ms) => EnforceError::TimedOut(*ms),
        EnforceError::WebhookStatus { status, body_preview } => {
            EnforceError::WebhookStatus { status: *status, body_preview: body_preview.clone() }
        }
        EnforceError::Transport(reason) => EnforceError::Transport(reason.clone()),
        other => EnforceError::Transport(other.to_string()),
    }
}
