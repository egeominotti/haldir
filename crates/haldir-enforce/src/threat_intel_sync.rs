//! Background inbound Threat-Intel EDL feed sync worker (`[[enforce.threat_intel_feeds]]`).
//!
//! Periodically pulls external IP/CIDR threat-intel feeds (FireHOL, Spamhaus DROP, Rogue22,
//! MISP, CrowdSec EDL) using conditional `If-None-Match` (`ETag`), bounded 4 MiB downloads,
//! strict `allowlist_cidrs` exclusion, `O(N)` `BanTable::apply_batch`, and stale entry eviction.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{
    MAX_THREAT_INTEL_BODY_BYTES, ThreatIntelAction, ThreatIntelFeedConfig, parse_threat_intel_feed,
};
use ipnet::IpNet;
use reqwest::header::{AUTHORIZATION, ETAG, IF_NONE_MATCH, HeaderValue};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::ban_table::{BanTable, BanVerdict};
use crate::sinks::build_sink_http_client;
use crate::EnforceError;

/// Summary counters returned by [`ThreatIntelSyncWorker::sync_all_once`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ThreatIntelSyncStats {
    pub feeds_updated: usize,
    pub feeds_not_modified: usize,
    pub feeds_failed: usize,
    pub entries_applied: usize,
    pub entries_evicted: usize,
}

struct FeedState {
    cfg: ThreatIntelFeedConfig,
    etag: Option<String>,
    active_nets: BTreeSet<IpNet>,
    last_polled_ms: u64,
}

/// Polls configured inbound threat-intel feeds and reconciles them into [`BanTable`].
pub struct ThreatIntelSyncWorker {
    client: reqwest::Client,
    ban_table: Arc<BanTable>,
    feeds: Vec<FeedState>,
    tokens: HashMap<String, HeaderValue>,
}

impl ThreatIntelSyncWorker {
    /// Constructs a worker for `feeds` backed by `ban_table`.
    pub fn new(
        feeds: Vec<ThreatIntelFeedConfig>,
        ban_table: Arc<BanTable>,
    ) -> Result<Self, EnforceError> {
        let client = build_sink_http_client("threat_intel_sync")?;
        let mut tokens = HashMap::new();
        for f in &feeds {
            if let Some(env_name) = f.token_env.as_deref()
                && let Ok(secret) = std::env::var(env_name)
                && !secret.trim().is_empty()
                && let Ok(mut hv) = HeaderValue::from_str(&format!("Bearer {}", secret.trim()))
            {
                hv.set_sensitive(true);
                tokens.insert(f.name.clone(), hv);
            }
        }
        let states = feeds
            .into_iter()
            .map(|cfg| FeedState { cfg, etag: None, active_nets: BTreeSet::new(), last_polled_ms: 0 })
            .collect();
        Ok(Self { client, ban_table, feeds: states, tokens })
    }

    /// Runs one immediate sync pass across every configured feed.
    pub async fn sync_all_once(&mut self, now_ms: u64) -> ThreatIntelSyncStats {
        let mut stats = ThreatIntelSyncStats::default();
        for idx in 0..self.feeds.len() {
            self.sync_one(idx, now_ms, &mut stats).await;
        }
        stats
    }

    /// Runs periodic polling until `shutdown_rx` signals `true`.
    pub async fn run_until_shutdown(mut self, mut shutdown_rx: watch::Receiver<bool>) {
        if self.feeds.is_empty() {
            return;
        }
        let min_poll = self
            .feeds
            .iter()
            .map(|f| f.cfg.poll_interval_secs)
            .min()
            .unwrap_or(60)
            .max(10);
        let tick_dur = Duration::from_secs(min_poll.min(60));
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            for idx in 0..self.feeds.len() {
                let due_ms = self.feeds[idx].cfg.poll_interval_secs.saturating_mul(1_000);
                if self.feeds[idx].last_polled_ms == 0
                    || now.saturating_sub(self.feeds[idx].last_polled_ms) >= due_ms
                {
                    let mut stats = ThreatIntelSyncStats::default();
                    self.sync_one(idx, now, &mut stats).await;
                }
            }
            tokio::select! {
                () = tokio::time::sleep(tick_dur) => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() { break; }
                }
            }
        }
    }

    async fn sync_one(&mut self, idx: usize, now_ms: u64, stats: &mut ThreatIntelSyncStats) {
        let (name, url, etag, action, max_entries, ttl_secs) = {
            let f = &self.feeds[idx];
            (
                f.cfg.name.clone(),
                f.cfg.url.clone(),
                f.etag.clone(),
                f.cfg.action,
                f.cfg.max_entries,
                f.cfg.ttl_secs,
            )
        };
        self.feeds[idx].last_polled_ms = now_ms;

        let mut req = self.client.get(&url);
        if let Some(tag) = etag.as_deref() {
            req = req.header(IF_NONE_MATCH, tag);
        }
        if let Some(auth) = self.tokens.get(&name) {
            req = req.header(AUTHORIZATION, auth.clone());
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                warn!(feed = %name, error = %err, "threat-intel feed poll failed");
                stats.feeds_failed += 1;
                return;
            }
        };
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            stats.feeds_not_modified += 1;
            return;
        }
        if !resp.status().is_success() {
            warn!(feed = %name, status = resp.status().as_u16(), "threat-intel feed returned non-2xx");
            stats.feeds_failed += 1;
            return;
        }
        let new_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = match read_bounded_response(resp, MAX_THREAT_INTEL_BODY_BYTES).await {
            Ok(b) => b,
            Err(err) => {
                warn!(feed = %name, error = %err, "threat-intel feed body read failed");
                stats.feeds_failed += 1;
                return;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let allowlist = self.ban_table.allowlist_snapshot();
        let parsed = parse_threat_intel_feed(&text, &allowlist, max_entries);
        let next_set: BTreeSet<IpNet> = parsed.entries.iter().copied().collect();

        // Replace this feed's active set and atomically rebuild the isolated `feed_rules` snapshot
        // on `BanTable` — local Haldir canary/WAF/operator bans are NEVER touched or tombstoned.
        let prev_set = std::mem::replace(&mut self.feeds[idx].active_nets, next_set.clone());
        let evicted = prev_set.difference(&next_set).count();
        let mut merged: Vec<(IpNet, BanVerdict, u64)> = Vec::new();
        for f in &self.feeds {
            let verdict = match f.cfg.action {
                ThreatIntelAction::Drop => BanVerdict::Drop,
                ThreatIntelAction::Tarpit => BanVerdict::Tarpit,
            };
            for &net in &f.active_nets {
                merged.push((net, verdict, f.cfg.ttl_secs));
            }
        }
        let applied = self.ban_table.replace_feed_rules(&merged, now_ms);

        self.feeds[idx].etag = new_etag;
        stats.feeds_updated += 1;
        stats.entries_applied += applied;
        stats.entries_evicted += evicted;
        let _ = (action, ttl_secs);
        info!(
            feed = %name,
            applied,
            evicted,
            skipped_allowlisted = parsed.skipped_allowlisted,
            truncated = parsed.truncated,
            "inbound threat-intel feed synchronized"
        );
    }
}

async fn read_bounded_response(
    mut resp: reqwest::Response,
    cap: usize,
) -> Result<Vec<u8>, EnforceError> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| EnforceError::Transport(err.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > cap {
            return Err(EnforceError::Transport(format!(
                "threat-intel feed exceeded {cap} byte cap"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}
