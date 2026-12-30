//! Requests over time, and the counters the totals page adds up.

use std::collections::VecDeque;

use super::state::{MetricsSnapshot, TuiState};

pub const TREND_CAPACITY: usize = 60;

/// Requests between two polls. A poll without an answer is a gap, because nothing is known of it.
#[derive(Debug, Clone, Default)]
pub struct Trend {
    pub samples: VecDeque<Option<u64>>,
    pub per_second: f64,
    pub peak: f64,
    previous: Option<(u64, u64)>,
}

impl Trend {
    /// Adds a poll that found `requests` in total. The first one after a gap or a restart only sets
    /// the start.
    pub fn record(&mut self, requests: u64, now_ms: u64) {
        let Some((before, before_ms)) = self.previous.replace((requests, now_ms)) else {
            self.per_second = 0.0;
            return;
        };
        let new = requests.saturating_sub(before);
        let elapsed_ms = now_ms.saturating_sub(before_ms);
        self.per_second = if elapsed_ms > 0 { new as f64 * 1_000.0 / elapsed_ms as f64 } else { 0.0 };
        self.peak = self.peak.max(self.per_second);
        self.push(Some(new));
    }

    pub fn gap(&mut self) {
        (self.previous, self.per_second) = (None, 0.0);
        self.push(None);
    }

    fn push(&mut self, sample: Option<u64>) {
        if self.samples.len() >= TREND_CAPACITY {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }
}

impl MetricsSnapshot {
    /// Requests that received a verdict. Bans restored at startup are not requests.
    pub fn decisions(&self) -> u64 {
        self.check_allow.saturating_add(self.check_tarpit).saturating_add(self.check_block)
    }
}

impl TuiState {
    pub fn total_decisions(&self) -> u64 {
        self.metrics.decisions()
    }

    /// Canary hits that no other counter includes: the WAF, DLP, MCP and similar surfaces save a
    /// trip as well as incrementing their own metric.
    pub fn canary_trips(&self) -> u64 {
        self.counts.map_or(0, |c| c.canary_trips.saturating_sub(c.canary_trips_metered))
    }

    /// Hits on tokens hidden in pages.
    pub fn hidden_link_trips(&self) -> u64 {
        self.counts.map_or(0, |c| c.canary_trips_html)
    }

    /// Hits on trap pages and planted keys.
    pub fn planted_trips(&self) -> u64 {
        self.canary_trips().saturating_sub(self.hidden_link_trips())
    }

    /// Each hit once, whichever trap it was.
    pub fn total_traps(&self) -> u64 {
        let m = &self.metrics;
        [
            self.canary_trips(), m.mcp_bait_trips, m.vlm_trap_trips, m.waf_bridge_alerts, m.waf_detections,
            m.response_dlp_blocks, m.exploit_traps, m.internal_api_decoys, m.decoy_service_events,
            m.ssh_tarpit_sessions, m.ssh_lateral_movement, m.ingest_canary_trips, m.tetragon_trips,
            m.sentinel_verdicts,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }

    pub fn llm_calls(&self) -> u64 {
        self.metrics.llm_calls_http.saturating_add(self.metrics.llm_calls_ssh)
    }
}
