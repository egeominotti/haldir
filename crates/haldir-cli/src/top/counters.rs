use super::state::{SPARKLINE_CAPACITY, TuiState};

impl TuiState {
    pub fn effective_tarpit(&self) -> u64 {
        self.metrics.check_tarpit.saturating_add(self.demo_tarpit_hits)
    }

    /// Canary hits that no other counter includes: the WAF, DLP, MCP and similar surfaces save a
    /// trip as well as incrementing their own metric.
    pub fn effective_canary_trips(&self) -> u64 {
        if self.is_demo {
            return self.demo_html_trap_hits;
        }
        self.store
            .as_ref()
            .map_or(0, |s| s.counts.canary_trips.saturating_sub(s.counts.canary_trips_metered))
    }

    /// Hits on tokens hidden in HTML comments.
    pub fn html_comment_trips(&self) -> u64 {
        if self.is_demo {
            return self.demo_html_trap_hits;
        }
        match &self.store {
            Some(s) if s.counts.canary_trips > 0 => s.counts.canary_trips_html,
            // No trip row left (pruned, or an audit-only database): count what the audit shows.
            _ => self.events.iter().filter(|ev| is_html_comment_reason(&ev.reason)).count() as u64,
        }
    }

    /// Hits on route, credential and SSH key canaries.
    pub fn route_env_trips(&self) -> u64 {
        match &self.store {
            Some(s) if !self.is_demo => {
                self.effective_canary_trips().saturating_sub(s.counts.canary_trips_html)
            }
            _ => 0,
        }
    }

    pub fn llm_calls(&self) -> u64 {
        self.metrics.llm_calls_http.saturating_add(self.metrics.llm_calls_ssh)
    }

    /// Requests that received a verdict. Bans restored at startup are not requests.
    pub fn total_decisions(&self) -> u64 {
        self.metrics
            .check_allow
            .saturating_add(self.effective_tarpit())
            .saturating_add(self.metrics.check_block)
    }

    pub fn total_traps(&self) -> u64 {
        self.effective_canary_trips()
            .saturating_add(self.metrics.mcp_bait_trips)
            .saturating_add(self.metrics.vlm_trap_trips)
            .saturating_add(self.metrics.waf_bridge_alerts)
            .saturating_add(self.metrics.waf_detections)
            .saturating_add(self.metrics.response_dlp_blocks)
            .saturating_add(self.metrics.exploit_traps)
            .saturating_add(self.metrics.internal_api_decoys)
            .saturating_add(self.metrics.decoy_service_events)
            .saturating_add(self.metrics.ssh_tarpit_sessions)
            .saturating_add(self.metrics.ssh_lateral_movement)
            .saturating_add(self.metrics.ingest_canary_trips)
            .saturating_add(self.metrics.tetragon_trips)
            .saturating_add(self.metrics.sentinel_verdicts)
    }

    /// Computes requests since the previous sample and the live `req/s` rate, without an initial
    /// spike or restart underflow. Trap hits are left out: each is already one of the requests.
    pub fn record_live_sample(&mut self, now_ms: u64) {
        let activity = self.total_decisions();
        match (self.prev_activity, self.prev_sample_ms) {
            (None, _) => {
                self.prev_activity = Some(activity);
                self.prev_sample_ms = Some(now_ms);
                self.current_rps = 0.0;
                self.push_sparkline(0);
            }
            (Some(prev), Some(prev_ms)) => {
                let delta = activity.saturating_sub(prev);
                let elapsed_ms = now_ms.saturating_sub(prev_ms);
                let rps = if elapsed_ms > 0 {
                    delta as f64 / (elapsed_ms as f64 / 1_000.0)
                } else {
                    0.0
                };
                self.current_rps = if rps.is_finite() { rps } else { 0.0 };
                if self.current_rps > self.peak_rps {
                    self.peak_rps = self.current_rps;
                }
                self.prev_activity = Some(activity);
                self.prev_sample_ms = Some(now_ms);
                self.push_sparkline(delta);
            }
            (Some(prev), None) => {
                let delta = activity.saturating_sub(prev);
                self.current_rps = 0.0;
                self.prev_activity = Some(activity);
                self.prev_sample_ms = Some(now_ms);
                self.push_sparkline(delta);
            }
        }
    }

    pub fn push_sparkline(&mut self, value: u64) {
        if self.sparkline.len() >= SPARKLINE_CAPACITY {
            let _ = self.sparkline.pop_front();
        }
        self.sparkline.push_back(value);
    }
}

fn is_html_comment_reason(reason: &str) -> bool {
    reason == "semantic_canary_tripped"
        || reason.ends_with("_semantic_canary")
        || reason.starts_with("canary:semantic_nonce")
}
