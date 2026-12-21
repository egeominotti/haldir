//! Dual-level bounded LRU sliding-window tracker reusing [`RingWindow`] for zero train/serve skew.

use haldir_sentinel_proto::arch::{EVENT_FEATURES, SUMMARY_FEATURES, WINDOW_LEN};
use haldir_sentinel_proto::hmdl_format::HmdlHeader;
use haldir_sentinel_proto::window_ring::RingWindow;
use haldir_sentinel_proto::wire::{
    MAC_LEN, SentinelClass, SentinelEventFrame, SentinelVerdictFrame, TargetScope, VerdictTrigger,
    sign_verdict_mac,
};

use crate::lru::BoundedLru;
use crate::model::InferenceOutput;

pub const MAX_SESSION_WINDOWS: usize = 4_096;
pub const MAX_IP_WINDOWS: usize = 2_048;
pub const VERDICT_COOLDOWN_MS: u64 = 10_000;
pub const CGNAT_MIN_DISTINCT_UAS: usize = 3;
pub const CGNAT_MAX_COOKIE_RATIO: f32 = 0.15;
pub const CGNAT_MAX_REFERER_RATIO: f32 = 0.15;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SessionKey {
    actor_ip: [u8; 16],
    session_fp: [u8; 16],
}

struct WindowState {
    ring: RingWindow,
    last_alert_ts_ms: Option<u64>,
}

impl WindowState {
    const fn new() -> Self {
        Self {
            ring: RingWindow::new(),
            last_alert_ts_ms: None,
        }
    }

    fn is_due(&self, min_events: usize, eval_stride: usize) -> bool {
        let total = self.ring.total_events();
        let min_u64 = min_events as u64;
        total >= min_u64 && (total - min_u64).is_multiple_of(eval_stride as u64)
    }

    fn in_cooldown(&self, now_ts_ms: u64) -> bool {
        self.last_alert_ts_ms
            .is_some_and(|last| now_ts_ms >= last && (now_ts_ms - last) < VERDICT_COOLDOWN_MS)
    }
}

/// Unsigned verdict produced by [`WindowTracker::process_event`] prior to BLAKE3 MAC signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsignedVerdict {
    pub ts_ms: u64,
    pub actor_ip: [u8; 16],
    pub session_fp: [u8; 16],
    pub predicted_class: SentinelClass,
    pub confidence_q16: u16,
    pub anomaly_mse_q16: u32,
    pub window_events: u8,
    pub trigger_kind: VerdictTrigger,
    pub target_scope: TargetScope,
}

impl UnsignedVerdict {
    /// Materializes and signs a 92-byte [`SentinelVerdictFrame`] using keyed BLAKE3.
    pub fn sign_into_frame(self, model_id_prefix: [u8; 4], secret: &[u8]) -> SentinelVerdictFrame {
        let mut frame = SentinelVerdictFrame {
            ts_ms: self.ts_ms,
            actor_ip: self.actor_ip,
            session_fp: self.session_fp,
            predicted_class: self.predicted_class,
            confidence_q16: self.confidence_q16,
            anomaly_mse_q16: self.anomaly_mse_q16,
            window_events: self.window_events,
            trigger_kind: self.trigger_kind,
            target_scope: self.target_scope,
            model_id_prefix,
            mac_blake3: [0u8; MAC_LEN],
        };
        frame.mac_blake3 = sign_verdict_mac(secret, &frame);
        frame
    }
}

/// Preserves IPv4-mapped addresses (`::ffff:a.b.c.d`) and collapses native IPv6 to its `/64` prefix.
pub fn ip_or_v6_64(ip: &[u8; 16]) -> [u8; 16] {
    let is_v4_mapped = ip[..10] == [0u8; 10] && ip[10] == 0xff && ip[11] == 0xff;
    if is_v4_mapped {
        return *ip;
    }
    let mut out = *ip;
    out[8..16].fill(0);
    out
}

fn cgnat_allows_ip_verdict(ring: &RingWindow) -> bool {
    ring.distinct_ua_count() >= CGNAT_MIN_DISTINCT_UAS
        && ring.cookie_ratio() <= CGNAT_MAX_COOKIE_RATIO
        && ring.referer_ratio() <= CGNAT_MAX_REFERER_RATIO
}

/// Dual-level bounded sliding-window tracker:
/// - Level A (`4096` LRU): `(actor_ip, session_fp)`
/// - Level B (`2048` LRU): `ip_or_v6_64(&actor_ip)` (populated only when `session_fp != [0; 16]`)
pub struct WindowTracker {
    sessions: BoundedLru<SessionKey, WindowState>,
    ips: BoundedLru<[u8; 16], WindowState>,
    min_window_events: usize,
    eval_stride: usize,
    shadow_prob_q16: u16,
    anomaly_mse_q16: u32,
}

impl WindowTracker {
    pub fn new(min_window_events: u8, eval_stride: u8, shadow_prob_q16: u16, anomaly_mse_q16: u32) -> Self {
        Self::with_capacities(
            MAX_SESSION_WINDOWS,
            MAX_IP_WINDOWS,
            min_window_events,
            eval_stride,
            shadow_prob_q16,
            anomaly_mse_q16,
        )
    }

    pub fn with_capacities(
        session_cap: usize,
        ip_cap: usize,
        min_window_events: u8,
        eval_stride: u8,
        shadow_prob_q16: u16,
        anomaly_mse_q16: u32,
    ) -> Self {
        Self {
            sessions: BoundedLru::new(session_cap.max(1)),
            ips: BoundedLru::new(ip_cap.max(1)),
            min_window_events: usize::from(min_window_events.max(1)),
            eval_stride: usize::from(eval_stride.max(1)),
            shadow_prob_q16,
            anomaly_mse_q16,
        }
    }

    pub fn from_header(header: &HmdlHeader) -> Self {
        Self::from_header_with_capacities(header, MAX_SESSION_WINDOWS, MAX_IP_WINDOWS)
    }

    pub fn from_header_with_capacities(header: &HmdlHeader, session_cap: usize, ip_cap: usize) -> Self {
        Self::with_capacities(
            session_cap,
            ip_cap,
            header.min_window_events,
            header.eval_stride,
            header.shadow_prob_q16,
            header.anomaly_mse_q16,
        )
    }

    pub fn session_len(&self) -> usize {
        self.sessions.len()
    }

    pub fn ip_len(&self) -> usize {
        self.ips.len()
    }

    pub fn session_ring(&self, actor_ip: [u8; 16], session_fp: [u8; 16]) -> Option<&RingWindow> {
        self.sessions
            .get(&SessionKey { actor_ip, session_fp })
            .map(|s| &s.ring)
    }

    pub fn ip_ring(&self, actor_ip: &[u8; 16]) -> Option<&RingWindow> {
        self.ips.get(&ip_or_v6_64(actor_ip)).map(|s| &s.ring)
    }

    /// Ingests one event into Level A (and Level B when `session_fp != [0; 16]`), invoking
    /// `score` only for due, non-cooldown windows that pass the CGNAT guard.
    pub fn process_event<F>(
        &mut self,
        frame: &SentinelEventFrame,
        seq_buf: &mut [[i16; EVENT_FEATURES]; WINDOW_LEN],
        summary_buf: &mut [f32; SUMMARY_FEATURES],
        mut score: F,
        out: &mut [Option<UnsignedVerdict>; 2],
    ) -> usize
    where
        F: FnMut(
            TargetScope,
            &[[i16; EVENT_FEATURES]; WINDOW_LEN],
            usize,
            &[f32; SUMMARY_FEATURES],
        ) -> InferenceOutput,
    {
        *out = [None, None];
        let mut emitted = 0usize;
        let has_session = frame.session_fp != [0u8; 16];
        let level_a_scope = if has_session {
            TargetScope::Session
        } else {
            TargetScope::IpOrPrefix
        };

        let sess_key = SessionKey {
            actor_ip: frame.actor_ip,
            session_fp: frame.session_fp,
        };
        if let Some(state) = self.sessions.get_or_insert_with(sess_key, WindowState::new) {
            state.ring.push(frame);
            if state.is_due(self.min_window_events, self.eval_stride)
                && !state.in_cooldown(frame.ts_ms)
            {
                let active = state.ring.materialize_into(seq_buf, summary_buf);
                let res = score(level_a_scope, seq_buf, active, summary_buf);
                let cls_hit = res.predicted_class != SentinelClass::Benign
                    && res.confidence_q16 >= self.shadow_prob_q16;
                let anom_hit =
                    self.anomaly_mse_q16 > 0 && res.anomaly_mse_q16 >= self.anomaly_mse_q16;
                let trigger = match (cls_hit, anom_hit) {
                    (true, false) => Some(VerdictTrigger::Classifier),
                    (false, true) => Some(VerdictTrigger::AnomalyOnly),
                    (true, true) => Some(VerdictTrigger::Both),
                    (false, false) => None,
                };
                if let Some(trigger_kind) = trigger {
                    state.last_alert_ts_ms = Some(frame.ts_ms);
                    out[emitted] = Some(UnsignedVerdict {
                        ts_ms: frame.ts_ms,
                        actor_ip: frame.actor_ip,
                        session_fp: if has_session {
                            frame.session_fp
                        } else {
                            [0u8; 16]
                        },
                        predicted_class: res.predicted_class,
                        confidence_q16: res.confidence_q16,
                        anomaly_mse_q16: res.anomaly_mse_q16,
                        window_events: u8::try_from(active).unwrap_or(WINDOW_LEN as u8),
                        trigger_kind,
                        target_scope: level_a_scope,
                    });
                    emitted += 1;
                }
            }
        }

        if has_session {
            let ip_key = ip_or_v6_64(&frame.actor_ip);
            if let Some(state) = self.ips.get_or_insert_with(ip_key, WindowState::new) {
                state.ring.push(frame);
                if state.is_due(self.min_window_events, self.eval_stride)
                    && !state.in_cooldown(frame.ts_ms)
                    && cgnat_allows_ip_verdict(&state.ring)
                {
                    let active = state.ring.materialize_into(seq_buf, summary_buf);
                    let res = score(TargetScope::IpOrPrefix, seq_buf, active, summary_buf);
                    let cls_hit = res.predicted_class == SentinelClass::EvasiveScraper
                        && res.confidence_q16 >= self.shadow_prob_q16;
                    if cls_hit {
                        let anom_hit = self.anomaly_mse_q16 > 0
                            && res.anomaly_mse_q16 >= self.anomaly_mse_q16;
                        let trigger_kind = if anom_hit {
                            VerdictTrigger::Both
                        } else {
                            VerdictTrigger::Classifier
                        };
                        state.last_alert_ts_ms = Some(frame.ts_ms);
                        out[emitted] = Some(UnsignedVerdict {
                            ts_ms: frame.ts_ms,
                            actor_ip: frame.actor_ip,
                            session_fp: [0u8; 16],
                            predicted_class: res.predicted_class,
                            confidence_q16: res.confidence_q16,
                            anomaly_mse_q16: res.anomaly_mse_q16,
                            window_events: u8::try_from(active).unwrap_or(WINDOW_LEN as u8),
                            trigger_kind,
                            target_scope: TargetScope::IpOrPrefix,
                        });
                        emitted += 1;
                    }
                }
            }
        }

        emitted
    }
}
