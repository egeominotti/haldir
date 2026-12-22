//! Anti-shortcut window augmentation and behavioral sub-domain GroupDRO reweighting.

use std::borrow::Cow;

use haldir_sentinel_proto::arch::WINDOW_LEN;
use haldir_sentinel_proto::features::{
    FLAG_HAS_QUERY, FLAG_UA_COHERENCE_MISMATCH, Q8_MAX, Q8_MIN, Q8_ONE, STATUS_FLAGS_MASK,
};
use haldir_sentinel_proto::wire::SentinelClass;

use crate::dataset::DatasetSample;

/// Number of behavioral GroupDRO sub-domains across all 4 `SentinelClass` labels.
pub const NUM_DOMAINS: usize = 12;

const HEADER_JITTER_PROB: f32 = 0.50;
const TIMING_JITTER_PROB: f32 = 0.50;
const HEADER_DELTAS: [i32; 4] = [-128, -64, 64, 128];
const TIMING_DELTA_MAX: i32 = 64;
const MIN_DOMAIN_WEIGHT: f32 = 0.5;
const MAX_DOMAIN_WEIGHT: f32 = 4.0;
const MAX_DRO_EXPONENT: f64 = 20.0;

/// Configuration for deterministic per-sample anti-shortcut augmentations.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AugmentConfig {
    pub status_dropout: f32,
    pub proxy_header_jitter: bool,
    pub timing_jitter: bool,
    pub shortcut_dropout: f32,
}

impl Default for AugmentConfig {
    fn default() -> Self {
        Self { status_dropout: 0.50, proxy_header_jitter: true, timing_jitter: true, shortcut_dropout: 0.12 }
    }
}

impl AugmentConfig {
    /// Returns a configuration with every augmentation disabled (borrows input unchanged).
    pub const fn disabled() -> Self {
        Self { status_dropout: 0.0, proxy_header_jitter: false, timing_jitter: false, shortcut_dropout: 0.0 }
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_f32(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u64 << 24) as f32)
    }
}

fn clamp_prob(p: f32) -> f32 {
    if p.is_finite() { p.clamp(0.0, 1.0) } else { 0.0 }
}

fn recompute_timing_summary(sample: &mut DatasetSample, active: usize, delta: i32) {
    let (mut prev_dt, mut dt_count) = (0_i16, 0usize);
    let mut dt_vals = [0.0_f32; WINDOW_LEN];
    for row in sample.events.iter_mut().take(active).skip(1) {
        let dt_log = (i32::from(row[0]) + delta).clamp(0, i32::from(Q8_MAX)) as i16;
        row[0] = dt_log;
        row[1] = (i32::from(dt_log) - i32::from(prev_dt)).clamp(i32::from(Q8_MIN), i32::from(Q8_MAX)) as i16;
        prev_dt = dt_log;
        if let Some(slot) = dt_vals.get_mut(dt_count) {
            *slot = f32::from(dt_log) / f32::from(Q8_ONE);
            dt_count += 1;
        }
    }
    let (mean_dt, std_dt, min_dt, max_dt) = if dt_count > 0 {
        let s = &dt_vals[..dt_count];
        let mean = s.iter().sum::<f32>() / dt_count as f32;
        let var = s.iter().map(|&x| (x - mean) * (x - mean)).sum::<f32>() / dt_count as f32;
        (mean, var.sqrt(), s.iter().copied().fold(f32::INFINITY, f32::min), s.iter().copied().fold(f32::NEG_INFINITY, f32::max))
    } else {
        (0.0, 0.0, 0.0, 0.0)
    };
    let cv_dt = if mean_dt > 1e-6 { (std_dt / mean_dt).min(10.0) } else { 0.0 };
    sample.summary[1..=5].copy_from_slice(&[mean_dt, std_dt, cv_dt, min_dt, max_dt]);
}

/// Applies deterministic anti-shortcut augmentations to active rows only (`0..sample.len`).
/// Never modifies `label`, `session_group_hash`, `len`, or padded rows (`t >= len`).
pub fn augment_sample<'a>(sample: &'a DatasetSample, cfg: &AugmentConfig, seed: u64) -> Cow<'a, DatasetSample> {
    let active = usize::from(sample.len).min(WINDOW_LEN);
    let (p_status, p_shortcut) = (clamp_prob(cfg.status_dropout), clamp_prob(cfg.shortcut_dropout));
    if active == 0 || (p_status <= 0.0 && !cfg.proxy_header_jitter && !cfg.timing_jitter && p_shortcut <= 0.0) {
        return Cow::Borrowed(sample);
    }

    let mut rng = SplitMix64(seed);
    let drop_status = p_status > 0.0 && rng.next_f32() < p_status;
    let header_delta = (cfg.proxy_header_jitter && rng.next_f32() < HEADER_JITTER_PROB)
        .then(|| HEADER_DELTAS[(rng.next_u64() as usize) % HEADER_DELTAS.len()]);
    let timing_delta = (cfg.timing_jitter && rng.next_f32() < TIMING_JITTER_PROB)
        .then(|| ((rng.next_u64() % ((2 * TIMING_DELTA_MAX + 1) as u64)) as i32) - TIMING_DELTA_MAX);
    let drop_prefix = p_shortcut > 0.0 && rng.next_f32() < p_shortcut;
    let drop_enc = p_shortcut > 0.0 && rng.next_f32() < p_shortcut;

    if !drop_status && header_delta.is_none() && timing_delta.is_none() && !drop_prefix && !drop_enc {
        return Cow::Borrowed(sample);
    }

    let mut out = sample.clone();
    let keep_mask = !STATUS_FLAGS_MASK;
    for row in out.events.iter_mut().take(active) {
        if drop_status {
            row[31] = ((row[31].max(0) as u32) & keep_mask).min(Q8_MAX as u32) as i16;
        }
        if let Some(delta) = header_delta {
            row[17] = (i32::from(row[17]) + delta).clamp(0, i32::from(Q8_MAX)) as i16;
        }
        if drop_prefix {
            row[10] = 0;
            row[12] = 0;
        }
        if drop_enc {
            row[23] = 0;
        }
    }
    if let Some(delta) = timing_delta {
        recompute_timing_summary(&mut out, active, delta);
    }
    Cow::Owned(out)
}

fn decode_q8_bucket(val: i16, max_bucket: usize) -> usize {
    let raw = ((i32::from(val) + i32::from(Q8_ONE / 2)) / i32::from(Q8_ONE)).max(0);
    (raw as usize).min(max_bucket)
}

/// Maps a window deterministically (zero PII) to one of `NUM_DOMAINS` (12) behavioral cohorts:
/// - `Benign`: `0` desktop browser, `1` mobile/PWA or interactive AJAX/form POST browser, `2` crawler, `3` REST/ERP API, `4` webhook/cron, `5` other
/// - `StealthAiAgent`: `6` search flood/query-heavy, `7` browser/agent navigation
/// - `EvasiveScraper`: `8` CLI/API/spoofed UA, `9` rotating browser scraper
/// - `SlowAttack`: `10` auth/card-testing POST, `11` recon/API verb probe
pub fn sample_domain_id(sample: &DatasetSample) -> usize {
    let active = usize::from(sample.len).min(WINDOW_LEN);
    if active == 0 {
        return match sample.label {
            SentinelClass::Benign => 5,
            SentinelClass::StealthAiAgent => 7,
            SentinelClass::EvasiveScraper => 9,
            SentinelClass::SlowAttack => 11,
        };
    }

    let mut ua_hist = [0usize; 8];
    let (mut post, mut get_put, mut api, mut auth_p) = (0usize, 0usize, 0usize, 0usize);
    let (mut cookie, mut auth_h, mut query, mut cli, mut mismatch) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut sec_fetch_sum = 0.0_f32;
    for row in sample.events.iter().take(active) {
        let (method, path_class, ua_fam) = (decode_q8_bucket(row[2], 6), decode_q8_bucket(row[9], 8), decode_q8_bucket(row[19], 7));
        let flags = row[31].max(0) as u32;
        ua_hist[ua_fam] += 1;
        post += usize::from(method == 2);
        get_put += usize::from(method == 0 || method == 3);
        api += usize::from(path_class == 4);
        auth_p += usize::from(path_class == 3);
        cookie += usize::from(row[16] > 0);
        auth_h += usize::from(row[26] >= 2 * Q8_ONE);
        query += usize::from(row[8] > 0 || (flags & FLAG_HAS_QUERY) != 0);
        cli += usize::from(ua_fam == 5);
        mismatch += usize::from((flags & FLAG_UA_COHERENCE_MISMATCH) != 0);
        sec_fetch_sum += f32::from(row[20].clamp(0, Q8_MAX)) / f32::from(Q8_ONE);
    }

    let nf = active as f32;
    let ua_mode = ua_hist.iter().enumerate().skip(1).fold((0usize, ua_hist[0]), |b, (k, &c)| if c > b.1 { (k, c) } else { b }).0;
    let (post_f, gp_f, api_f, auth_pf) = (post as f32 / nf, get_put as f32 / nf, api as f32 / nf, auth_p as f32 / nf);
    let (cook_f, auth_hf, q_f, cli_f, mm_f) = (cookie as f32 / nf, auth_h as f32 / nf, query as f32 / nf, cli as f32 / nf, mismatch as f32 / nf);
    let sf_mean = sec_fetch_sum / nf;

    match sample.label {
        SentinelClass::Benign => {
            if ua_mode == 6 { 2 }
            else if post_f >= 0.50 && api_f >= 0.50 && cook_f < 0.25 { 4 }
            else if api_f >= 0.50 && (auth_hf >= 0.50 || gp_f >= 0.50) && (cook_f < 0.25 || sf_mean < 1.5) { 3 }
            else if ua_mode == 4 || (cook_f >= 0.25 && sf_mean >= 1.5 && post_f >= 0.25) { 1 }
            else if matches!(ua_mode, 1..=3) && sf_mean >= 1.5 { 0 }
            else { 5 }
        }
        SentinelClass::StealthAiAgent => usize::from(q_f < 0.65) + 6,
        SentinelClass::EvasiveScraper => if cli_f >= 0.30 || mm_f >= 0.50 || api_f >= 0.50 { 8 } else { 9 },
        SentinelClass::SlowAttack => if post_f >= 0.50 || auth_pf >= 0.50 { 10 } else { 11 },
    }
}

/// Exponentiated-gradient GroupDRO weights over the `NUM_DOMAINS` behavioral cohorts.
#[derive(Debug, Clone)]
pub struct DomainWeights {
    weights: [f32; NUM_DOMAINS],
}

impl Default for DomainWeights {
    fn default() -> Self { Self::new() }
}

impl DomainWeights {
    /// Initializes every cohort weight to `1.0`.
    pub const fn new() -> Self { Self { weights: [1.0; NUM_DOMAINS] } }

    /// Returns the weight for `domain` (or `1.0` if out of range).
    pub fn weight_for(&self, domain: usize) -> f32 {
        self.weights.get(domain).copied().unwrap_or(1.0)
    }

    /// Updates populated domains via `q_d <- q_d * exp(eta * (L_d - mean_L))`,
    /// normalizes mean active weight to `1.0`, and clamps each active weight into `[0.5, 4.0]`.
    pub fn update(&mut self, loss_sums: &[f64; NUM_DOMAINS], counts: &[usize; NUM_DOMAINS], eta: f32) {
        if !eta.is_finite() || eta <= 0.0 { return; }
        let mut losses = [0.0_f64; NUM_DOMAINS];
        let (mut active, mut loss_total) = (0usize, 0.0_f64);
        for d in 0..NUM_DOMAINS {
            if counts[d] > 0 && loss_sums[d].is_finite() {
                losses[d] = loss_sums[d] / (counts[d] as f64);
                loss_total += losses[d];
                active += 1;
            }
        }
        if active == 0 { return; }
        let mean_loss = loss_total / (active as f64);
        let (mut next, mut weight_sum) = ([0.0_f64; NUM_DOMAINS], 0.0_f64);
        for d in 0..NUM_DOMAINS {
            if counts[d] > 0 && loss_sums[d].is_finite() {
                let arg = (f64::from(eta) * (losses[d] - mean_loss)).clamp(-MAX_DRO_EXPONENT, MAX_DRO_EXPONENT);
                next[d] = (f64::from(self.weights[d]) * arg.exp()).max(1e-12);
                weight_sum += next[d];
            }
        }
        if !weight_sum.is_finite() || weight_sum <= 0.0 { return; }
        let inv_mean = (active as f64) / weight_sum;
        for d in 0..NUM_DOMAINS {
            if counts[d] > 0 && loss_sums[d].is_finite() {
                let norm = (next[d] * inv_mean) as f32;
                self.weights[d] = if norm.is_finite() { norm.clamp(MIN_DOMAIN_WEIGHT, MAX_DOMAIN_WEIGHT) } else { 1.0 };
            }
        }
    }
}
