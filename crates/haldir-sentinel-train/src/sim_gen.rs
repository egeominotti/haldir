//! Deterministic synthetic window generator reusing `extract_static_features` and `RingWindow`.

use haldir_sentinel_proto::features::{
    RawRequestView, apply_response_status_flags, extract_static_features,
};
use haldir_sentinel_proto::window_ring::RingWindow;
use haldir_sentinel_proto::wire::{SentinelClass, SentinelEventFrame};
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::dataset::DatasetSample;
use crate::sim_attacks::{gen_evasive_scraper, gen_slow_attack, gen_stealth_ai_agent};
use crate::sim_benign::gen_benign_human;

pub(crate) const HOST: &str = "shop.example.test";
pub(crate) const ORIGIN: &str = "https://shop.example.test";

pub(crate) const CHROME_UAS: [&str; 3] = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/129.0.0.0 Safari/537.36",
];
pub(crate) const ASSETS: [&str; 5] = [
    "/assets/app.css?v=12",
    "/assets/bundle.js?v=12",
    "/assets/hero.webp",
    "/assets/logo.svg",
    "/assets/inter.woff2",
];

pub(crate) fn range_u64(rng: &mut ChaCha8Rng, lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    lo + (rng.next_u64() % (hi - lo + 1))
}

pub(crate) fn chance(rng: &mut ChaCha8Rng, pct: u32) -> bool {
    (rng.next_u32() % 100) < pct
}

pub(crate) fn enc_choice(rng: &mut ChaCha8Rng) -> &'static str {
    if chance(rng, 55) {
        "gzip, deflate, br, zstd"
    } else {
        "gzip, deflate, br"
    }
}

pub(crate) fn push_req(
    ring: &mut RingWindow,
    ts_ms: u64,
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
) {
    push_req_status(ring, ts_ms, method, path, query, headers, 200);
}

pub(crate) fn push_req_status(
    ring: &mut RingWindow,
    ts_ms: u64,
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
    status: u16,
) {
    let ext = extract_static_features(&RawRequestView {
        method,
        path,
        query,
        host: Some(HOST),
        allowed_origin: Some(ORIGIN),
        headers,
    });
    let mut frame = SentinelEventFrame {
        ts_ms,
        actor_ip: [0u8; 16],
        session_fp: [0u8; 16],
        path_hash: ext.path_hash,
        ua_hash: ext.ua_hash,
        static_features: ext.static_features,
        flags: ext.canonical_flags,
    };
    apply_response_status_flags(&mut frame, status);
    ring.push(&frame);
}

/// Generates `total_windows` deterministic synthetic behavioral windows evenly across all 4 classes.
pub fn generate_sim_windows(seed: u64, total_windows: usize) -> Vec<DatasetSample> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut out = Vec::with_capacity(total_windows);
    for idx in 0..total_windows {
        let class = match idx % 4 {
            0 => SentinelClass::Benign,
            1 => SentinelClass::StealthAiAgent,
            2 => SentinelClass::EvasiveScraper,
            _ => SentinelClass::SlowAttack,
        };
        let target_len = range_u64(&mut rng, 6, 32) as usize;
        let mut ring = RingWindow::new();
        match class {
            SentinelClass::Benign => gen_benign_human(&mut rng, &mut ring, target_len),
            SentinelClass::StealthAiAgent => gen_stealth_ai_agent(&mut rng, &mut ring, target_len),
            SentinelClass::EvasiveScraper => gen_evasive_scraper(&mut rng, &mut ring, target_len),
            SentinelClass::SlowAttack => gen_slow_attack(&mut rng, &mut ring, target_len),
        }
        let (events, summary, len) = ring.materialize();
        let mut h = blake3::Hasher::new();
        h.update(&seed.to_le_bytes());
        h.update(&(idx as u64).to_le_bytes());
        h.update(&[class.as_u8()]);
        let d = h.finalize();
        let b = d.as_bytes();
        let session_group_hash =
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        out.push(DatasetSample {
            session_group_hash,
            label: class,
            len: len as u8,
            events,
            summary,
        });
    }
    out
}
