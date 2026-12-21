//! Deterministic synthetic window generator reusing `extract_static_features` and `RingWindow`.

use haldir_sentinel_proto::features::{RawRequestView, extract_static_features};
use haldir_sentinel_proto::window_ring::RingWindow;
use haldir_sentinel_proto::wire::{SentinelClass, SentinelEventFrame};
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::dataset::DatasetSample;

const HOST: &str = "shop.example.test";
const ORIGIN: &str = "https://shop.example.test";

const CHROME_UAS: [&str; 3] = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/129.0.0.0 Safari/537.36",
];
const FIREFOX_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0";
const SAFARI_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15";
const MOBILE_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1";
const GOOD_BOT_UAS: [&str; 2] = [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
];
const SCRAPER_UAS: [&str; 6] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_4) AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "python-httpx/0.27.2",
    "HeadlessChrome/126.0.6478.126",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/123.0.0.0 Safari/537.36",
];
const ASSETS: [&str; 5] = [
    "/assets/app.css?v=12",
    "/assets/bundle.js?v=12",
    "/assets/hero.webp",
    "/assets/logo.svg",
    "/assets/inter.woff2",
];

fn range_u64(rng: &mut ChaCha8Rng, lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    lo + (rng.next_u64() % (hi - lo + 1))
}

fn chance(rng: &mut ChaCha8Rng, pct: u32) -> bool {
    (rng.next_u32() % 100) < pct
}

fn push_req(
    ring: &mut RingWindow,
    ts_ms: u64,
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
) {
    let ext = extract_static_features(&RawRequestView {
        method,
        path,
        query,
        host: Some(HOST),
        allowed_origin: Some(ORIGIN),
        headers,
    });
    ring.push(&SentinelEventFrame {
        ts_ms,
        actor_ip: [0u8; 16],
        session_fp: [0u8; 16],
        path_hash: ext.path_hash,
        ua_hash: ext.ua_hash,
        static_features: ext.static_features,
        flags: ext.canonical_flags,
    });
}

fn gen_benign_human(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let profile = rng.next_u32() % 10;
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    if profile >= 8 {
        // Genuine declared search crawler (Googlebot / Bingbot).
        let ua = GOOD_BOT_UAS[(profile as usize) % GOOD_BOT_UAS.len()];
        let hdrs = [
            ("User-Agent", ua),
            ("Accept", "text/html,application/xhtml+xml"),
            ("Accept-Encoding", "gzip, deflate, br"),
        ];
        for i in 0..target_len {
            let path = match i % 4 {
                0 => "/robots.txt".to_owned(),
                1 => format!("/product/item-{}", range_u64(rng, 1, 200)),
                2 => format!("/blog/article-{}", range_u64(rng, 1, 80)),
                _ => format!("/category/cat-{}", range_u64(rng, 1, 20)),
            };
            push_req(ring, ts, "GET", &path, None, &hdrs);
            ts += range_u64(rng, 2_200, 11_500);
        }
        return;
    }

    let ua = match profile {
        0..=3 => CHROME_UAS[(rng.next_u32() as usize) % CHROME_UAS.len()],
        4 | 5 => FIREFOX_UA,
        6 => SAFARI_UA,
        _ => MOBILE_UA,
    };
    let is_chromium = profile <= 3;
    let mut prev_path = "/".to_owned();
    for i in 0..target_len {
        let is_asset = i > 0 && chance(rng, 45);
        let path = if i == 0 {
            "/".to_owned()
        } else if is_asset {
            ASSETS[(rng.next_u32() as usize) % ASSETS.len()].to_owned()
        } else {
            match i % 6 {
                1 | 2 => format!("/category/c-{}", range_u64(rng, 1, 10)),
                3 | 4 => format!("/product/sku-{}", range_u64(rng, 100, 150)),
                _ => if chance(rng, 40) { "/cart".to_owned() } else { format!("/blog/p-{}", range_u64(rng, 1, 30)) },
            }
        };
        let (path_only, query) = match path.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path.as_str(), None),
        };
        let referer = format!("{ORIGIN}{prev_path}");
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("User-Agent", ua),
            ("Accept", if is_asset { "*/*" } else { "text/html,application/xhtml+xml" }),
            ("Accept-Encoding", "gzip, deflate, br, zstd"),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Cookie", "PRESENT"),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Mode", if is_asset { "no-cors" } else { "navigate" }),
            ("Sec-Fetch-Dest", if is_asset { "script" } else { "document" }),
        ];
        if i > 0 {
            hdrs.push(("Referer", &referer));
        }
        if is_chromium {
            hdrs.push(("Sec-Ch-Ua", "\"Chromium\";v=\"131\""));
        }
        push_req(ring, ts, "GET", path_only, query, &hdrs);
        if !is_asset {
            prev_path = path_only.to_owned();
            ts += range_u64(rng, 1_800, 14_000);
        } else {
            ts += range_u64(rng, 15, 220);
        }
    }
}

fn gen_stealth_ai_agent(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    let ua = CHROME_UAS[(rng.next_u32() as usize) % CHROME_UAS.len()];
    let think_ms = range_u64(rng, 1_600, 3_800);
    for i in 0..target_len {
        let is_api = chance(rng, 35);
        let path = if is_api {
            format!("/api/v1/catalog/{}", range_u64(rng, 1, 90))
        } else {
            format!("/product/item-{}", 100 + i * 3 + (rng.next_u32() as usize % 3))
        };
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("User-Agent", ua),
            ("Accept", if is_api { "application/json" } else { "text/html" }),
            ("Accept-Encoding", "gzip, deflate, br"),
        ];
        if chance(rng, 30) {
            hdrs.push(("Accept-Language", "en-US"));
        }
        if chance(rng, 25) {
            hdrs.push(("Cookie", "PRESENT"));
        }
        if chance(rng, 20) {
            hdrs.push(("Sec-Fetch-Mode", "cors"));
        }
        let q = if chance(rng, 45) { Some("view=full&limit=50") } else { None };
        push_req(ring, ts, "GET", &path, q, &hdrs);
        let jitter = range_u64(rng, 0, 260);
        ts += think_ms + jitter;
    }
}

fn gen_evasive_scraper(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    let base_dt = range_u64(rng, 420, 1_150);
    let start_id = range_u64(rng, 1_000, 50_000);
    for i in 0..target_len {
        let ua = SCRAPER_UAS[(i + (rng.next_u32() as usize % 3)) % SCRAPER_UAS.len()];
        let path = format!("/product/sku-{}", start_id + i as u64);
        let hdrs = [
            ("User-Agent", ua),
            ("Accept", "text/html,application/json"),
            ("Accept-Encoding", "gzip"),
        ];
        let q = if chance(rng, 60) { Some("page=1&sort=price&ref=ext") } else { None };
        push_req(ring, ts, "GET", &path, q, &hdrs);
        ts += base_dt + range_u64(rng, 0, 60);
    }
}

fn gen_slow_attack(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    let base_dt = range_u64(rng, 3_500, 10_500);
    let ua = if chance(rng, 50) { "python-httpx/0.27.2" } else { CHROME_UAS[0] };
    let api_mode = chance(rng, 45);
    for i in 0..target_len {
        let (method, path, q) = if api_mode {
            ("POST", "/api/v1/auth/login".to_owned(), Some("redirect=false"))
        } else {
            let p = match i % 3 {
                0 => "/wp-login.php",
                1 => "/login",
                _ => "/my-account",
            };
            ("POST", p.to_owned(), None)
        };
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("User-Agent", ua),
            ("Accept", "application/json"),
            ("Origin", ORIGIN),
        ];
        if chance(rng, 65) {
            hdrs.push(("Authorization", "PRESENT"));
        }
        push_req(ring, ts, method, &path, q, &hdrs);
        ts += base_dt + range_u64(rng, 0, 800);
    }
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
        let target_len = range_u64(&mut rng, 8, 32) as usize;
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
