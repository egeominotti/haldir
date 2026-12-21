//! Adversarial synthetic window profiles (stealth AI agent, evasive scraper, slow attack).

use haldir_sentinel_proto::window_ring::RingWindow;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::Rng;

use crate::sim_gen::{ASSETS, CHROME_UAS, ORIGIN, chance, enc_choice, push_req, range_u64};

const SCRAPER_UAS: [&str; 6] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_4) AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "python-httpx/0.27.2",
    "HeadlessChrome/126.0.6478.126",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/123.0.0.0 Safari/537.36",
];

pub(crate) fn gen_stealth_ai_agent(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    let ua = CHROME_UAS[(rng.next_u32() as usize) % CHROME_UAS.len()];
    let enc = enc_choice(rng);
    let has_session_cookie = chance(rng, 50);
    let think_ms = range_u64(rng, 1_200, 4_500);
    let mut prev_path = "/".to_owned();
    for i in 0..target_len {
        let is_asset = i > 0 && chance(rng, 8);
        let is_api = !is_asset && chance(rng, 30);
        let path = if is_asset {
            ASSETS[(rng.next_u32() as usize) % ASSETS.len()].to_owned()
        } else if is_api {
            format!("/api/v1/catalog/{}", range_u64(rng, 1, 90))
        } else {
            format!("/product/item-{}", 100 + i * 3 + (rng.next_u32() as usize % 3))
        };
        let (path_only, query) = match path.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (
                path.as_str(),
                if !is_asset && chance(rng, 40) {
                    Some("view=full&limit=50")
                } else {
                    None
                },
            ),
        };
        let referer = format!("{ORIGIN}{prev_path}");
        let mut hdrs = vec![
            ("User-Agent", ua),
            (
                "Accept",
                if is_api {
                    "application/json"
                } else if is_asset {
                    "*/*"
                } else {
                    "text/html,application/xhtml+xml"
                },
            ),
            ("Accept-Encoding", enc),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Sec-Fetch-Site", if i == 0 { "none" } else { "same-origin" }),
            (
                "Sec-Fetch-Mode",
                if is_api {
                    "cors"
                } else if is_asset {
                    "no-cors"
                } else {
                    "navigate"
                },
            ),
            (
                "Sec-Fetch-Dest",
                if is_api {
                    "empty"
                } else if is_asset {
                    "script"
                } else {
                    "document"
                },
            ),
            ("Sec-Ch-Ua", "\"Chromium\";v=\"131\""),
        ];
        if has_session_cookie {
            hdrs.push(("Cookie", "PRESENT"));
        }
        if i > 0 && chance(rng, 40) {
            hdrs.push(("Referer", &referer));
        }
        push_req(ring, ts, "GET", path_only, query, &hdrs);
        if !is_asset {
            prev_path = path_only.to_owned();
        }
        ts += think_ms + range_u64(rng, 0, 280);
    }
}

pub(crate) fn gen_evasive_scraper(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    let base_dt = range_u64(rng, 420, 1_150);
    let start_id = range_u64(rng, 1_000, 50_000);
    for i in 0..target_len {
        let ua = SCRAPER_UAS[(i + (rng.next_u32() as usize % 3)) % SCRAPER_UAS.len()];
        let path = format!("/product/sku-{}", start_id + i as u64);
        let accept = if chance(rng, 65) { "text/html" } else { "application/json" };
        let enc = match rng.next_u32() % 3 {
            0 => "gzip",
            1 => "gzip, deflate",
            _ => "gzip, deflate, br",
        };
        let mut hdrs = vec![("User-Agent", ua), ("Accept", accept), ("Accept-Encoding", enc)];
        if chance(rng, 8) {
            hdrs.push(("Cookie", "PRESENT"));
        }
        if chance(rng, 8) {
            hdrs.push(("Referer", ORIGIN));
        }
        let q = if chance(rng, 55) { Some("page=1&sort=price&ref=ext") } else { None };
        push_req(ring, ts, "GET", &path, q, &hdrs);
        ts += base_dt + range_u64(rng, 0, 60);
    }
}

pub(crate) fn gen_slow_attack(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    let base_dt = range_u64(rng, 3_500, 10_500);
    let ua = if chance(rng, 45) { "python-httpx/0.27.2" } else { CHROME_UAS[0] };
    let enc = enc_choice(rng);
    let api_mode = chance(rng, 50);
    for i in 0..target_len {
        let (method, path, q) = if api_mode {
            let m = if chance(rng, 55) { "POST" } else { "GET" };
            let p = if m == "POST" {
                "/api/v1/auth/login".to_owned()
            } else {
                format!("/api/v1/users/{}", 100 + i)
            };
            (m, p, if m == "POST" { Some("redirect=false") } else { None })
        } else {
            let m = if chance(rng, 70) { "POST" } else { "GET" };
            let p = match i % 3 {
                0 => "/wp-login.php",
                1 => "/login",
                _ => "/my-account",
            };
            (m, p.to_owned(), None)
        };
        let mut hdrs = vec![
            ("User-Agent", ua),
            ("Accept", if api_mode { "application/json" } else { "text/html" }),
            ("Accept-Encoding", enc),
        ];
        if chance(rng, 60) {
            hdrs.push(("Origin", ORIGIN));
        }
        if chance(rng, 35) {
            hdrs.push(("Referer", ORIGIN));
        }
        if chance(rng, 55) {
            hdrs.push(("Authorization", "PRESENT"));
        }
        push_req(ring, ts, method, &path, q, &hdrs);
        ts += base_dt + range_u64(rng, 0, 800);
    }
}
