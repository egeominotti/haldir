//! Additional modern web attack profiles (L7 cache-busting search floods, GraphQL/REST CLI
//! scrapers, spoofed-Chrome headless scrapers, WooCommerce card-testing, slow WP recon).

use haldir_sentinel_proto::window_ring::RingWindow;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::Rng;

use crate::sim_gen::{CHROME_UAS, ORIGIN, chance, enc_choice, push_req_status, range_u64};

const API_CLI_UAS: [&str; 5] = [
    "python-httpx/0.27.2",
    "node-fetch/3.3.2",
    "curl/8.7.1",
    "Go-http-client/2.0",
    "axios/1.7.7",
];

/// L7 cache-busting search flood (`GET /?s=<hex>&v=<rand>` with full Chrome headers + cookies).
pub(crate) fn gen_search_flood(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize, mut ts: u64) {
    let ua = CHROME_UAS[(rng.next_u32() as usize) % CHROME_UAS.len()];
    let enc = enc_choice(rng);
    let use_root = chance(rng, 75);
    let referer = format!("{ORIGIN}/");
    for _ in 0..target_len {
        let tok = rng.next_u32();
        let v = range_u64(rng, 1_000, 99_999);
        let (path, q) = if use_root {
            ("/", format!("s={tok:08x}&orderby=rand&v={v}"))
        } else {
            ("/search", format!("q={tok:08x}&nocache={v}"))
        };
        let hdrs = [
            ("User-Agent", ua),
            ("Accept", "text/html,application/xhtml+xml"),
            ("Accept-Encoding", enc),
            ("Accept-Language", "it-IT,it;q=0.9,en-US;q=0.8"),
            ("Cookie", "PRESENT"),
            ("Referer", &referer),
            ("Sec-Ch-Ua", "\"Chromium\";v=\"131\""),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Mode", "navigate"),
            ("Sec-Fetch-Dest", "document"),
        ];
        push_req_status(ring, ts, "GET", path, Some(&q), &hdrs, 200);
        ts += range_u64(rng, 140, 720);
    }
}

/// Unauthenticated GraphQL (`POST /graphql`) & REST (`GET /wp-json/wp/v2/...`) CLI scraper.
pub(crate) fn gen_api_cli_scraper(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize, mut ts: u64) {
    let ua = API_CLI_UAS[(rng.next_u32() as usize) % API_CLI_UAS.len()];
    let is_graphql = chance(rng, 55);
    let hdrs = [
        ("User-Agent", ua),
        ("Accept", "application/json"),
        ("Accept-Encoding", "gzip"),
    ];
    for i in 0..target_len {
        if is_graphql {
            let path = if chance(rng, 85) { "/graphql" } else { "/api/graphql" };
            push_req_status(ring, ts, "POST", path, None, &hdrs, 200);
        } else {
            let q = format!("page={}&per_page=100", i + 1);
            let path = if chance(rng, 60) {
                "/wp-json/wp/v2/posts"
            } else {
                "/wp-json/wp/v2/products"
            };
            push_req_status(ring, ts, "GET", path, Some(&q), &hdrs, 200);
        }
        ts += range_u64(rng, 220, 2_100);
    }
}

/// Spoofed desktop Chrome catalog scraper missing Accept-Language, Sec-Ch-Ua, and Sec-Fetch-*.
pub(crate) fn gen_spoofed_chrome_scraper(
    rng: &mut ChaCha8Rng,
    ring: &mut RingWindow,
    target_len: usize,
    mut ts: u64,
) {
    let ua = CHROME_UAS[(rng.next_u32() as usize) % CHROME_UAS.len()];
    let start_id = range_u64(rng, 100, 9_000);
    let hdrs = [
        ("User-Agent", ua),
        ("Accept", "text/html,application/xhtml+xml"),
        ("Accept-Encoding", "gzip, br"),
    ];
    for i in 0..target_len {
        let path = match i % 4 {
            0 => format!("/prodotto/item-{}/", start_id + i as u64),
            1 => format!("/colore/sku-{}", start_id + i as u64),
            2 => format!("/taglia/size-{}/", 36 + (i % 12)),
            _ => format!("/product/item-{}/", start_id + i as u64),
        };
        let status = if chance(rng, 25) { 404 } else { 200 };
        push_req_status(ring, ts, "GET", &path, None, &hdrs, status);
        ts += range_u64(rng, 400, 4_200);
    }
}

/// WooCommerce card-testing bot (`POST /?wc-ajax=checkout` & `/wp-json/wc/store/v1/checkout`).
pub(crate) fn gen_card_testing(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize, mut ts: u64) {
    let ua = CHROME_UAS[(rng.next_u32() as usize) % CHROME_UAS.len()];
    let enc = enc_choice(rng);
    let referer = format!("{ORIGIN}/checkout/");
    for i in 0..target_len {
        let (path, q) = if i % 2 == 0 {
            ("/", Some("wc-ajax=checkout"))
        } else {
            ("/wp-json/wc/store/v1/checkout", None)
        };
        let hdrs = [
            ("User-Agent", ua),
            ("Accept", "application/json"),
            ("Accept-Encoding", enc),
            ("Accept-Language", "it-IT,it;q=0.9,en-US;q=0.8"),
            ("Cookie", "PRESENT"),
            ("Referer", &referer),
            ("Sec-Ch-Ua", "\"Chromium\";v=\"131\""),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Mode", "cors"),
            ("Sec-Fetch-Dest", "empty"),
        ];
        let status = if chance(rng, 55) { 400 } else { 200 };
        push_req_status(ring, ts, "POST", path, q, &hdrs, status);
        ts += range_u64(rng, 1_100, 4_200);
    }
}

/// Slow WordPress recon enumerator (`/?author=1..N`, `/wp-json/wp/v2/users`, AI `webfetch` REST recon).
pub(crate) fn gen_wp_recon_enum(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize, mut ts: u64) {
    let webfetch_rest = chance(rng, 35);
    let ua = if webfetch_rest {
        API_CLI_UAS[(rng.next_u32() as usize) % API_CLI_UAS.len()]
    } else {
        CHROME_UAS[(rng.next_u32() as usize) % CHROME_UAS.len()]
    };
    let hdrs = [
        ("User-Agent", ua),
        ("Accept", if webfetch_rest { "application/json, */*" } else { "text/html,application/xhtml+xml" }),
        ("Accept-Encoding", "gzip, br"),
    ];
    for i in 0..target_len {
        let (path, q, status) = if webfetch_rest {
            match i % 6 {
                0 => ("/wp-json/", None, 200),
                1 => ("/wp-json/wp/v2/users", Some("per_page=100".to_owned()), 200),
                2 => ("/wp-json/wc/store/v1/products", Some("per_page=20".to_owned()), 200),
                3 => ("/wp-json/wp/v2/comments", None, 200),
                4 => ("/wp-json/wp/v2/types", None, 200),
                _ => ("/robots.txt", None, 200),
            }
        } else {
            match i % 10 {
                0..=5 => ("/", Some(format!("author={}", i + 1)), if chance(rng, 50) { 404 } else { 200 }),
                6 => ("/wp-json/wp/v2/users", None, 200),
                7 => ("/wp-json/wp/v2/types", None, 200),
                8 => ("/feed/", None, 200),
                _ => ("/sitemap_index.xml", None, 200),
            }
        };
        push_req_status(ring, ts, "GET", path, q.as_deref(), &hdrs, status);
        ts += range_u64(rng, 800, 7_500);
    }
}

/// Silent single-UA CLI catalog harvester.
pub(crate) fn gen_cli_catalog_harvester(
    rng: &mut ChaCha8Rng,
    ring: &mut RingWindow,
    target_len: usize,
    mut ts: u64,
    start_id: u64,
) {
    let ua = API_CLI_UAS[(rng.next_u32() as usize) % API_CLI_UAS.len()];
    let hdrs = [("User-Agent", ua), ("Accept", "*/*"), ("Accept-Encoding", "gzip, deflate")];
    for i in 0..target_len {
        let path = format!("/product/sku-{}/", start_id + i as u64);
        push_req_status(ring, ts, "GET", &path, None, &hdrs, 200);
        ts += range_u64(rng, 1_000, 3_500);
    }
}
