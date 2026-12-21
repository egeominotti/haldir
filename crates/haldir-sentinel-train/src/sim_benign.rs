//! Realistic benign traffic window profiles (desktop/mobile browsers, iOS/Android PWA AJAX,
//! authenticated cached-asset SPAs, declared search crawlers, and payment webhooks).

use haldir_sentinel_proto::window_ring::RingWindow;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::Rng;

use crate::sim_gen::{ASSETS, CHROME_UAS, ORIGIN, chance, enc_choice, push_req, range_u64};

const FIREFOX_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0";
const SAFARI_UA: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15";
const MOBILE_UAS: [&str; 2] = [
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36",
];
const GOOD_BOT_UAS: [&str; 3] = [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
];
const WEBHOOK_UAS: [&str; 2] = [
    "Stripe/1.0 (+https://stripe.com/docs/webhooks)",
    "WordPress/6.7.2; https://shop.example.test",
];

fn gen_good_crawler(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize, mut ts: u64) {
    let ua = GOOD_BOT_UAS[(rng.next_u32() as usize) % GOOD_BOT_UAS.len()];
    let accept = if chance(rng, 50) {
        "text/html,*/*"
    } else {
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    };
    let hdrs = [
        ("User-Agent", ua),
        ("Accept", accept),
        ("Accept-Encoding", "gzip, deflate, br"),
    ];
    let include_robots = chance(rng, 45);
    let single_section = chance(rng, 50);
    let base_id = range_u64(rng, 10, 800);
    for i in 0..target_len {
        let path = if include_robots && i == 0 {
            "/robots.txt".to_owned()
        } else if include_robots && i == 1 {
            "/sitemap.xml".to_owned()
        } else if single_section {
            format!("/product/item-{}/", base_id + i as u64)
        } else {
            match i % 4 {
                0 => format!("/category/brand-{}/", (i % 12) + 1),
                1 | 2 => format!("/product/sku-{}/", base_id + i as u64),
                _ => format!("/blog/article-{}", range_u64(rng, 1, 90)),
            }
        };
        push_req(ring, ts, "GET", &path, None, &hdrs);
        ts += range_u64(rng, 750, 11_500);
    }
}

fn gen_webhook(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize, mut ts: u64) {
    let is_stripe = chance(rng, 70);
    let ua = if is_stripe { WEBHOOK_UAS[0] } else { WEBHOOK_UAS[1] };
    let path = if is_stripe {
        "/wc-api/wc_gateway_stripe/"
    } else {
        "/wp-cron.php"
    };
    let q = if is_stripe { None } else { Some("doing_wp_cron=1") };
    let hdrs = [
        ("User-Agent", ua),
        ("Accept", "*/*"),
        ("Accept-Encoding", "gzip"),
    ];
    for _ in 0..target_len {
        push_req(ring, ts, "POST", path, q, &hdrs);
        ts += range_u64(rng, 900, 14_000);
    }
}

fn gen_pwa_ajax_shopper(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize, mut ts: u64) {
    let is_ios = chance(rng, 70);
    let ua = if is_ios { MOBILE_UAS[0] } else { MOBILE_UAS[1] };
    let enc = enc_choice(rng);
    let mut prev_path = "/shop/".to_owned();
    let pwa_paths = [
        "/shop/page/2/?orderby=date",
        "/superpwa-sw.js?2.2.49=",
        "/superpwa-manifest.json",
        "/wp-admin/admin-ajax.php",
        "/wp-json/fsit/v1/state",
        "/wp-json/wc/store/v1/cart",
        "/product/giacca-blu/",
        "/cart/",
    ];
    for i in 0..target_len {
        let raw = if i > 0 && chance(rng, 18) {
            ASSETS[(rng.next_u32() as usize) % ASSETS.len()]
        } else {
            pwa_paths[(i + (rng.next_u32() as usize % 3)) % pwa_paths.len()]
        };
        let (path_only, query) = raw
            .split_once('?')
            .map_or((raw, None), |(p, q)| (p, Some(q)));
        let is_ajax = path_only == "/wp-admin/admin-ajax.php";
        let is_json = path_only.starts_with("/wp-json/") || path_only.ends_with(".json");
        let method = if is_ajax { "POST" } else { "GET" };
        let referer = format!("{ORIGIN}{prev_path}");
        let mut hdrs = vec![
            ("User-Agent", ua),
            ("Accept", if is_json { "application/json" } else { "*/*" }),
            ("Accept-Encoding", enc),
            ("Accept-Language", "it-IT,it;q=0.9,en;q=0.8"),
            ("Cookie", "PRESENT"),
            ("Referer", &referer),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Mode", if is_json || is_ajax { "cors" } else { "navigate" }),
            ("Sec-Fetch-Dest", if is_json || is_ajax { "empty" } else { "document" }),
        ];
        if !is_ios {
            hdrs.push(("Sec-Ch-Ua", "\"Chromium\";v=\"131\""));
        }
        push_req(ring, ts, method, path_only, query, &hdrs);
        if !is_ajax && !is_json && !path_only.ends_with(".js") {
            prev_path = path_only.to_owned();
        }
        ts += range_u64(rng, 250, 5_200);
    }
}

fn gen_authenticated_spa(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize, mut ts: u64) {
    let is_chrome = chance(rng, 70);
    let ua = if is_chrome {
        CHROME_UAS[(rng.next_u32() as usize) % CHROME_UAS.len()]
    } else {
        FIREFOX_UA
    };
    let enc = enc_choice(rng);
    let endpoints = [
        "/api/v2/me",
        "/api/v2/wallet",
        "/api/v2/tables",
        "/api/v2/games?limit=20",
        "/api/v2/notifications",
        "/api/v2/tables/42",
        "/api/v2/chat/history",
        "/api/v2/bets",
    ];
    for i in 0..target_len {
        let raw = endpoints[(i + (rng.next_u32() as usize % 3)) % endpoints.len()];
        let (path_only, query) = raw
            .split_once('?')
            .map_or((raw, None), |(p, q)| (p, Some(q)));
        let method = if path_only == "/api/v2/bets" && chance(rng, 70) {
            "POST"
        } else {
            "GET"
        };
        let referer = format!("{ORIGIN}/lobby");
        let mut hdrs = vec![
            ("User-Agent", ua),
            ("Accept", "application/json, text/plain, */*"),
            ("Accept-Encoding", enc),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Authorization", "PRESENT"),
            ("Cookie", "PRESENT"),
            ("Origin", ORIGIN),
            ("Referer", &referer),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Mode", "cors"),
            ("Sec-Fetch-Dest", "empty"),
        ];
        if is_chrome {
            hdrs.push(("Sec-Ch-Ua", "\"Chromium\";v=\"131\""));
        }
        push_req(ring, ts, method, path_only, query, &hdrs);
        ts += range_u64(rng, 350, 8_800);
    }
}

pub(crate) fn gen_benign_human(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let profile = rng.next_u32() % 20;
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    match profile {
        10..=13 => return gen_pwa_ajax_shopper(rng, ring, target_len, ts),
        14..=15 => return gen_authenticated_spa(rng, ring, target_len, ts),
        16..=18 => return gen_good_crawler(rng, ring, target_len, ts),
        19 => return gen_webhook(rng, ring, target_len, ts),
        _ => {}
    }

    let ua = match profile {
        0..=4 => CHROME_UAS[(rng.next_u32() as usize) % CHROME_UAS.len()],
        5 | 6 => FIREFOX_UA,
        7 => SAFARI_UA,
        _ => MOBILE_UAS[(rng.next_u32() as usize) % MOBILE_UAS.len()],
    };
    let is_chromium = profile <= 4;
    let is_incognito = chance(rng, 22);
    let enc = enc_choice(rng);
    let mut prev_path = "/".to_owned();
    for i in 0..target_len {
        let is_asset = i > 0 && chance(rng, 42);
        let is_cart_ajax = !is_asset && !is_incognito && i > 2 && chance(rng, 10);
        let path = if i == 0 {
            "/".to_owned()
        } else if is_asset {
            ASSETS[(rng.next_u32() as usize) % ASSETS.len()].to_owned()
        } else if is_cart_ajax {
            "/wp-admin/admin-ajax.php?action=cart".to_owned()
        } else {
            match i % 6 {
                1 | 2 => format!("/category/c-{}", range_u64(rng, 1, 10)),
                3 | 4 => format!("/product/sku-{}", range_u64(rng, 100, 150)),
                _ => {
                    if chance(rng, 45) {
                        "/cart".to_owned()
                    } else {
                        format!("/blog/p-{}", range_u64(rng, 1, 30))
                    }
                }
            }
        };
        let (path_only, query) = path
            .split_once('?')
            .map_or((path.as_str(), None), |(p, q)| (p, Some(q)));
        let referer = format!("{ORIGIN}{prev_path}");
        let mut hdrs = vec![
            ("User-Agent", ua),
            (
                "Accept",
                if is_asset {
                    "*/*"
                } else {
                    "text/html,application/xhtml+xml"
                },
            ),
            ("Accept-Encoding", enc),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Sec-Fetch-Site", if i == 0 { "none" } else { "same-origin" }),
            ("Sec-Fetch-Mode", if is_asset { "no-cors" } else { "navigate" }),
            ("Sec-Fetch-Dest", if is_asset { "script" } else { "document" }),
        ];
        if !is_incognito {
            hdrs.push(("Cookie", "PRESENT"));
        }
        if i > 0 && !is_incognito && !chance(rng, 15) {
            hdrs.push(("Referer", &referer));
        }
        if is_chromium {
            hdrs.push(("Sec-Ch-Ua", "\"Chromium\";v=\"131\""));
        }
        let method = if is_cart_ajax { "POST" } else { "GET" };
        push_req(ring, ts, method, path_only, query, &hdrs);
        if !is_asset && !is_cart_ajax {
            prev_path = path_only.to_owned();
            ts += range_u64(rng, 1_500, 14_000);
        } else {
            ts += range_u64(rng, 20, 260);
        }
    }
}
