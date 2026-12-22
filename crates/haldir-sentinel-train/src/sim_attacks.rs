//! Adversarial synthetic window profiles (stealth AI agent, evasive scraper, slow attack).

use haldir_sentinel_proto::window_ring::RingWindow;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::Rng;

use crate::sim_attacks_web::{
    gen_api_cli_scraper, gen_card_testing, gen_cli_catalog_harvester, gen_search_flood,
    gen_spoofed_chrome_scraper, gen_wp_recon_enum,
};
use crate::sim_gen::{
    ASSETS, CHROME_UAS, ORIGIN, chance, enc_choice, push_req, push_req_status, range_u64,
};

const SCRAPER_UAS: [&str; 6] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_4) AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "python-httpx/0.27.2",
    "HeadlessChrome/126.0.6478.126",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/123.0.0.0 Safari/537.36",
];

const ROTATING_BROWSER_UAS: [&str; 6] = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.6 Safari/605.1.15",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36",
];

pub(crate) fn gen_stealth_ai_agent(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    let mode = rng.next_u32() % 20;
    if mode < 5 {
        return gen_search_flood(rng, ring, target_len, ts);
    }
    const DESKTOP_IDX: [usize; 4] = [0, 2, 3, 4];
    let ua_idx = DESKTOP_IDX[(rng.next_u32() as usize) % DESKTOP_IDX.len()];
    let ua = ROTATING_BROWSER_UAS[ua_idx];
    let is_chromium = matches!(ua_idx, 0 | 3);
    let enc = enc_choice(rng);
    let zero_asset_fast = mode < 12;
    let full_playwright = !zero_asset_fast && chance(rng, 55);
    let has_session_cookie = zero_asset_fast || full_playwright || chance(rng, 55);
    let think_ms = if zero_asset_fast { range_u64(rng, 280, 1_100) } else { range_u64(rng, 1_300, 4_200) };
    let base_item = range_u64(rng, 100, 2_000);
    let mut prev_path = if zero_asset_fast { "/products/".to_owned() } else { "/".to_owned() };
    for i in 0..target_len {
        let is_landing = full_playwright && i == 0;
        let is_asset = !zero_asset_fast && if full_playwright { i == 1 && chance(rng, 80) } else { i > 0 && chance(rng, 7) };
        let is_api = !zero_asset_fast && !is_landing && !is_asset && chance(rng, 33);
        let path = if is_landing {
            "/".to_owned()
        } else if is_asset {
            if full_playwright {
                "/wp-content/themes/store/style.css".to_owned()
            } else {
                ASSETS[(rng.next_u32() as usize) % ASSETS.len()].to_owned()
            }
        } else if is_api {
            if chance(rng, 60) {
                format!("/wp-json/wc/store/v1/products?page={}&per_page=20", i + 1)
            } else {
                format!("/api/v1/catalog/{}", base_item + i as u64)
            }
        } else if zero_asset_fast {
            match i % 3 {
                0 => format!("/products/sku-{}", base_item + i as u64),
                1 => format!("/product/item-{}", base_item + i as u64),
                _ => format!("/catalog/entry-{}", base_item + i as u64),
            }
        } else if chance(rng, 30) {
            format!("/collection/item-{}", base_item + (i as u64) * 2)
        } else {
            format!("/product/item-{}", base_item + (i as u64) * 2)
        };
        let (path_only, query) = path.split_once('?').map_or_else(
            || {
                let q = if zero_asset_fast {
                    if chance(rng, 65) { Some("currency=EUR&view=full") } else { Some("view=full&limit=50") }
                } else {
                    (!is_landing && !is_asset && !full_playwright && chance(rng, 35))
                        .then_some("view=full&limit=50")
                };
                (path.as_str(), q)
            },
            |(p, q)| (p, Some(q)),
        );
        let referer = format!("{ORIGIN}{prev_path}");
        let accept = if is_api {
            "application/json"
        } else if is_asset && !full_playwright {
            "*/*"
        } else {
            "text/html,application/xhtml+xml"
        };
        let sf_site = if i == 0 && !full_playwright && !zero_asset_fast { "none" } else { "same-origin" };
        let sf_mode = if is_api { "cors" } else if is_asset && !full_playwright { "no-cors" } else { "navigate" };
        let sf_dest = if is_api { "empty" } else if is_asset && !full_playwright { "script" } else { "document" };
        let mut hdrs = vec![
            ("User-Agent", ua),
            ("Accept", accept),
            ("Accept-Encoding", enc),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Sec-Fetch-Site", sf_site),
            ("Sec-Fetch-Mode", sf_mode),
            ("Sec-Fetch-Dest", sf_dest),
        ];
        if is_chromium {
            hdrs.push(("Sec-Ch-Ua", "\"Chromium\";v=\"131\""));
        }
        if has_session_cookie {
            hdrs.push(("Cookie", "PRESENT"));
        }
        if zero_asset_fast || full_playwright || (i > 0 && chance(rng, 45)) {
            hdrs.push(("Referer", &referer));
        }
        push_req(ring, ts, "GET", path_only, query, &hdrs);
        if !is_asset && !full_playwright && !zero_asset_fast {
            prev_path = path_only.to_owned();
        }
        ts += think_ms + range_u64(rng, 0, 320);
    }
}

pub(crate) fn gen_evasive_scraper(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    let start_id = range_u64(rng, 1_000, 50_000);
    let variant = rng.next_u32() % 20;

    if variant < 4 {
        return gen_api_cli_scraper(rng, ring, target_len, ts);
    }
    if variant < 8 {
        return gen_spoofed_chrome_scraper(rng, ring, target_len, ts);
    }
    if variant < 11 {
        return gen_cli_catalog_harvester(rng, ring, target_len, ts, start_id);
    }
    if variant < 17 {
        let path_mode = rng.next_u32() % 3;
        for i in 0..target_len {
            let ua = ROTATING_BROWSER_UAS[(i + (rng.next_u32() as usize % 2)) % ROTATING_BROWSER_UAS.len()];
            let path = match path_mode {
                0 => format!("/shop/product-{}", start_id + i as u64),
                1 => format!("/product/sku-{}", start_id + i as u64),
                _ => format!("/listings/entry-{}", start_id + i as u64),
            };
            let q = if chance(rng, 60) { Some("currency=EUR&sort=new") } else { None };
            let mut hdrs = vec![
                ("User-Agent", ua),
                ("Accept", "text/html,application/xhtml+xml"),
                ("Accept-Encoding", "gzip, deflate, br"),
            ];
            if chance(rng, 75) {
                hdrs.push(("Accept-Language", "en-US,en;q=0.9"));
            }
            if chance(rng, 5) {
                hdrs.push(("Cookie", "PRESENT"));
            }
            if chance(rng, 5) {
                hdrs.push(("Referer", ORIGIN));
            }
            push_req(ring, ts, "GET", &path, q, &hdrs);
            ts += range_u64(rng, 700, 7_500);
        }
        return;
    }

    let base_dt = range_u64(rng, 380, 1_150);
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
        ts += base_dt + range_u64(rng, 0, 70);
    }
}

pub(crate) fn gen_slow_attack(rng: &mut ChaCha8Rng, ring: &mut RingWindow, target_len: usize) {
    let mut ts = 1_766_340_000_000u64 + range_u64(rng, 0, 100_000);
    let enc = enc_choice(rng);
    let variant = rng.next_u32() % 20;

    if variant < 4 {
        return gen_card_testing(rng, ring, target_len, ts);
    }
    if variant < 7 {
        return gen_wp_recon_enum(rng, ring, target_len, ts);
    }
    if variant < 14 {
        let ua_idx = (rng.next_u32() as usize) % ROTATING_BROWSER_UAS.len();
        let ua = ROTATING_BROWSER_UAS[ua_idx];
        let is_chromium = matches!(ua_idx, 0 | 3 | 5);
        let auth_paths = [
            "/wp-login.php", "/my-account/", "/api/v1/auth/login", "/login", "/signin", "/oauth/token",
        ];
        let single_target = chance(rng, 55);
        let fixed_path = auth_paths[(rng.next_u32() as usize) % auth_paths.len()];
        let login_ref = format!("{ORIGIN}{fixed_path}");
        let use_alt = !single_target && chance(rng, 50);
        for i in 0..target_len {
            let method = if single_target || chance(rng, 85) { "POST" } else { "GET" };
            let path = if single_target {
                fixed_path
            } else if use_alt {
                if i % 2 == 0 { auth_paths[0] } else { auth_paths[1] }
            } else {
                auth_paths[(i + (rng.next_u32() as usize % 2)) % auth_paths.len()]
            };
            let mut hdrs = vec![
                ("User-Agent", ua),
                ("Accept", "application/json, text/html"),
                ("Accept-Language", "en-US,en;q=0.9"),
                ("Accept-Encoding", enc),
                ("Origin", ORIGIN),
                ("Sec-Fetch-Site", "same-origin"),
                ("Sec-Fetch-Mode", if path.starts_with("/api") || path.starts_with("/oauth") { "cors" } else { "navigate" }),
                ("Sec-Fetch-Dest", if path.starts_with("/api") || path.starts_with("/oauth") { "empty" } else { "document" }),
            ];
            if is_chromium {
                hdrs.push(("Sec-Ch-Ua", "\"Chromium\";v=\"131\""));
            }
            if chance(rng, 80) {
                hdrs.push(("Cookie", "PRESENT"));
            }
            if chance(rng, 85) {
                hdrs.push(("Referer", &login_ref));
            }
            let status = if chance(rng, 60) { 401 } else { 200 };
            push_req_status(ring, ts, method, path, None, &hdrs, status);
            ts += range_u64(rng, 3_000, 14_000);
        }
        return;
    }

    if variant < 17 {
        let ua = CHROME_UAS[(rng.next_u32() as usize) % CHROME_UAS.len()];
        let methods = ["OPTIONS", "PATCH", "DELETE", "PUT"];
        for i in 0..target_len {
            let path = format!("/api/v2/internal/obj/{i}");
            let hdrs = [
                ("User-Agent", ua),
                ("Accept", "application/json"),
                ("Authorization", "PRESENT"),
                ("Accept-Encoding", enc),
            ];
            let status = if chance(rng, 50) { 403 } else { 200 };
            push_req_status(ring, ts, methods[i % methods.len()], &path, Some("debug=1&fmt=raw"), &hdrs, status);
            ts += range_u64(rng, 500, 3_200);
        }
        return;
    }

    let base_dt = range_u64(rng, 3_200, 11_000);
    let ua = match rng.next_u32() % 3 { 0 => "", 1 => "python-httpx/0.27.2", _ => CHROME_UAS[0] };
    let api_mode = chance(rng, 45);
    for i in 0..target_len {
        let (method, path, q) = if api_mode {
            let m = if chance(rng, 60) { "POST" } else { "GET" };
            let p = if m == "POST" { "/api/v1/auth/login".to_owned() } else { format!("/api/v1/users/{}", 100 + i) };
            (m, p, if m == "POST" { Some("redirect=false") } else { None })
        } else {
            let m = if chance(rng, 80) { "POST" } else { "GET" };
            let p = match i % 3 { 0 => "/wp-login.php", 1 => "/login", _ => "/my-account" };
            (m, p.to_owned(), None)
        };
        let mut hdrs = vec![("Accept", if api_mode { "application/json" } else { "text/html" }), ("Accept-Encoding", enc)];
        if !ua.is_empty() { hdrs.push(("User-Agent", ua)); }
        if chance(rng, 55) { hdrs.push(("Origin", ORIGIN)); }
        if chance(rng, 50) { hdrs.push(("Authorization", "PRESENT")); }
        let status = if chance(rng, 50) { 401 } else { 200 };
        push_req_status(ring, ts, method, &path, q, &hdrs, status);
        ts += base_dt + range_u64(rng, 0, 900);
    }
}
