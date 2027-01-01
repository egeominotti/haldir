#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Zero-mock function-level profiling harness for `haldir-core`, `haldir-enforce`,
//! and `haldir-storage`. Designed to run inside an ephemeral Proxmox KVM VM under
//! `setarch -R taskset -c 0-1` with `perf`, `valgrind --tool=callgrind`, and `heaptrack`.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryId, CanaryKind, CanaryTripRecord,
    CognitiveTarpit, ContainmentState, EnforcementAction, EnforcementCommand, KeyRing,
    MazeTemplate, PassiveOnlySanitizer, SinkSubmission, TarpitSinkMode, compute_http_fingerprint,
    derive_sink_actor_id, detect_exploit_with_source, evaluate_tarpit_sink, normalize_path,
    normalize_path_cow, parse_tls_client_hello_ja4,
};
use haldir_enforce::{BanTable, plan_xdp_update};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use serde::Serialize;

#[derive(Serialize)]
struct BenchRow {
    name: &'static str,
    iters: u64,
    total_ns: u64,
    ns_per_op: f64,
}

#[derive(Serialize)]
struct HarnessOutput {
    results: Vec<BenchRow>,
}

fn parse_args() -> (String, u64) {
    let mut bench = "all".to_owned();
    let mut iters: u64 = 100_000;
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args.get(i).map(String::as_str) {
            Some("--bench") => {
                if let Some(v) = args.get(i + 1) {
                    bench = v.clone();
                    i += 1;
                }
            }
            Some("--iters") => {
                if let Some(v) = args.get(i + 1)
                    && let Ok(n) = v.parse::<u64>()
                {
                    iters = n.max(1);
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    (bench, iters)
}

fn run_bench<F: FnMut()>(name: &'static str, iters: u64, mut f: F) -> BenchRow {
    let warmup = (iters / 20).clamp(1, 500);
    for _ in 0..warmup {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let total_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    BenchRow {
        name,
        iters,
        total_ns,
        ns_per_op: total_ns as f64 / iters as f64,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (target, iters) = parse_args();
    let run_one = |name: &str| target == "all" || target == name;
    let mut results = Vec::new();

    if run_one("canonical_clean") {
        results.push(run_bench("canonical_clean", iters, || {
            let r = normalize_path(black_box("/prodotto/borsa-balenciaga-rodeo-media-nero"));
            let _ = black_box(r);
        }));
    }

    if run_one("canonical_trailing_slash") {
        results.push(run_bench("canonical_trailing_slash", iters, || {
            let r = normalize_path(black_box("/shop/women/bags/"));
            let _ = black_box(r);
        }));
    }

    if run_one("canonical_cow_trailing") {
        results.push(run_bench("canonical_cow_trailing", iters, || {
            let r = normalize_path_cow(black_box("/shop/women/bags/"));
            let _ = black_box(r);
        }));
    }

    if run_one("canary_scan_clean") {
        let keyring = KeyRing::new(1, [0x42u8; 32], Vec::new());
        let engine = CanaryEngine::new(keyring, Vec::new());
        let path = normalize_path("/prodotto/borsa-rodeo")?;
        let headers: Vec<(String, String)> = vec![
            ("authorization".to_owned(), "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.sig".to_owned()),
            ("x-api-key".to_owned(), "pk_live_normal_customer_key_1234567890".to_owned()),
            (
                "cookie".to_owned(),
                "woocommerce_cart_hash=abc123; wp_woocommerce_session=def456; _ga=GA1.2.123456.789; consent=yes".to_owned(),
            ),
            ("user-agent".to_owned(), "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/131.0".to_owned()),
        ];
        results.push(run_bench("canary_scan_clean", iters, || {
            let r = engine.scan_http_headers_and_uri(
                black_box(&path),
                black_box(Some("page=2&sort=price&currency=EUR")),
                black_box(&headers),
            );
            let _ = black_box(r);
        }));
    }

    if run_one("exploit_traps_clean") {
        let uri = "/shop/bags?color=black&size=medium&page=2";
        let headers: [(&str, &str); 10] = [
            ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"),
            ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            ("accept-language", "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7"),
            ("referer", "https://dmluxurybrands.com/shop/"),
            ("origin", "https://dmluxurybrands.com"),
            ("x-forwarded-for", "83.99.206.161"),
            ("x-real-ip", "83.99.206.161"),
            ("x-api-version", "2026-12"),
            ("cookie", "woocommerce_cart_hash=abc123; consent=accepted"),
            ("cache-control", "max-age=0"),
        ];
        results.push(run_bench("exploit_traps_clean", iters, || {
            let r = detect_exploit_with_source(black_box(uri), black_box(&headers));
            let _ = black_box(r);
        }));
    }

    if run_one("exploit_traps_hit") {
        let uri = "/?id=1+AND+SLEEP(5)";
        let headers = [("user-agent", "Mozilla/5.0")];
        results.push(run_bench("exploit_traps_hit", iters, || {
            let r = detect_exploit_with_source(black_box(uri), black_box(&headers));
            let _ = black_box(r);
        }));
    }

    if run_one("actor_fingerprint") {
        let names: [&str; 15] = [
            "host", "user-agent", "accept", "accept-language", "accept-encoding",
            "referer", "cookie", "origin", "sec-fetch-dest", "sec-fetch-mode",
            "sec-fetch-site", "sec-ch-ua", "upgrade-insecure-requests", "cache-control", "pragma",
        ];
        let ua = Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/131.0");
        let ja4 = Some("t13d1516h2_8daaf6152771_b0da82dd1658");
        results.push(run_bench("actor_fingerprint", iters, || {
            let r = compute_http_fingerprint(black_box("GET"), black_box(&names), black_box(ua), black_box(ja4));
            let _ = black_box(r);
        }));
    }

    if run_one("ja4_client_hello") {
        let ch = sample_tls13_client_hello();
        results.push(run_bench("ja4_client_hello", iters, || {
            let r = parse_tls_client_hello_ja4(black_box(&ch));
            let _ = black_box(r);
        }));
    }

    if run_one("tarpit_sink_stealth") {
        let secret = [0x77u8; 32];
        let actor = derive_sink_actor_id(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 14)),
            Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/131.0"),
            Some("t13d1516h2_8daaf6152771_b0da82dd1658"),
        );
        let path = normalize_path("/api/v2/export/snapshot")?;
        let sub = SinkSubmission::default();
        let sink_iters = (iters / 20).max(500);
        results.push(run_bench("tarpit_sink_stealth", sink_iters, || {
            let r = evaluate_tarpit_sink(
                TarpitSinkMode::Stealth,
                black_box(&secret),
                black_box(actor),
                black_box(&path),
                black_box("https://dmluxurybrands.com"),
                MazeTemplate::Enterprise,
                None,
                false,
                black_box(&sub),
            );
            let _ = black_box(r);
        }));
    }

    if run_one("tarpit_sink_tetris") {
        let secret = [0x77u8; 32];
        let actor = derive_sink_actor_id(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 15)),
            Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/131.0"),
            Some("t13d1516h2_8daaf6152771_b0da82dd1658"),
        );
        let path = normalize_path("/admin/console")?;
        let sub = SinkSubmission { rot: Some(1), col: Some(4), ..SinkSubmission::default() };
        let sink_iters = (iters / 20).max(500);
        results.push(run_bench("tarpit_sink_tetris", sink_iters, || {
            let r = evaluate_tarpit_sink(
                TarpitSinkMode::Tetris,
                black_box(&secret),
                black_box(actor),
                black_box(&path),
                black_box("https://dmluxurybrands.com"),
                MazeTemplate::Enterprise,
                None,
                false,
                black_box(&sub),
            );
            let _ = black_box(r);
        }));
    }

    if run_one("sanitizer_passive") {
        let tarpit = CognitiveTarpit::with_template(
            [0x77u8; 32],
            "https://dmluxurybrands.com",
            MazeTemplate::Wordpress,
        );
        let wp_path = normalize_path("/wp-admin/options-general.php")?;
        let sample = tarpit.page(&wp_path, "", false, 1_798_600_000_000);
        let raw_html = sample.body.as_str().to_owned();
        let san_iters = (iters / 10).max(500);
        results.push(run_bench("sanitizer_passive", san_iters, || {
            let r = PassiveOnlySanitizer::sanitize(black_box(&raw_html), black_box("https://dmluxurybrands.com"));
            let _ = black_box(r);
        }));
    }

    if run_one("ban_table_check") {
        let allow: Vec<IpNet> = vec!["127.0.0.1/32".parse()?, "10.0.0.0/8".parse()?];
        let table = BanTable::new(allow);
        let actor = ActorKey::Session {
            ip: IpAddr::V4(Ipv4Addr::new(83, 99, 206, 161)),
            fingerprint: [0x11u8; 16],
        };
        let now_ms = 1_797_780_000_000u64;
        results.push(run_bench("ban_table_check", iters, || {
            let r = table.check(black_box(&actor), black_box(None), black_box(now_ms));
            let _ = black_box(r);
        }));
    }

    if run_one("ban_table_rehydrate_2k") {
        let now_ms = 1_797_780_000_000u64;
        let cmds: Vec<EnforcementCommand> = (0u32..2_000)
            .map(|i| {
                let ip = IpAddr::V4(Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8));
                EnforcementCommand::new(
                    EnforcementAction::DropIp { ip, ttl_secs: 3600 },
                    None,
                    1,
                    now_ms,
                    3600,
                )
            })
            .collect();
        let rehyd_iters = (iters / 25_000).clamp(1, 5);
        results.push(run_bench("ban_table_rehydrate_2k", rehyd_iters, || {
            let table = BanTable::new(Vec::new());
            table.apply_batch(black_box(&cmds), now_ms);
            let _ = black_box(table);
        }));
    }

    if run_one("xdp_plan_update") {
        let allow: Vec<IpNet> = vec![
            "127.0.0.1/32".parse()?, "10.0.0.0/8".parse()?, "100.64.0.0/10".parse()?,
            "172.16.0.0/12".parse()?, "192.168.0.0/16".parse()?, "::1/128".parse()?,
            "fd7a:115c:a1e0::/48".parse()?, "198.18.0.0/15".parse()?,
        ];
        let cmd = EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)),
                ttl_secs: 3600,
            },
            None,
            1,
            1_797_780_000_000,
            3600,
        );
        results.push(run_bench("xdp_plan_update", iters, || {
            let r = plan_xdp_update(black_box(&cmd), black_box(&allow), black_box(10_000_000));
            let _ = black_box(r);
        }));
    }

    if run_one("sqlite_count_and_active") {
        let dir = tempfile::tempdir()?;
        let store = SqliteStore::open(&dir.path().join("profile.db"))?;
        let now_ms = 1_797_780_000_000u64;
        for i in 0u32..400 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8));
            let created = if i < 360 { now_ms - 7_200_000 } else { now_ms - 60_000 };
            let cmd = EnforcementCommand::new(
                EnforcementAction::DropIp { ip, ttl_secs: 3600 },
                None,
                1,
                created,
                3600,
            );
            let trip = CanaryTripRecord {
                timestamp_ms: created,
                actor: ActorKey::Ip(ip),
                canary_id: CanaryId([0, 0, 0, 0, (i >> 24) as u8, (i >> 16) as u8, (i >> 8) as u8, i as u8]),
                kind: CanaryKind::Route,
                token_hash: [0x22; 32],
                source: "http".to_owned(),
                action: cmd.action.clone(),
                shadow_mode: false,
            };
            let audit = AuditRecord {
                timestamp_ms: created,
                actor: ActorKey::Ip(ip),
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: Some(trip.canary_id),
                canary_kind: Some(CanaryKind::Route),
                action: Some(cmd.action.clone()),
                decision: "drop_ip".to_owned(),
                shadow_mode: false,
                reason: "route_canary".to_owned(),
            };
            store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit)?;
        }
        let sql_iters = (iters / 200).clamp(50, 500);
        results.push(run_bench("sqlite_count_and_active", sql_iters, || {
            let c = store.count_rows();
            let a = store.list_active_enforcements(black_box(now_ms), 200);
            let _ = black_box((c, a));
        }));
        store.close()?;
    }

    println!("{}", serde_json::to_string_pretty(&HarnessOutput { results })?);
    Ok(())
}

fn sample_tls13_client_hello() -> Vec<u8> {
    let mut body = Vec::with_capacity(256);
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0xab; 32]); // client random
    body.push(32); // session id len
    body.extend_from_slice(&[0xcd; 32]);
    let ciphers: [u16; 7] = [0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02f, 0xc02b, 0xcca9];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression methods: null
    let mut exts = Vec::with_capacity(128);
    let push_ext = |buf: &mut Vec<u8>, et: u16, data: &[u8]| {
        buf.extend_from_slice(&et.to_be_bytes());
        buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
        buf.extend_from_slice(data);
    };
    push_ext(&mut exts, 0x1a1a, &[]); // GREASE
    let host = b"shop.example.com";
    let mut sni = Vec::with_capacity(host.len() + 5);
    sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni.extend_from_slice(host);
    push_ext(&mut exts, 0x0000, &sni);
    push_ext(&mut exts, 0x0010, &[0, 12, 2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']);
    push_ext(&mut exts, 0x002b, &[6, 0x2a, 0x2a, 0x03, 0x04, 0x03, 0x03]);
    push_ext(&mut exts, 0x000d, &[8, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03]);
    push_ext(&mut exts, 0x000a, &[0, 6, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17]); // X25519MLKEM768 + X25519 + P256
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let mut rec = Vec::with_capacity(hs_len + 9);
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&((hs_len + 4) as u16).to_be_bytes());
    rec.push(0x01);
    rec.extend_from_slice(&[(hs_len >> 16) as u8, (hs_len >> 8) as u8, hs_len as u8]);
    rec.extend_from_slice(&body);
    rec
}
