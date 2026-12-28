//! Real `haldir` runtime writing a real audit file: what an operator can learn from it, and how
//! many lines one noisy client may cost.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions, init_tracing};
use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_ROUTE_SCOPE, DeploymentMode, HaldirConfig,
    KeyRing, LogFormat, WafMode,
};
use serde_json::Value;
use tempfile::TempDir;

const NODE_SECRET: [u8; 32] = [0x21; 32];
const CANARY_SECRET: [u8; 32] = [0x43; 32];
const RATE_LIMIT_RPM: u32 = 5;
const SCRAPER_REQUESTS: u64 = 200;
const SCRAPER_IP: &str = "198.51.100.20";
const EDITOR_IP: &str = "198.51.100.21";
const VISITOR_IP: &str = "198.51.100.22";
const APP_IP: &str = "198.51.100.23";

async fn check(client: &reqwest::Client, addr: &str, ip: &str, method: &str, uri: &str) -> u16 {
    client
        .get(format!("http://{addr}/_haldir/check"))
        .header("x-forwarded-for", ip)
        .header("x-forwarded-method", method)
        .header("x-forwarded-uri", uri)
        .send()
        .await
        .expect("forward-auth check")
        .status()
        .as_u16()
}

fn waf_lines<'a>(events: &'a [Value], ip: &str) -> Vec<&'a Value> {
    events.iter().filter(|v| v["event"] == "waf_detection" && v["client_ip"] == ip).collect()
}

fn summed(lines: &[&Value]) -> u64 {
    lines.iter().map(|v| v["waf_count"].as_u64().expect("waf_count on every detection")).sum()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_log_explains_containment_and_coalesces_repeated_detections() {
    let dir = TempDir::new().expect("tempdir");
    let audit_path = dir.path().join("audit.jsonl");
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.enabled = true;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.ssh.enabled = false;
    cfg.waf.enabled = true;
    cfg.waf.mode = WafMode::Detect;
    cfg.waf.rate_limit_rpm = RATE_LIMIT_RPM;
    cfg.waf.login_attempt_limit = 2;
    cfg.storage.sqlite_path = dir.path().join("haldir.db").to_string_lossy().into_owned();
    cfg.observability.log_format = LogFormat::Json;
    cfg.observability.audit_jsonl_path = Some(audit_path.to_string_lossy().into_owned());
    init_tracing(&cfg.observability).expect("init tracing");

    let keyring = KeyRing::new(1, CANARY_SECRET, Vec::new());
    let runtime = HaldirRuntime::start(
        cfg,
        LoadedSecrets::from_parts(keyring.clone(), NODE_SECRET, None, None, None),
        RuntimeOptions { quiet: false, install_metrics: true },
    )
    .await
    .expect("start runtime");
    let addr = runtime.check_addr().expect("check addr").to_string();
    let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build().expect("client");

    // A scraper above the per-minute limit asks for a different page every time.
    for page in 0..SCRAPER_REQUESTS {
        assert_eq!(check(&client, &addr, SCRAPER_IP, "GET", &format!("/shop/p{page}?ref=ad")).await, 200);
    }
    // An editor trips the XSS lexer on one page, over and over.
    for _ in 0..4 {
        assert_eq!(check(&client, &addr, EDITOR_IP, "POST", "/admin/edit?body=%3Cscript%3Ealert(1)%3C/script%3E").await, 200);
    }
    // An app goes over the sign-in limit on a path that is only reported.
    for _ in 0..4 {
        let uri = "/reset/jane%40example.com/9f8e7d6c5b4a39281706f5e4d3c2b1a0/xmlrpc";
        assert_eq!(check(&client, &addr, APP_IP, "POST", uri).await, 200);
    }
    // A visitor presents a canary: this is the containment an operator has to judge.
    let engine = CanaryEngine::new(keyring, Vec::new());
    let token = engine.mint_stateless(CanaryKind::Route, CanaryId([0x5a; 8]), DEFAULT_HTTP_ROUTE_SCOPE);
    let uri = format!("/account/orders/{token}?email=jane%40example.com&session=s3cr3t");
    assert_eq!(check(&client, &addr, VISITOR_IP, "PUT", &uri).await, 403);

    // Coalescing is about log lines only: the metric counts every single detection.
    let admin = runtime.admin_addr().expect("admin addr");
    let metrics = client.get(format!("http://{admin}/metrics")).send().await.expect("metrics");
    let metrics = metrics.text().await.expect("metrics text");
    let sample = metrics
        .lines()
        .find(|l| l.starts_with("haldir_waf_detections_total") && l.contains("adaptive_rate_limit"))
        .expect("rate-limit sample");
    assert!(sample.ends_with(&format!(" {}", SCRAPER_REQUESTS - u64::from(RATE_LIMIT_RPM))), "{sample}");

    runtime.shutdown().await.expect("shutdown");

    let raw = fs::read_to_string(&audit_path).expect("read audit log");
    let events: Vec<Value> = raw.lines().map(|l| serde_json::from_str(l).expect("valid NDJSON")).collect();
    for line in raw.lines() {
        assert_eq!(line.matches("\"target\":").count(), 1, "duplicate target key: {line}");
        assert!(!line.contains("Some("), "Debug dump: {line}");
    }

    let audit = events
        .iter()
        .find(|v| v["event_kind"] == "security_audit" && v["client_ip"] == VISITOR_IP)
        .expect("containment audit event");
    assert_eq!(audit["method"], "PUT");
    assert_eq!(audit["path"], "/account/orders/[redacted]");
    for secret in [token.as_str(), "example.com", "s3cr3t", "9f8e7d6c"] {
        assert!(!raw.contains(secret), "`{secret}` must never reach the audit log");
    }

    let scraper = waf_lines(&events, SCRAPER_IP);
    let expected = SCRAPER_REQUESTS - u64::from(RATE_LIMIT_RPM);
    assert_eq!(summed(&scraper), expected, "shutdown must not lose coalesced detections");
    assert_eq!(scraper.len(), 2, "first detection plus one final summary");
    assert_eq!(scraper[0]["waf_count"], 1);
    assert!(scraper.iter().all(|v| v["target"] == "haldir_http::waf_enforce"));
    assert_eq!(scraper[0]["path"], "/shop/p5");
    assert_eq!(scraper[0]["method"], "GET");
    assert_eq!(scraper[1]["waf_coalesced"], true);
    assert_eq!(scraper[1]["waf_mixed_paths"], true);

    let editor = waf_lines(&events, EDITOR_IP);
    assert_eq!((editor.len(), summed(&editor)), (2, 4));
    assert_eq!(editor[1]["path"], "/admin/edit");
    assert_eq!(editor[1]["waf_mixed_paths"], false);

    let app = waf_lines(&events, APP_IP);
    assert_eq!((app.len(), summed(&app)), (1, 1), "one line when the limit is crossed");
    assert_eq!((&app[0]["path"], &app[0]["method"]), (&"/reset/[redacted]/[redacted]/xmlrpc".into(), &"POST".into()));
    assert_eq!(app[0]["waf_kind"], "login_brute_force");

    // The promotion report still sees every detection and still names the editor's page.
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/shadow-soak-report.sh");
    let out = Command::new("bash")
        .args([script, "--json", "--log", audit_path.to_str().expect("utf-8 path")])
        .output()
        .expect("run soak report");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).expect("report JSON");
    assert_eq!(report["summary"]["waf_detections"], expected + 5);
    assert_eq!(report["waf_breakdown"]["by_kind"]["adaptive_rate_limit"], expected);
    assert_eq!(report["waf_breakdown"]["by_kind"]["syntactic_xss"], 4);
    let edit = report["candidate_exclude_paths"]
        .as_array()
        .expect("candidates")
        .iter()
        .find(|c| c["path"] == "/admin/edit")
        .expect("editor page is a candidate");
    assert_eq!(edit["count"], 4);
    assert_eq!(report["verdict"], "REVIEW");
}

/// Runs the daemon for a moment and returns what it wrote to stderr about the audit log.
fn audit_warnings_of_a_daemon(dir: &Path, max_bytes: u64) -> Vec<String> {
    let at = dir.display();
    let config = format!(
        "[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\n\
         check_listen_addr = \"127.0.0.1:0\"\n[ssh]\nenabled = false\n\
         [storage]\nsqlite_path = \"{at}/haldir.db\"\n[observability]\n\
         audit_jsonl_path = \"{at}/audit.jsonl\"\naudit_max_bytes = {max_bytes}\naudit_max_backups = 2\n"
    );
    fs::write(dir.join("haldir.toml"), config).expect("config");
    let stderr = File::create(dir.join("stderr")).expect("stderr");
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_haldir"))
        .current_dir(dir)
        .args(["run", "--config", "haldir.toml"])
        .env("HALDIR_CANARY_SECRET", "11".repeat(32))
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("run");
    let read = || fs::read_to_string(dir.join("stderr")).expect("read stderr");
    let started = std::time::Instant::now();
    while !read().contains("haldir runtime started") && started.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(300));
    let _ = daemon.kill();
    let _ = daemon.wait();
    assert!(read().contains("haldir runtime started"), "{}", read());
    read().lines().filter(|line| line.starts_with("warning: audit log")).map(str::to_owned).collect()
}

#[test]
fn an_audit_log_that_cannot_be_rotated_goes_on_and_says_so_once() {
    let dir = TempDir::new().expect("tempdir");
    fs::create_dir(dir.path().join("audit.jsonl.1")).expect("in the way of the backup");
    let old = "{\"message\":\"full since last month\"}\n".repeat(100);
    fs::write(dir.path().join("audit.jsonl"), &old).expect("old log");
    let warnings = audit_warnings_of_a_daemon(dir.path(), old.len() as u64);
    let log = fs::read_to_string(dir.path().join("audit.jsonl")).expect("audit log");
    assert!(log.contains("haldir runtime started"), "{log}");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("cannot be rotated"), "{warnings:?}");
}

/// The warning about a log that cannot be rotated goes to stderr. If nobody reads that, the log
/// itself has to go on.
#[test]
fn an_audit_log_goes_on_when_it_cannot_be_rotated_and_nobody_reads_stderr() {
    const MAX_BYTES: u64 = 300_000; // More than a pipe takes, so stderr is stuck by then.
    let dir = TempDir::new().expect("tempdir");
    let at = dir.path().display();
    fs::create_dir(dir.path().join("audit.jsonl.1")).expect("in the way of the backup");
    let config = format!(
        "mode = \"forward_auth\"\ntrusted_proxies = [\"127.0.0.0/8\"]\n[waf]\nenabled = true\nmode = \"detect\"\n\
         [http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\n\
         check_listen_addr = \"127.0.0.1:0\"\n[ssh]\nenabled = false\n\
         [storage]\nsqlite_path = \"{at}/haldir.db\"\n[observability]\n\
         audit_jsonl_path = \"{at}/audit.jsonl\"\naudit_max_bytes = {MAX_BYTES}\naudit_max_backups = 5\n"
    );
    fs::write(dir.path().join("haldir.toml"), config).expect("config");
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_haldir"))
        .current_dir(dir.path())
        .args(["run", "--config", "haldir.toml"])
        .env("HALDIR_CANARY_SECRET", "11".repeat(32))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run");
    let mut stderr = BufReader::new(daemon.stderr.take().expect("stderr"));
    let started = stderr.by_ref().lines().map_while(Result::ok).find(|line| line.contains("haldir runtime started"));
    let started: Value = serde_json::from_str(&started.expect("started")).expect("JSON");
    let addr = started["check_addr"].as_str().expect("check address");

    // From here on nobody reads stderr. Each request is an event of another client.
    let log = dir.path().join("audit.jsonl");
    let size = || fs::metadata(&log).expect("audit log").len();
    for n in 0..3000_u32 {
        if size() >= MAX_BYTES + 100_000 { break; }
        let mut stream = TcpStream::connect(addr).expect("connect");
        let request = format!(
            "GET /_haldir/check HTTP/1.1\r\nHost: haldir\r\nConnection: close\r\nX-Forwarded-Method: GET\r\n\
             X-Forwarded-Uri: /edit?body=%3Cscript%3Ealert(1)%3C/script%3E\r\nX-Forwarded-For: 198.18.{}.{}\r\n\r\n",
            n / 250, n % 250 + 1
        );
        stream.write_all(request.as_bytes()).expect("request");
        let _ = stream.read_to_end(&mut Vec::new());
    }
    let _ = daemon.kill();
    let _ = daemon.wait();
    assert!(size() >= MAX_BYTES + 100_000, "the log ended at {} bytes", size());
}

/// Logs written by v0.3.6 and older carry no `waf_count`: one line is one detection.
#[test]
fn soak_report_reads_old_logs_and_never_suggests_a_redacted_path() {
    let dir = TempDir::new().expect("tempdir");
    let log = dir.path().join("mixed.jsonl");
    let old = r#"{"level":"WARN","event":"waf_detection","waf_kind":"syntactic_xss","waf_fingerprint":"xss:tag","waf_mode":"detect","client_ip":"192.0.2.7","path":"/cms/save"}"#;
    let line = |path: &str, count: &str, mixed: bool| {
        format!(
            r#"{{"level":"WARN","event":"waf_detection","waf_kind":"syntactic_xss","waf_fingerprint":"xss:tag","waf_mode":"detect","client_ip":"192.0.2.8","path":"{path}","waf_count":{count},"waf_mixed_paths":{mixed},"waf_mixed_fingerprints":false}}"#
        )
    };
    let body = [
        old.to_owned(),
        old.to_owned(),
        line("/cms/save", "7", false),
        line("/reset/[redacted]", "5", false),
        line("/wp-login.php", "40", true),
        line("/broken", "\"many\"", false),
        line("/broken", "-3", false),
    ]
    .join("\n");
    fs::write(&log, body).expect("write log");
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/shadow-soak-report.sh");
    let run = |extra: &[&str]| {
        let out = Command::new("bash")
            .args([script, "--log", log.to_str().expect("utf-8 path")])
            .args(extra)
            .output()
            .expect("run soak report");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).expect("utf-8 report")
    };
    let report: Value = serde_json::from_str(&run(&["--json"])).expect("report JSON");
    assert_eq!(report["summary"]["waf_detections"], 2 + 7 + 5 + 40 + 1 + 1);
    let paths = report["waf_breakdown"]["top_paths"].as_array().expect("top paths");
    let count_of = |p: &str| paths.iter().find(|e| e["path"] == p).map(|e| e["count"].clone());
    assert_eq!(count_of("/cms/save"), Some(9.into()));
    assert_eq!(count_of("/wp-login.php"), Some(1.into()), "a mixed line only proves one hit on its path");
    assert_eq!(report["waf_breakdown"]["unattributed_path_hits"], 39);

    let markdown = run(&[]);
    assert!(markdown.contains("exclude_paths = [\"/cms/save\"]"), "{markdown}");
    assert!(markdown.contains("`/reset/[redacted]`"), "still listed for inspection: {markdown}");
}
