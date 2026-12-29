//! Response DLP that only reports lets an answer pass at once, and must still see every leak in it.

use std::fs;
use std::net::SocketAddr;
use std::time::Duration;

use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions, init_tracing};
use haldir_core::{DeploymentMode, HaldirConfig, KeyRing, LogFormat, WafMode};
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};

const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";

/// An app that writes its answer in these parts, a moment after one another. Then it is quiet if the answer `stays_open`.
fn answer(path: &str) -> (Vec<String>, bool) {
    match path {
        // Cut in the middle of the leak.
        "/whole" => (vec![PASSWD[..40].to_owned(), PASSWD[40..].to_owned()], false),
        "/long" => (vec![PASSWD.to_owned(), "x\n".repeat(40_000)], true),
        "/left" => (vec![PASSWD.to_owned()], true),
        _ => (vec!["hello ".to_owned(), "world".to_owned()], false),
    }
}

async fn app() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let addr = listener.local_addr().expect("app addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut head, mut buf) = (String::new(), [0u8; 4096]);
                while !head.contains("\r\n\r\n") {
                    let n = stream.read(&mut buf).await.expect("request");
                    head.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
                let (parts, stays_open) = answer(head.split(' ').nth(1).expect("path"));
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n").await;
                for part in parts {
                    let _ = stream.write_all(part.as_bytes()).await;
                    sleep(Duration::from_millis(50)).await;
                }
                if stays_open { let _ = stream.read(&mut buf).await; }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leak_that_is_only_reported_is_found_in_every_answer() {
    let app_addr = app().await;
    let dir = TempDir::new().expect("tempdir");
    let log = dir.path().join("audit.jsonl");
    let mut cfg = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, ..HaldirConfig::default() };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{app_addr}"));
    cfg.ssh.enabled = false;
    (cfg.waf.enabled, cfg.waf.response_dlp_enabled, cfg.waf.response_dlp_mode) = (true, true, WafMode::Detect);
    cfg.storage.sqlite_path = dir.path().join("haldir.db").to_string_lossy().into_owned();
    cfg.observability.log_format = LogFormat::Json;
    cfg.observability.audit_jsonl_path = Some(log.to_string_lossy().into_owned());
    init_tracing(&cfg.observability).expect("init tracing");
    let secrets = LoadedSecrets::from_parts(KeyRing::new(1, [0x43; 32], Vec::new()), [0x21; 32], None, None, None);
    let runtime = HaldirRuntime::start(cfg, secrets, RuntimeOptions { quiet: true, install_metrics: true }).await.expect("start");
    let (site, admin) = (runtime.http_addr().expect("http"), runtime.admin_addr().expect("admin"));
    let client = reqwest::Client::new();
    let reported = async || {
        // What has been reported a moment later.
        sleep(Duration::from_millis(300)).await;
        let metrics = client.get(format!("http://{admin}/metrics")).send().await.expect("metrics").text().await.expect("text");
        let leaks = metrics.lines().filter(|line| line.starts_with("haldir_response_dlp_blocks_total{") && line.contains("mode=\"detect\""));
        leaks.filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok()).sum::<u64>()
    };
    let page = async |path: &str| client.get(format!("http://{site}{path}")).send().await.expect("answer");

    assert_eq!(page("/clean").await.text().await.expect("text"), "hello world");
    assert_eq!(reported().await, 0);
    assert_eq!(page("/whole").await.text().await.expect("text"), PASSWD);
    assert_eq!(reported().await, 1, "when the answer is over");
    let mut long = page("/long").await;
    let mut taken = 0;
    while taken < PASSWD.len() + 80_000 {
        taken += timeout(Duration::from_secs(3), long.chunk()).await.expect("at once").expect("part").expect("more").len();
    }
    assert_eq!(reported().await, 2, "while the answer goes on");
    let mut left = page("/left").await;
    assert_eq!(timeout(Duration::from_secs(3), left.chunk()).await.expect("at once").expect("part").expect("some"), PASSWD);
    drop(left);
    assert_eq!(reported().await, 3, "after the client has left");
    drop(long);
    assert_eq!(reported().await, 3, "and each only once");

    runtime.shutdown().await.expect("shutdown");
    let lines: Vec<Value> = fs::read_to_string(&log).expect("log").lines().map(|line| serde_json::from_str(line).expect("json")).collect();
    let paths: Vec<_> = lines.iter().filter(|line| line["event"] == "response_dlp_triggered").map(|line| (line["path"].clone(), line["dlp_mode"].clone())).collect();
    assert_eq!(paths, ["/whole", "/long", "/left"].map(|path| (Value::from(path), Value::from("detect"))));
}
