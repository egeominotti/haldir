//! Real `haldir run`: a proxy that is missing from `trusted_proxies` must not go unnoticed.
#![cfg(unix)]

use std::fs::{self, File};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const HALDIR: &str = env!("CARGO_BIN_EXE_haldir");

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_addr() -> String {
    TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr").to_string()
}

/// The warnings about proxies after three checks of `uri` for `client` as a reverse proxy sends them and one
/// without its headers.
async fn proxy_warnings(trusted_proxies: &str, client_ip: &str, uri: &str) -> Vec<String> {
    let dir = TempDir::new().expect("tempdir");
    let config = dir.path().join("haldir.toml");
    let init = Command::new(HALDIR)
        .args(["init", "--output"])
        .arg(&config)
        .arg("--data-dir")
        .arg(dir.path().join("data"))
        .output()
        .expect("haldir init");
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let check = free_addr();
    let written = "trusted_proxies = [\"127.0.0.1/8\", \"::1/128\"]";
    let toml = fs::read_to_string(&config).expect("read config");
    assert!(toml.contains(written) && toml.contains("exploit_traps = false") && !toml.contains("\n[waf]"), "{toml}");
    let toml = toml
        .replace("exploit_traps = false", "exploit_traps = true")
        .replace(written, &format!("trusted_proxies = [{trusted_proxies}]"))
        .replace("127.0.0.1:8080", &free_addr())
        .replace("127.0.0.1:9090", &free_addr())
        .replace("127.0.0.1:9091", &check)
        .replace("127.0.0.1:2222", &free_addr());
    fs::write(&config, format!("{toml}\n[waf]\nenabled = true\nmode = \"tarpit\"\n")).expect("write config");

    let log = dir.path().join("haldir.log");
    let _daemon = Daemon(
        Command::new(HALDIR)
            .args(["run", "--quiet", "--config"])
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(File::create(&log).expect("log"))
            .spawn()
            .expect("haldir run"),
    );
    let client = reqwest::Client::new();
    let url = format!("http://{check}/_haldir/check");
    let deadline = Instant::now() + Duration::from_secs(30);
    while client.get(&url).send().await.is_err() {
        assert!(Instant::now() < deadline, "haldir did not start");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for _ in 0..3 {
        let request = client.get(&url).header("X-Original-URI", uri).header("X-Haldir-Client-IP", client_ip);
        request.send().await.expect("check");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let text = fs::read_to_string(&log).expect("read log");
    text.lines().filter(|line| line.contains("trusted_proxies")).map(str::to_owned).collect()
}

#[tokio::test]
async fn a_proxy_missing_from_trusted_proxies_is_named_in_the_log() {
    let warnings = proxy_warnings("\"10.99.0.1/32\"", "198.51.100.7", "/shop/").await;
    assert!(!warnings.is_empty(), "nothing in the log tells the operator");
    // One line in each minute, and the test may run across the end of one.
    assert!(warnings.len() <= 2, "one line for each request: {warnings:?}");
    assert!(warnings[0].contains("WARN") && warnings[0].contains("127.0.0.1"), "{}", warnings[0]);

    assert_eq!(proxy_warnings("\"127.0.0.1/8\"", "198.51.100.7", "/shop/").await, Vec::<String>::new());
}

/// By default a Kubernetes cluster hides the address of a visitor behind one of its own. If it is banned,
/// everybody is.
#[tokio::test]
async fn a_ban_for_a_proxy_that_stands_for_its_visitors_is_named_in_the_log() {
    let trusted = "\"127.0.0.1/8\", \"10.42.0.0/16\"";
    let warnings = proxy_warnings(trusted, "10.42.0.1", "/.env").await;
    assert!(!warnings.is_empty(), "nothing in the log tells the operator");
    assert!(warnings.len() <= 2, "one line for each request: {warnings:?}");
    assert!(warnings[0].contains("WARN") && warnings[0].contains("10.42.0.1"), "{}", warnings[0]);

    let warnings = proxy_warnings(trusted, "10.42.0.1", "/shop?id=1%27%20UNION%20SELECT%20password%20FROM%20users--").await;
    assert!(!warnings.is_empty(), "nothing in the log tells the operator of the ban by the WAF");

    assert_eq!(proxy_warnings(trusted, "10.42.0.1", "/shop/").await, Vec::<String>::new());
    assert_eq!(proxy_warnings(trusted, "198.51.100.7", "/.env").await, Vec::<String>::new());
}
