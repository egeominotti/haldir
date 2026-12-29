//! Real `haldir run` processes: `/metrics` tells a sandbox that is off on purpose from one that is lost.
#![cfg(unix)]

use std::fs;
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

/// Another test may take one of the ports before the daemon does. Then the daemon ends, and is started with others.
async fn landlock_metrics(firewall_backend: &str) -> Vec<String> {
    for _ in 0..5 {
        if let Some(metrics) = metrics_of_a_daemon(firewall_backend).await { return metrics; }
    }
    panic!("haldir ended five times with firewall_backend = {firewall_backend}");
}

/// Nothing if it ends before it answers.
async fn metrics_of_a_daemon(firewall_backend: &str) -> Option<Vec<String>> {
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
    let admin = free_addr();
    let toml = fs::read_to_string(&config)
        .expect("read config")
        .replace("127.0.0.1:8080", &free_addr())
        .replace("127.0.0.1:9090", &admin)
        .replace("127.0.0.1:9091", &free_addr())
        .replace("127.0.0.1:2222", &free_addr())
        .replace("firewall_backend = \"none\"", &format!("firewall_backend = \"{firewall_backend}\""));
    assert!(toml.contains(&format!("firewall_backend = \"{firewall_backend}\"")));
    fs::write(&config, toml).expect("write config");

    let mut daemon = Daemon(
        Command::new(HALDIR)
            .args(["run", "--quiet", "--config"])
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("haldir run"),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(resp) = reqwest::get(format!("http://{admin}/metrics")).await {
            let body = resp.text().await.expect("metrics text");
            return Some(body.lines().filter(|l| l.starts_with("haldir_landlock_")).map(str::to_owned).collect());
        }
        if daemon.0.try_wait().expect("wait").is_some() { return None; }
        assert!(Instant::now() < deadline, "haldir did not start with firewall_backend = {firewall_backend}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn metrics_say_why_the_sandbox_is_off() {
    let mut with_firewall = landlock_metrics("nftables").await;
    with_firewall.sort();
    assert_eq!(with_firewall, ["haldir_landlock_enforced 0", "haldir_landlock_skipped_for_firewall 1"]);

    let without = landlock_metrics("none").await;
    assert!(without.contains(&"haldir_landlock_skipped_for_firewall 0".to_owned()), "{without:?}");
}
