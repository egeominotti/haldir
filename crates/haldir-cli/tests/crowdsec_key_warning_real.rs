//! A plain CrowdSec API key is expected not to be allowed to send alerts. A configuration that has one
//! must still start, and the log must say what to use instead.

use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The log of a daemon with `secret` as its CrowdSec credentials, up to the end of its start.
fn log_of_start(dir: &Path, secret: &str) -> String {
    let config = format!(
        "[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\n\
         [ssh]\nenabled = false\n[storage]\nsqlite_path = \"{0}/haldir.db\"\n\
         [observability]\naudit_jsonl_path = \"{0}/audit.jsonl\"\n\
         [enforce]\ncrowdsec_lapi_url = \"http://127.0.0.1:9\"\ncrowdsec_api_key_env = \"HALDIR_CROWDSEC_API_KEY\"\n",
        dir.display()
    );
    fs::write(dir.join("haldir.toml"), config).expect("config");
    let mut run = Command::new(env!("CARGO_BIN_EXE_haldir"));
    run.current_dir(dir).args(["run", "--config", "haldir.toml"]);
    run.env("HALDIR_CANARY_SECRET", "11".repeat(32)).env("HALDIR_CROWDSEC_API_KEY", secret);
    let _daemon = Daemon(run.stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("run"));
    let started = Instant::now();
    loop {
        let log = fs::read_to_string(dir.join("audit.jsonl")).unwrap_or_default();
        if log.contains("haldir runtime started") {
            return log;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "not started: {log}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_plain_crowdsec_key_still_starts_with_a_warning() {
    let warns = |secret: &str| {
        let dir = TempDir::new().expect("tempdir");
        let log = log_of_start(dir.path(), secret);
        assert!(!log.contains(secret), "the secret is in the log");
        log.lines().any(|line| line.contains("\"WARN\"") && line.contains("cscli machines add"))
    };
    assert!(warns("0123456789abcdef"));
    assert!(!warns("haldir-machine:0123456789abcdef"));
}
