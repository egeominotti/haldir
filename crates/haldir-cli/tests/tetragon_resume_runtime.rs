//! A restart of the daemon goes on reading the Tetragon JSONL log where it stopped: nothing is
//! banned twice, nothing written in between is lost. Real runtime, real files, real SQLite.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use haldir_cli::runtime::{HaldirRuntime, RuntimeOptions};
use haldir_cli::secrets::LoadedSecrets;
use haldir_core::{DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::PqSigningKeyPair;
use tempfile::TempDir;

const DAY_SECS: u64 = 86_400;

/// `secs_ago` seconds before now, in the format Tetragon writes.
fn time(secs_ago: u64) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs();
    let at = now - secs_ago;
    let secs = at % DAY_SECS;
    // Days to a Gregorian date, with years counted from March.
    let days = at / DAY_SECS + 719_468;
    let (era, doe) = (days / 146_097, days % 146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = era * 400 + yoe + u64::from(month <= 2);
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    format!("{year}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.123456789Z")
}

fn event(pod: &str, secs_ago: u64) -> String {
    let time = time(secs_ago);
    format!(
        r#"{{"process_kprobe":{{"process":{{"pid":7,"pod":{{"namespace":"prod","name":"{pod}"}}}},"function_name":"security_file_open","action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-canary-sigkill"}},"cluster_name":"c","time":"{time}"}}"#
    ) + "\n"
}

async fn start(dir: &Path) -> HaldirRuntime {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Standalone,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.enabled = false;
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = dir.join("haldir.db").to_string_lossy().into_owned();
    cfg.tetragon.enabled = true;
    cfg.tetragon.json_log_path = Some(dir.join("tetragon.log").to_string_lossy().into_owned());
    let secrets = LoadedSecrets::from_parts(
        KeyRing::new(1, [0x55; 32], Vec::new()),
        [0x33; 32],
        None,
        None,
        Some(Arc::new(PqSigningKeyPair::generate().expect("keygen"))),
    );
    let options = RuntimeOptions { quiet: true, install_metrics: false };
    HaldirRuntime::start(cfg, secrets, options).await.expect("start")
}

/// Runs the daemon until it has stored a trip of `last_pod`, stops it, and returns every pod for
/// which a trip was stored so far, oldest first.
async fn run_until(dir: &Path, last_pod: &str) -> String {
    let rt = start(dir).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let audits = rt.store().list_audit_events(100).expect("audits");
        let mut pods = String::new();
        for audit in &audits {
            let haldir_core::ActorKey::Workload { pod, .. } = &audit.actor else {
                panic!("unexpected actor {:?}", audit.actor);
            };
            write!(pods, "{pod} ").expect("write");
        }
        if pods.ends_with(&format!("{last_pod} ")) {
            rt.shutdown().await.expect("shutdown");
            return pods;
        }
        assert!(Instant::now() < deadline, "no trip of {last_pod}, stored: {pods}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_restart_reads_what_was_written_meanwhile_and_nothing_twice() {
    let dir = TempDir::new().expect("tempdir");
    let log = dir.path().join("tetragon.log");
    std::fs::write(&log, event("a", 5)).expect("write");
    assert_eq!(run_until(dir.path(), "a").await, "a ");

    let text = std::fs::read_to_string(&log).expect("read") + &event("b", 3);
    std::fs::write(&log, text).expect("append");
    assert_eq!(run_until(dir.path(), "b").await, "a b ");

    // Rotated by Tetragon while Haldir was down, with an unread event on either side.
    let text = std::fs::read_to_string(&log).expect("read") + &event("c", 2);
    std::fs::write(&log, text).expect("append");
    std::fs::rename(&log, dir.path().join("tetragon-2026-01-02T03-04-05.000.log")).expect("rotate");
    std::fs::write(&log, event("d", 1)).expect("write new log");
    assert_eq!(run_until(dir.path(), "d").await, "a b c d ");
}

#[tokio::test]
async fn the_first_start_does_not_ban_for_the_history_in_the_log() {
    let dir = TempDir::new().expect("tempdir");
    let history = event("two-days-old", 2 * DAY_SECS) + &event("just-now", 5);
    std::fs::write(dir.path().join("tetragon.log"), history).expect("write");
    assert_eq!(run_until(dir.path(), "just-now").await, "just-now ");
}
