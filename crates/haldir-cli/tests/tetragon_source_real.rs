//! Kernel detection that cannot receive anything must say so.

use std::fs;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

struct Daemon<'a> {
    child: Child,
    dir: &'a TempDir,
}

impl Drop for Daemon<'_> {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl<'a> Daemon<'a> {
    /// Returns a moment after the daemon has started.
    fn start(dir: &'a TempDir) -> Self {
        let _ = fs::remove_file(dir.path().join("audit.jsonl"));
        let child = Command::new(env!("CARGO_BIN_EXE_haldir"))
            .current_dir(dir.path())
            .args(["run", "--config", "haldir.toml"])
            .env("HALDIR_CANARY_SECRET", "11".repeat(32))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("run");
        let daemon = Self { child, dir };
        let started = Instant::now();
        while !daemon.log().contains("haldir runtime started") {
            assert!(started.elapsed() < Duration::from_secs(30), "{}", daemon.log());
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_millis(1_500));
        daemon
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap_or_default()
    }

    /// What it has said about Tetragon so far.
    fn warnings(&self) -> Vec<String> {
        let log = self.log();
        let warnings = log.lines().filter(|line| {
            line.contains("\"level\":\"WARN\"") && line.to_lowercase().contains("tetragon")
        });
        warnings.map(str::to_owned).collect()
    }
}

fn write_config(dir: &TempDir, source: &str) {
    let at = dir.path().display();
    let config = format!(
        "[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\n\
         check_listen_addr = \"127.0.0.1:0\"\n[ssh]\nenabled = false\n\
         [storage]\nsqlite_path = \"{at}/haldir.db\"\n\
         [observability]\naudit_jsonl_path = \"{at}/audit.jsonl\"\n\
         [tetragon]\nenabled = true\n{source}\n"
    );
    fs::write(dir.path().join("haldir.toml"), config).expect("config");
}

fn doctor(dir: &TempDir) -> Vec<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_haldir"))
        .current_dir(dir.path())
        .args(["doctor", "--config", "haldir.toml"])
        .env("HALDIR_CANARY_SECRET", "11".repeat(32))
        .output()
        .expect("doctor");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().filter(|line| line.contains("tetragon_source")).map(str::to_owned).collect()
}

#[test]
fn tetragon_without_a_source_is_reported() {
    let dir = TempDir::new().expect("tempdir");
    write_config(&dir, "");
    let warnings = Daemon::start(&dir).warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("tetragon.json_log_path"), "{warnings:?}");
    assert_eq!(doctor(&dir).len(), 1, "{:?}", doctor(&dir));
}

#[test]
fn a_tetragon_log_that_does_not_exist_is_reported() {
    let dir = TempDir::new().expect("tempdir");
    let log = dir.path().join("no-such.log");
    write_config(&dir, &format!("json_log_path = \"{}\"", log.display()));
    let warnings = Daemon::start(&dir).warnings();
    assert_eq!(warnings.len(), 1, "once, not at every try: {warnings:?}");
    assert!(warnings[0].contains("no-such.log"), "{warnings:?}");
    assert_eq!(doctor(&dir).len(), 1, "{:?}", doctor(&dir));

    fs::write(&log, "").expect("log");
    let warnings = Daemon::start(&dir).warnings();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(doctor(&dir).is_empty(), "{:?}", doctor(&dir));
}

#[test]
fn a_tetragon_log_that_disappears_is_reported_but_a_rotation_is_not() {
    let dir = TempDir::new().expect("tempdir");
    let log = dir.path().join("tetragon.log");
    write_config(&dir, &format!("json_log_path = \"{}\"", log.display()));
    fs::write(&log, "").expect("log");
    let daemon = Daemon::start(&dir);

    fs::rename(&log, dir.path().join("tetragon.log.1")).expect("rotate");
    std::thread::sleep(Duration::from_secs(1));
    fs::write(&log, "").expect("new log");
    std::thread::sleep(Duration::from_secs(6));
    assert!(daemon.warnings().is_empty(), "{:?}", daemon.warnings());

    fs::remove_file(&log).expect("remove");
    let removed = Instant::now();
    while daemon.warnings().is_empty() {
        assert!(removed.elapsed() < Duration::from_secs(20), "no warning: {}", daemon.log());
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(daemon.warnings().len(), 1, "{:?}", daemon.warnings());
}
