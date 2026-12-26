//! `--config` lookup shared by every operator command, driven through the real binary.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

const SYSTEM_CONFIG: &str = "/etc/haldir/haldir.toml";

fn haldir(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_haldir"))
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run haldir")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn workspace() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    let out = haldir(dir.path(), &["init"]);
    assert!(out.status.success(), "haldir init: {}", stderr(&out));
    dir
}

/// Every operator command that reads a configuration, without `--config`.
const OPERATOR_COMMANDS: &[&[&str]] = &[
    &["bans", "list", "--json"],
    &["bans", "unban", "192.0.2.7", "--json"],
    &["bans", "ban-cidr", "198.51.100.0/24", "--json"],
    &["bans", "dead-letters", "--json"],
    &["bans", "requeue-dead-letters"],
    &["unban", "192.0.2.7", "--json"],
    &["check", "--uri", "/", "--json"],
    &["canary", "list", "--json"],
    &["canary", "generate", "--kind", "bearer"],
    &["canary", "revoke", "--id", "0000000000000000"],
    &["canary", "plant", "--dir", "decoys"],
    &["validate-config"],
    &["emit-bait"],
    &["emit-wp-plugin"],
    &["test-alert"],
    &["status", "--json"],
    &["report", "--format", "json"],
    &["report", "--fleet", "--format", "json"],
    &["peer", "status", "--json"],
    &["reload", "--pid", "999999999"],
];

#[test]
fn without_config_every_command_uses_the_working_directory_and_says_so_on_stderr() {
    let dir = workspace();
    for args in OPERATOR_COMMANDS {
        let out = haldir(dir.path(), args);
        let err = stderr(&out);
        assert_eq!(
            err.matches("using configuration `haldir.toml`").count(), 1,
            "{args:?} must name the file it picked once, got: {err}"
        );
        assert!(!err.contains("No such file"), "{args:?}: {err}");
        if args.contains(&"--json") || args.contains(&"json") {
            serde_json::from_slice::<Value>(&out.stdout)
                .unwrap_or_else(|e| panic!("{args:?} stdout is not JSON ({e}); stderr: {err}"));
        }
    }
    let doctor = haldir(dir.path(), &["doctor", "--json"]);
    assert!(stderr(&doctor).contains("using configuration `haldir.toml`"));
    serde_json::from_slice::<Value>(&doctor.stdout).expect("doctor JSON");
}

#[test]
fn explicit_config_is_obeyed_and_never_replaced() {
    let dir = workspace();
    let commands = OPERATOR_COMMANDS.iter().copied().chain([&["doctor", "--json"][..]]);
    for args in commands {
        let mut args = args.to_vec();
        args.extend(["--config", "missing.toml"]);
        let out = haldir(dir.path(), &args);
        let text = format!("{}{}", stderr(&out), String::from_utf8_lossy(&out.stdout));
        assert!(!out.status.success(), "{args:?} must fail when the named file is missing");
        assert!(text.contains("missing.toml"), "{args:?} must name the missing file: {text}");
        assert!(!text.contains("using configuration"), "{args:?}: {text}");
    }
    let ok = haldir(dir.path(), &["bans", "list", "--json", "--config", "haldir.toml"]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    assert!(!stderr(&ok).contains("using configuration"), "an explicit choice needs no notice");
}

#[test]
fn a_broken_local_config_is_reported_instead_of_falling_through() {
    let dir = TempDir::new().expect("tempdir");
    std::fs::write(dir.path().join("haldir.toml"), "mode = 7\n").expect("write");
    let out = haldir(dir.path(), &["bans", "list"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("using configuration `haldir.toml`"), "{}", stderr(&out));
}

#[test]
fn when_no_config_exists_the_error_names_both_places() {
    if Path::new(SYSTEM_CONFIG).exists() {
        eprintln!("skipped: this machine has {SYSTEM_CONFIG}");
        return;
    }
    let dir = TempDir::new().expect("tempdir");
    for args in OPERATOR_COMMANDS {
        let out = haldir(dir.path(), args);
        let err = stderr(&out);
        assert!(!out.status.success(), "{args:?} must fail without a configuration");
        assert!(
            err.contains("./haldir.toml") && err.contains(SYSTEM_CONFIG),
            "{args:?} must name both places: {err}"
        );
    }
    let left: Vec<_> = std::fs::read_dir(dir.path()).expect("read dir").collect();
    assert!(left.is_empty(), "a failed lookup must not create files: {left:?}");
}

#[test]
fn canary_generate_stores_into_the_database_next_to_the_config() {
    let dir = workspace();
    let cfg = dir.path().join("haldir.toml");
    let text = std::fs::read_to_string(&cfg).expect("read config");
    let relative = text
        .lines()
        .map(|l| if l.starts_with("sqlite_path") { "sqlite_path = \"haldir-data/haldir.db\"" } else { l })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&cfg, relative).expect("write config");
    let elsewhere = TempDir::new().expect("tempdir");
    let cfg_arg = cfg.to_str().expect("utf-8 path");
    let made = haldir(elsewhere.path(), &["canary", "generate", "--kind", "bearer", "--config", cfg_arg]);
    assert!(made.status.success(), "{}", stderr(&made));
    let id = serde_json::from_slice::<Value>(&made.stdout).expect("json")["id_hex"]
        .as_str().expect("id_hex").to_owned();
    let listed = haldir(elsewhere.path(), &["canary", "list", "--json", "--config", cfg_arg]);
    assert!(String::from_utf8_lossy(&listed.stdout).contains(&id), "generate and list must share one database");
    assert_eq!(std::fs::read_dir(elsewhere.path()).expect("read dir").count(), 0, "no stray database");
}

const CANARY_SECRET: &str = "5f1e0c8a9b7d6e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f";

/// `etc/haldir.toml` with a relative database path, `work/` for the daemon, `other/` for the operator.
fn relative_database_layout() -> (TempDir, String) {
    let dir = TempDir::new().expect("tempdir");
    for sub in ["etc", "work", "other"] {
        std::fs::create_dir(dir.path().join(sub)).expect("mkdir");
    }
    let cfg = dir.path().join("etc/haldir.toml");
    std::fs::write(
        &cfg,
        "mode = \"standalone\"\n[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\n\
         [ssh]\nenabled = false\n[canary]\nsecret_env = \"HALDIR_TEST_LOOKUP_SECRET\"\n\
         [observability]\nlog_format = \"json\"\n",
    )
    .expect("write config");
    let cfg = cfg.to_str().expect("utf-8 path").to_owned();
    (dir, cfg)
}

/// The real daemon, with everything it logged.
#[cfg(unix)]
struct Daemon {
    child: std::process::Child,
    log: tempfile::NamedTempFile,
}

#[cfg(unix)]
impl Daemon {
    fn start(cwd: &Path, cfg: &str) -> Self {
        let log = tempfile::NamedTempFile::new().expect("log file");
        let child = Command::new(env!("CARGO_BIN_EXE_haldir"))
            .current_dir(cwd)
            .env("HALDIR_TEST_LOOKUP_SECRET", CANARY_SECRET)
            .args(["run", "--quiet", "--config", cfg])
            .stdout(log.reopen().expect("stdout"))
            .stderr(log.reopen().expect("stderr"))
            .spawn()
            .expect("start daemon");
        let mut daemon = Self { child, log };
        daemon.wait_for("haldir runtime started");
        // The signal handlers are installed right after this line; a SIGHUP before that is fatal.
        std::thread::sleep(std::time::Duration::from_millis(300));
        daemon
    }

    fn text(&self) -> String {
        std::fs::read_to_string(self.log.path()).unwrap_or_default()
    }

    /// Returns the first log line with `needle`.
    fn wait_for(&mut self, needle: &str) -> String {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let text = self.text();
            if let Some(line) = text.lines().find(|l| l.contains(needle)) {
                return line.to_owned();
            }
            let exited = self.child.try_wait().expect("wait").is_some();
            assert!(!exited && std::time::Instant::now() < deadline, "no `{needle}` in the log: {text}");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    fn signal(&self, name: &str) {
        let pid = self.child.id().to_string();
        assert!(Command::new("kill").args([name, &pid]).status().expect("kill").success());
    }

    fn stop(mut self) -> String {
        self.signal("-TERM");
        let status = self.child.wait().expect("wait");
        assert!(status.success(), "{}", self.text());
        self.text()
    }
}

#[cfg(unix)]
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
#[test]
fn the_daemon_and_the_operator_commands_share_one_relative_database() {
    let (dir, cfg) = relative_database_layout();
    let shared = dir.path().join("etc/data/haldir.db");
    let mut daemon = Daemon::start(&dir.path().join("work"), &cfg);
    daemon.signal("-HUP");
    let reload = daemon.wait_for("hot-reloaded haldir configuration");
    assert!(reload.contains("\"restart_required_count\":0"), "same file, same database: {reload}");
    let log = daemon.stop();
    assert!(shared.is_file(), "the daemon must use the database next to its configuration: {log}");
    assert!(!dir.path().join("work/data").exists(), "no second database in the working directory");
    assert!(log.contains("etc/data/haldir.db"), "the log names the database: {log}");

    let made = Command::new(env!("CARGO_BIN_EXE_haldir"))
        .current_dir(dir.path().join("other"))
        .env("HALDIR_TEST_LOOKUP_SECRET", CANARY_SECRET)
        .args(["canary", "generate", "--kind", "aws-key", "--config", &cfg])
        .output()
        .expect("run haldir");
    assert!(made.status.success(), "{}", stderr(&made));
    let id = serde_json::from_slice::<Value>(&made.stdout).expect("json")["id_hex"]
        .as_str().expect("id_hex").to_owned();
    let stored = haldir_cli::list_canaries_at(&shared).expect("list").iter().any(|c| c.id_hex == id);
    assert!(stored, "the daemon reads the canary the operator just made");
}

/// An upgrade must not make a running installation switch to another, empty database.
#[cfg(unix)]
#[test]
fn a_daemon_keeps_the_relative_database_it_already_has_in_its_working_directory() {
    let (dir, cfg) = relative_database_layout();
    let own = dir.path().join("work/data/haldir.db");
    haldir_storage::SqliteStore::open(&own).expect("existing database").close().expect("close");
    let mut daemon = Daemon::start(&dir.path().join("work"), &cfg);
    daemon.signal("-HUP");
    let reload = daemon.wait_for("hot-reloaded haldir configuration");
    assert!(reload.contains("\"restart_required_count\":0"), "same file, same database: {reload}");
    let log = daemon.stop();
    assert!(!dir.path().join("etc/data").exists(), "the daemon switched databases: {log}");
    assert!(log.contains("absolute") && log.contains("work/data/haldir.db"), "it must say so: {log}");

    let doctor = haldir(&dir.path().join("other"), &["doctor", "--json", "--config", &cfg]);
    let report: Value = serde_json::from_slice(&doctor.stdout).expect("doctor JSON");
    let row = report["checks"].as_array().expect("checks").iter().find(|c| c["name"] == "db_path")
        .unwrap_or_else(|| panic!("no db_path row: {report}"));
    assert_eq!(row["status"], "warn");
    assert!(row["detail"].as_str().expect("detail").contains("etc/data/haldir.db"), "{row}");
}

#[test]
fn doctor_warns_when_an_accepted_peer_is_not_sent_bans() {
    let dir = workspace();
    let cfg = dir.path().join("haldir.toml");
    let text = std::fs::read_to_string(&cfg).expect("read config");
    assert!(text.contains("[http]\n") && text.contains("[enforce]\n"), "{text}");
    let text = text
        .replace("[http]\n", "[http]\npeer_listen_addr = \"127.0.0.1:0\"\npeer_allowed_cidrs = [\"127.0.0.1/32\", \"192.0.2.11/32\", \"192.0.2.12/32\"]\n")
        .replace("[enforce]\n", "[enforce]\npeer_secret_env = \"HALDIR_PEER_SECRET\"\npeer_urls = [\"https://192.0.2.11:9092/_haldir/ingest/peer-sync\"]\n");
    std::fs::write(&cfg, text).expect("write config");
    let out = haldir(dir.path(), &["doctor", "--json"]);
    let report: Value = serde_json::from_slice(&out.stdout).expect("doctor JSON");
    let checks = report["checks"].as_array().expect("checks");
    let push = checks.iter().find(|c| c["name"] == "peer_push")
        .unwrap_or_else(|| panic!("no peer_push row: {report}"));
    assert_eq!(push["status"], "warn");
    let detail = push["detail"].as_str().expect("detail");
    assert!(detail.contains("192.0.2.12") && !detail.contains("192.0.2.11"), "{detail}");
    assert!(!detail.contains("127.0.0.1"), "the node's own address is not a missing peer: {detail}");
}
