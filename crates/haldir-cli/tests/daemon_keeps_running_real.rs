//! What must not stop the real daemon: a reload while it starts, and a log that nobody reads.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStderr, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const CANARY_SECRET: &str = "5f1e0c8a9b7d6e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f";

struct Daemon(Child);

impl Daemon {
    fn start(dir: &Path, stderr: Stdio) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_haldir"))
            .current_dir(dir)
            .env("HALDIR_TEST_DAEMON_SECRET", CANARY_SECRET)
            .args(["run", "--quiet", "--config", "haldir.toml"])
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .expect("start daemon");
        Self(child)
    }

    fn signal(&self, name: &str) {
        assert!(Command::new("kill").args([name, &self.0.id().to_string()]).status().expect("kill").success());
    }

    fn wait(&mut self, limit: Duration) -> Option<ExitStatus> {
        let end = Instant::now() + limit;
        while Instant::now() < end {
            if let Some(status) = self.0.try_wait().expect("wait") {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Two addresses that were free a moment ago.
fn free_addrs() -> [SocketAddr; 2] {
    let held = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").expect("bind"));
    held.map(|listener| listener.local_addr().expect("addr"))
}

fn write_config(dir: &Path, mode: &str, http: &str) {
    let text = format!(
        "mode = \"{mode}\"\n[http]\n{http}\n[ssh]\nenabled = false\n[canary]\nsecret_env = \"HALDIR_TEST_DAEMON_SECRET\"\n\
         [storage]\nsqlite_path = \"haldir.db\"\nbusy_timeout_ms = 20000\n[observability]\nlog_format = \"json\"\n"
    );
    std::fs::write(dir.join("haldir.toml"), text).expect("write config");
}

fn wait_for(log: &Path, daemon: &mut Daemon, needle: &str) {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        if text.contains(needle) {
            return;
        }
        let ended = daemon.0.try_wait().expect("wait");
        assert!(ended.is_none() && Instant::now() < end, "no `{needle}`, ended: {ended:?}, log: {text}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The status of an answer to `GET path`, or `None` if none came within `limit`.
fn get(addr: SocketAddr, path: &str, limit: Duration) -> Option<u16> {
    let mut stream = TcpStream::connect_timeout(&addr, limit).ok()?;
    stream.set_read_timeout(Some(limit)).ok()?;
    stream.set_write_timeout(Some(limit)).ok()?;
    write!(stream, "GET {path} HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n").ok()?;
    let mut head = [0; 12];
    stream.read_exact(&mut head).ok()?;
    std::str::from_utf8(&head[9..]).ok()?.parse().ok()
}

/// `systemctl restart haldir && systemctl reload haldir` sends the signal while the database is
/// being opened. Its default action ends a process, and systemd takes that for a clean end.
#[test]
fn a_reload_signal_during_the_start_is_kept_until_the_daemon_runs() {
    let dir = TempDir::new().expect("tempdir");
    write_config(dir.path(), "standalone", "listen_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"");
    // Another program holds the database, as a backup does, so that the start takes a while.
    let db = dir.path().join("haldir.db");
    haldir_storage::SqliteStore::open(&db).expect("database").close().expect("close");
    let holder = rusqlite::Connection::open(&db).expect("open");
    holder.execute_batch("BEGIN IMMEDIATE").expect("hold the database");

    let log = dir.path().join("log");
    let mut daemon = Daemon::start(dir.path(), std::fs::File::create(&log).expect("log").into());
    wait_for(&log, &mut daemon, "haldir runtime is starting");
    daemon.signal("-HUP");
    assert_eq!(daemon.wait(Duration::from_millis(700)), None, "a reload signal ended the daemon");
    let text = std::fs::read_to_string(&log).expect("log");
    assert!(!text.contains("haldir runtime started"), "the start was meant to be waiting: {text}");
    holder.execute_batch("COMMIT").expect("release the database");
    wait_for(&log, &mut daemon, "haldir runtime started");
    wait_for(&log, &mut daemon, "hot-reloaded haldir configuration");
    daemon.signal("-TERM");
    assert!(daemon.wait(Duration::from_secs(20)).expect("the daemon stops").success());
}

/// The reader of the log can stop: a full disk behind it, a frozen log shipper, a paused terminal.
#[test]
fn a_log_that_nobody_reads_does_not_stop_the_daemon() {
    let dir = TempDir::new().expect("tempdir");
    let [visitors, admin] = free_addrs();
    write_config(
        dir.path(),
        "inline",
        &format!("listen_addr = \"{visitors}\"\nadmin_listen_addr = \"{admin}\"\nupstream_url = \"http://127.0.0.1:9\""),
    );
    let mut daemon = Daemon::start(dir.path(), Stdio::piped());
    let mut log: ChildStderr = daemon.0.stderr.take().expect("stderr");
    let end = Instant::now() + Duration::from_secs(20);
    while get(admin, "/healthz", Duration::from_secs(1)) != Some(200) {
        assert!(Instant::now() < end, "the daemon did not start");
        std::thread::sleep(Duration::from_millis(50));
    }

    // Each of these writes a line; together they are several times what the pipe holds.
    let answered: usize = std::thread::scope(|scope| {
        let clients: Vec<_> = (0..6)
            .map(|client| {
                scope.spawn(move || {
                    let ask = |n: &u32| get(visitors, &format!("/%ff{client}-{n}"), Duration::from_secs(5)).is_some();
                    (0..200).take_while(ask).count()
                })
            })
            .collect();
        clients.into_iter().map(|client| client.join().expect("client")).sum()
    });
    assert_eq!(answered, 1200, "visitors waited for the reader of the log");
    assert_eq!(get(admin, "/healthz", Duration::from_secs(5)), Some(200));

    // The reader comes back: nothing was left out, and the daemon ends in the ordinary way.
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        log.read_to_string(&mut text).expect("read the log");
        text
    });
    daemon.signal("-TERM");
    assert!(daemon.wait(Duration::from_secs(20)).expect("the daemon stops").success());
    let text = reader.join().expect("reader");
    assert!(text.len() > 200_000, "too few lines to fill the pipe: {} bytes", text.len());
    for line in text.lines() {
        serde_json::from_str::<serde_json::Value>(line).unwrap_or_else(|err| panic!("{err}: {line}"));
    }
    assert!(text.contains("/%ff5-199") || text.contains("%ff5-199"), "the last request is missing");
    assert!(text.contains("haldir runtime stopped cleanly"), "the end of the log is missing");
}

/// The daemon must also be able to end while its log is stuck, or the service manager has to kill it.
#[test]
fn a_daemon_with_a_stuck_log_still_stops_on_request() {
    let dir = TempDir::new().expect("tempdir");
    let [visitors, admin] = free_addrs();
    write_config(
        dir.path(),
        "inline",
        &format!("listen_addr = \"{visitors}\"\nadmin_listen_addr = \"{admin}\"\nupstream_url = \"http://127.0.0.1:9\""),
    );
    let mut daemon = Daemon::start(dir.path(), Stdio::piped());
    let end = Instant::now() + Duration::from_secs(20);
    while get(admin, "/healthz", Duration::from_secs(1)) != Some(200) {
        assert!(Instant::now() < end, "the daemon did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let answered = (0..600).take_while(|n| get(visitors, &format!("/%ff{n}"), Duration::from_secs(5)).is_some()).count();
    assert_eq!(answered, 600);
    daemon.signal("-TERM");
    assert!(daemon.wait(Duration::from_secs(20)).expect("the daemon stops").success());
}

/// A thread that waits for the operating system cannot be ended: here for the writer of a named
/// pipe, elsewhere for a name server or a network disk. The process must not wait for it as well.
#[test]
fn a_call_that_never_returns_does_not_hold_up_the_end_of_the_daemon() {
    let dir = TempDir::new().expect("tempdir");
    write_config(dir.path(), "standalone", "listen_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"");
    assert!(Command::new("mkfifo").arg(dir.path().join("pipe")).status().expect("mkfifo").success());
    let config = dir.path().join("haldir.toml");
    let text = std::fs::read_to_string(&config).expect("config");
    std::fs::write(&config, text + "[tetragon]\nenabled = true\njson_log_path = \"pipe\"\n").expect("write config");

    let log = dir.path().join("log");
    let mut daemon = Daemon::start(dir.path(), std::fs::File::create(&log).expect("log").into());
    wait_for(&log, &mut daemon, "haldir runtime started");
    daemon.signal("-TERM");
    let ended = daemon.wait(Duration::from_secs(30));
    let text = std::fs::read_to_string(&log).expect("log");
    assert!(text.contains("haldir runtime stopped cleanly"), "{text}");
    assert!(ended.expect("everything was done, but the process stayed").success());
}
