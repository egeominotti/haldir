//! A site behind the real daemon in inline mode, and mounts that end with the test.
#![allow(dead_code)]

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const SECRET: &str = "5f1e0c8a9b7d6e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f";
const PATIENCE: Duration = Duration::from_secs(40);

/// `test` runs once more alone in a child whose mounts nobody else sees and that are gone when it ends.
/// Returns whether this is the child. Skipped where that cannot be had, for example on a Mac.
pub fn alone_with_own_mounts(test: &str) -> bool {
    if std::env::var_os("HALDIR_TEST_OWN_MOUNTS").is_some() {
        return true;
    }
    // Root needs no user namespace, which some systems forbid.
    let own = ["-m", "-rm"].into_iter().find(|flags| {
        let tried = Command::new("unshare").args([flags, "mount", "-t", "tmpfs", "none", "/mnt"]).output();
        tried.is_ok_and(|out| out.status.success())
    });
    let Some(own) = own else {
        eprintln!("skipped: no right to mounts of its own");
        return false;
    };
    let out = Command::new("unshare")
        .arg(own)
        .arg(std::env::current_exe().expect("test binary"))
        .args([test, "--exact", "--nocapture"])
        .env("HALDIR_TEST_OWN_MOUNTS", "1")
        .output()
        .expect("run the test in a child");
    assert!(out.status.success() && text(&out).contains("1 passed"), "{}", text(&out));
    false
}

pub fn mount(args: &[&str]) {
    let out = Command::new("mount").args(args).output().expect("mount");
    assert!(out.status.success(), "{args:?}: {}", text(&out));
}

pub fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// Answers every request with `the shop`.
fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut part = [0; 1024];
                while !head.windows(4).any(|end| end == b"\r\n\r\n") {
                    match stream.read(&mut part) {
                        Ok(n) if n > 0 => head.extend_from_slice(&part[..n]),
                        _ => return,
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\nconnection: close\r\n\r\nthe shop");
            });
        }
    });
    addr
}

pub struct Daemon(Child);

impl Daemon {
    pub fn signal(&self, name: &str) {
        assert!(Command::new("kill").args([name, &self.0.id().to_string()]).status().expect("kill").success());
    }

    /// Waits for the end and returns the exit code, or `None` after a signal.
    pub fn ended(&mut self) -> Option<i32> {
        let started = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait().expect("wait") {
                assert!(status.signal().is_none_or(|signal| signal == 9), "{status}");
                return status.code();
            }
            assert!(started.elapsed() < PATIENCE, "the daemon does not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn stop(mut self) {
        self.signal("-TERM");
        assert_eq!(self.ended(), Some(0));
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct Site {
    pub dir: TempDir,
    visitors: SocketAddr,
    settings: String,
}

impl Site {
    /// The database `haldir.db`, the audit log and the keys are in `data`, as `haldir init` has them.
    pub fn new(more: &str) -> Self {
        let dir = TempDir::new().expect("tempdir");
        fs::create_dir(dir.path().join("data")).expect("data directory");
        let held = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").expect("bind"));
        let [visitors, admin] = held.map(|listener| listener.local_addr().expect("addr"));
        let settings = format!(
            "[http]\nlisten_addr = \"{visitors}\"\nadmin_listen_addr = \"{admin}\"\nupstream_url = \"http://{}\"\n\
             [ssh]\nlisten_addr = \"127.0.0.1:0\"\nhost_key_path = \"{data}/ssh_host_ed25519_key\"\n[canary]\nsecret_env = \"HALDIR_TEST_SITE_SECRET\"\n\
             [storage]\nsqlite_path = \"{data}/haldir.db\"\n\
             [observability]\nlog_format = \"json\"\naudit_jsonl_path = \"{data}/audit.jsonl\"\n{more}",
            upstream(),
            data = dir.path().join("data").display(),
        );
        let site = Self { dir, visitors, settings };
        site.configure("shadow_mode = false");
        site
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The whole configuration, with `policy` before the first section.
    pub fn config(&self, policy: &str) -> String {
        format!("mode = \"inline\"\n{policy}\n{}", self.settings)
    }

    pub fn configure(&self, policy: &str) {
        fs::write(self.file("haldir.toml"), self.config(policy)).expect("config");
    }

    pub fn haldir(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_haldir"));
        // A program in `bin` goes first.
        let path = format!("{}:{}", self.file("bin").display(), std::env::var("PATH").unwrap_or_default());
        command.current_dir(self.dir.path()).env("PATH", path).env("HALDIR_TEST_SITE_SECRET", SECRET).args(args);
        command.args(["--config", "haldir.toml"]);
        command
    }

    pub fn cli(&self, args: &[&str]) -> Output {
        self.haldir(args).output().expect("haldir")
    }

    /// Starts the daemon with a new log, without waiting for it.
    pub fn launch(&self) -> Daemon {
        self.launch_as(self.haldir(&["run", "--quiet"]))
    }

    pub fn launch_as(&self, mut command: Command) -> Daemon {
        let log = fs::File::create(self.file("log")).expect("log");
        Daemon(command.stdout(Stdio::null()).stderr(log).spawn().expect("start"))
    }

    pub fn start(&self) -> Daemon {
        self.started(self.launch())
    }

    pub fn started(&self, mut daemon: Daemon) -> Daemon {
        self.until("the daemon runs", || {
            assert!(daemon.0.try_wait().expect("wait").is_none(), "the daemon has ended: {}", self.log());
            self.log().contains("haldir runtime started")
        });
        // The handler for signals is there a moment after that line.
        std::thread::sleep(Duration::from_millis(500));
        daemon
    }

    pub fn reload(&self, daemon: &Daemon) {
        let done = || self.log().matches("hot-reloaded haldir configuration").count();
        let before = done();
        daemon.signal("-HUP");
        self.until("reloaded", || done() > before);
    }

    pub fn log(&self) -> String {
        fs::read_to_string(self.file("log")).unwrap_or_default()
    }

    /// Whether a visitor from `client` gets the page of the site. The test is the trusted proxy.
    pub fn serves(&self, client: &str) -> bool {
        let Ok(mut stream) = TcpStream::connect(self.visitors) else { return false };
        stream.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
        let request = format!("GET / HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: {client}\r\nConnection: close\r\n\r\n");
        let _ = stream.write_all(request.as_bytes());
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        String::from_utf8_lossy(&answer).ends_with("the shop")
    }

    pub fn ban(&self, net: &str, client: &str) {
        let out = self.cli(&["bans", "ban-cidr", net]);
        assert!(out.status.success(), "{}", text(&out));
        self.until("banned", || !self.serves(client));
    }

    pub fn until(&self, what: &str, mut done: impl FnMut() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(started.elapsed() < PATIENCE, "never: {what}\n{}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Writes to a new file in `dir` until there is no room for one byte more.
pub fn fill(dir: &Path) -> PathBuf {
    let path = dir.join("fill");
    let mut file = fs::OpenOptions::new().create(true).append(true).open(&path).expect("fill");
    for size in [1 << 16, 1] {
        while file.write_all(&vec![7; size]).is_ok() {}
    }
    path
}
