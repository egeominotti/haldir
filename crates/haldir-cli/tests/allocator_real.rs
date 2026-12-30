//! The real daemon has the allocator that it should, with the settings that it should. With the one of musl, which has a
//! single lock, two fifths of the processor went to waiting for memory under siege, and visitors lost half of their pages.
#![cfg(target_os = "linux")]

use std::net::{SocketAddr, TcpListener, TcpStream};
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

fn free_addrs() -> [SocketAddr; 2] {
    let held = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").expect("bind"));
    held.map(|listener| listener.local_addr().expect("addr"))
}

/// What the kernel says about the memory of a daemon that answers. Nothing if another test took one of its ports.
fn memory_of_a_daemon() -> Option<String> {
    let dir = TempDir::new().expect("tempdir");
    let [visitors, admin] = free_addrs();
    let config = format!(
        "mode = \"standalone\"\n[http]\nlisten_addr = \"{visitors}\"\nadmin_listen_addr = \"{admin}\"\n[ssh]\nenabled = false\n\
         [canary]\nsecret_env = \"HALDIR_TEST_ALLOCATOR_SECRET\"\n[storage]\nsqlite_path = \"haldir.db\"\n"
    );
    std::fs::write(dir.path().join("haldir.toml"), config).expect("write config");
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_haldir"))
            .current_dir(dir.path())
            .env("HALDIR_TEST_ALLOCATOR_SECRET", "5f1e0c8a9b7d6e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f")
            .args(["run", "--quiet", "--config", "haldir.toml"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("haldir run"),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(visitors).is_err() {
        if daemon.0.try_wait().expect("wait").is_some() { return None; }
        assert!(Instant::now() < deadline, "haldir did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let of = |what: &str| std::fs::read_to_string(format!("/proc/{}/{what}", daemon.0.id())).expect(what);
    Some(of("status") + &of("smaps"))
}

/// The settings are built in. Without `.cargo/config.toml`, as in an image that was built without it, they are gone, and
/// nothing says so.
#[test]
fn the_allocator_is_built_in_with_its_settings() {
    let program = std::fs::read(env!("CARGO_BIN_EXE_haldir")).expect("read haldir");
    let settings = b"thp:never,narenas:8,dirty_decay_ms:500,muzzy_decay_ms:0,tcache_max:8192";
    assert!(program.windows(settings.len()).any(|part| part == settings));
}

/// Linux gives a program 2 MiB at a time where it asked for less, unless the program refuses. A third of what the service
/// may have went to that under siege, and it was at its limit. At rest it was 18 to 38 MiB.
#[test]
fn the_memory_of_the_daemon_is_not_in_huge_pages() {
    let memory = (0..5).find_map(|_| memory_of_a_daemon()).expect("haldir ended five times");
    if let Some(enabled) = memory.lines().find_map(|line| line.strip_prefix("THP_enabled:")) { assert_eq!(enabled.trim(), "0"); }
    let huge = memory.lines().filter_map(|line| line.strip_prefix("AnonHugePages:")?.trim().strip_suffix(" kB")?.parse::<u64>().ok());
    // The tables of the allocator, which it takes before `main`, are in two, and in three if the kernel happens to put them so.
    assert!(huge.sum::<u64>() <= 3 * 2048, "{memory}");
}
