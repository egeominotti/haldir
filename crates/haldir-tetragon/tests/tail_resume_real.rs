//! Restarting the JSONL reader: rotation, truncation, crashes and bad position files. Real files,
//! real sink, real SQLite.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use haldir_core::{ActorKey, HaldirConfig, Observation};
use haldir_enforce::BanTable;
use haldir_storage::SqliteStore;
use haldir_tetragon::{CorePipelineSink, JsonStreamIngestor, ObservationSink, TetragonError, TetragonFilterConfig};
use tempfile::TempDir;
use tokio::sync::watch;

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

/// Pads the line, so that the size of a file can be chosen.
fn padded(pod: &str, secs_ago: u64, bytes: usize) -> String {
    let pad = "x".repeat(bytes);
    event(pod, secs_ago).replace(r#""pid":7"#, &format!(r#""pid":7,"cwd":"/{pad}""#))
}

/// Asks the reader to stop while it handles an event, before it has seen the end of the log.
struct StopAtOnce(watch::Sender<bool>);

impl ObservationSink for StopAtOnce {
    fn handle<'a>(&'a self, _: Observation) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
        self.0.send_replace(true);
        Box::pin(async { Ok(()) })
    }
}

/// Notes the pod of every event, after `on_event` has had its way with the log.
struct Notes<F> {
    on_event: F,
    seen: Mutex<Vec<String>>,
}

impl<F: Fn(&str) + Send + Sync> Notes<F> {
    fn new(on_event: F) -> Self {
        Self { on_event, seen: Mutex::default() }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("lock").clone()
    }
}

impl<F: Fn(&str) + Send + Sync> ObservationSink for Notes<F> {
    fn handle<'a>(&'a self, obs: Observation) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
        let Observation::KernelCanaryTripped { workload: ActorKey::Workload { pod, .. }, .. } = obs else {
            panic!("unexpected {obs:?}");
        };
        (self.on_event)(&pod);
        self.seen.lock().expect("lock").push(pod);
        Box::pin(async { Ok(()) })
    }
}

struct Host {
    dir: TempDir,
    store: SqliteStore,
}

impl Host {
    fn new() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open store");
        Self { dir, store }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).expect("write");
        // Modification times order the rotated files.
        std::thread::sleep(Duration::from_millis(5));
    }

    fn append(&self, text: &str) {
        let old = std::fs::read_to_string(self.path("tetragon.log")).expect("read");
        self.write("tetragon.log", &(old + text));
    }

    fn rename(&self, to: &str) {
        std::fs::rename(self.path("tetragon.log"), self.path(to)).expect("rename");
    }

    fn pods(&self) -> Vec<String> {
        let audits = self.store.list_audit_events(1_000).expect("audits");
        let pod = |actor| match actor {
            ActorKey::Workload { pod, .. } => pod,
            other => panic!("unexpected actor {other:?}"),
        };
        audits.into_iter().map(|audit| pod(audit.actor)).collect()
    }

    /// One run of the reader with a fresh sink, until a trip of `last` is stored. Returns the pods
    /// it stored a trip for and how many events it handled. A `crash` leaves no time to save.
    async fn run(&self, last: &str, crash: bool) -> (Vec<String>, Option<u64>) {
        let before = self.pods().len();
        let policy = HaldirConfig { shadow_mode: false, ..HaldirConfig::default() };
        let sink = CorePipelineSink::new(policy, Arc::new(BanTable::new(Vec::new())), self.store.clone());
        let (stop, stopped) = watch::channel(false);
        let (log, position) = (self.path("tetragon.log"), self.path("pos.position"));
        let reader = tokio::spawn(async move {
            let cfg = TetragonFilterConfig::default();
            JsonStreamIngestor::tail_file_resuming(log, Some(position), &cfg, &sink, stopped).await
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.pods()[before..].last().is_none_or(|pod| pod != last) {
            assert!(Instant::now() < deadline, "no trip of {last}: {:?}", self.pods());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let events = if crash {
            // Longer than the interval between two saves.
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            reader.abort();
            None
        } else {
            stop.send(true).expect("reader alive");
            Some(reader.await.expect("join").expect("reader ok").events_seen)
        };
        (self.pods()[before..].to_vec(), events)
    }
}

fn read(pods: &[&str]) -> (Vec<String>, Option<u64>) {
    let events = u64::try_from(pods.len()).expect("small");
    (pods.iter().map(|&pod| pod.to_owned()).collect(), Some(events))
}

fn position_size(path: &Path) -> u64 {
    std::fs::metadata(path).expect("position file").len()
}

#[tokio::test]
async fn several_rotations_while_down_lose_nothing() {
    let host = Host::new();
    host.write("tetragon.log", &event("a", 30));
    assert_eq!(host.run("a", false).await, read(&["a"]));
    host.append(&event("b", 20));
    host.rename("tetragon-2026-01-02T03-04-05.000.log");
    host.write("tetragon.log", &event("c", 10));
    host.rename("tetragon-2026-01-02T03-05-05.000.log");
    // Another log of the same directory is none of ours.
    host.write("tetragon-operator.log", &event("operator", 1));
    host.write("tetragon.log", &event("d", 1));
    assert_eq!(host.run("d", false).await, read(&["b", "c", "d"]));
    host.append(&event("e", 0));
    assert_eq!(host.run("e", false).await, read(&["e"]));
    assert!(position_size(&host.path("pos.position")) < 512);
}

#[tokio::test]
async fn copy_and_truncate_while_down_is_noticed_even_if_the_log_has_grown_again() {
    let host = Host::new();
    host.write("tetragon.log", &event("a", 30));
    assert_eq!(host.run("a", false).await, read(&["a"]));
    host.append(&event("b", 20));
    let old = std::fs::read_to_string(host.path("tetragon.log")).expect("read");
    host.write("tetragon.log.1", &old);
    // Same inode, longer than before: neither shows that the content is new.
    host.write("tetragon.log", &(padded("c", 10, 4_000) + &event("d", 1)));
    assert_eq!(host.run("d", false).await, read(&["b", "c", "d"]));
}

#[tokio::test]
async fn a_rotated_file_that_is_gone_does_not_bring_back_old_events() {
    let host = Host::new();
    host.write("tetragon.log", &(event("old", 500) + &event("a", 300)));
    assert_eq!(host.run("a", false).await, read(&["old", "a"]));
    // Compressed by logrotate; the new log starts with an event Tetragon had held back.
    host.rename("tetragon.log.1.gz");
    host.write("tetragon.log", &(event("read-before", 200) + &event("new", 0)));
    assert_eq!(host.run("new", false).await, read(&["new"]));
}

#[tokio::test]
async fn a_stop_right_after_the_last_event_does_not_bring_back_old_events() {
    let host = Host::new();
    host.write("tetragon.log", &event("a", 300));
    let (stop, stopped) = watch::channel(false);
    let position = Some(host.path("pos.position"));
    let (cfg, sink) = (TetragonFilterConfig::default(), StopAtOnce(stop));
    let run = JsonStreamIngestor::tail_file_resuming(host.path("tetragon.log"), position, &cfg, &sink, stopped);
    assert_eq!(run.await.expect("reader ok").events_seen, 1);
    host.rename("tetragon.log.1.gz");
    host.write("tetragon.log", &(event("read-before", 200) + &event("new", 0)));
    assert_eq!(host.run("new", false).await, read(&["new"]));
}

/// The log is replaced while its last event is handled: what the new one holds is still unread.
#[tokio::test]
async fn a_stop_during_a_rotation_loses_nothing() {
    struct RotateAndStop<'h>(&'h Host, watch::Sender<bool>);
    impl ObservationSink for RotateAndStop<'_> {
        fn handle<'a>(&'a self, _: Observation) -> Pin<Box<dyn Future<Output = Result<(), TetragonError>> + Send + 'a>> {
            self.0.rename("tetragon.log.1.gz");
            self.0.write("tetragon.log", &event("unread", 200));
            self.1.send_replace(true);
            Box::pin(async { Ok(()) })
        }
    }
    let host = Host::new();
    host.write("tetragon.log", &event("a", 300));
    let (stop, stopped) = watch::channel(false);
    let position = Some(host.path("pos.position"));
    let cfg = TetragonFilterConfig::default();
    let sink = RotateAndStop(&host, stop);
    let run = JsonStreamIngestor::tail_file_resuming(host.path("tetragon.log"), position, &cfg, &sink, stopped);
    assert_eq!(run.await.expect("reader ok").events_seen, 1);
    assert_eq!(host.run("unread", false).await, read(&["unread"]));
}

#[tokio::test]
async fn a_bad_position_file_means_recent_events_only() {
    for bad in ["", "{\"offset\":", "\0\0\0\0", r#"{"offset":18446744073709551615,"tail":"","read_until_ms":0,"x":1}x"#] {
        let host = Host::new();
        host.write("pos.position", bad);
        host.write("tetragon.log", &(event("old", 3_600) + &event("new", 5)));
        assert_eq!(host.run("new", false).await, read(&["new"]), "{bad:?}");
        host.append(&event("next", 0));
        assert_eq!(host.run("next", false).await, read(&["next"]), "replaced after {bad:?}");
    }
}

#[tokio::test]
async fn a_position_from_the_future_does_not_silence_the_log() {
    let host = Host::new();
    let ahead = r#"{"offset":7,"tail":"00","read_until_ms":99999999999999}"#;
    host.write("pos.position", ahead);
    host.write("tetragon.log", &(event("old", 3_600) + &event("new", 0)));
    assert_eq!(host.run("new", false).await, read(&["new"]));
}

#[tokio::test]
async fn unread_events_are_skipped_only_when_a_day_old() {
    let host = Host::new();
    host.write("tetragon.log", &event("a", 60));
    assert_eq!(host.run("a", false).await, read(&["a"]));
    host.append(&(event("stale", 2 * DAY_SECS) + &event("hours-old", 5 * 3_600) + &event("b", 1)));
    assert_eq!(host.run("b", false).await, read(&["hours-old", "b"]));
}

/// For example on a disk that was not mounted yet when the reader started.
#[tokio::test]
async fn a_log_that_appears_late_does_not_bring_back_events_of_days_ago() {
    let host = Host::new();
    let first = host.run("new", false);
    let appear = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        host.write("tmp", &(event("stale", 2 * DAY_SECS) + &event("new", 5)));
        std::fs::rename(host.path("tmp"), host.path("tetragon.log")).expect("rename");
    };
    let (seen, ()) = tokio::join!(first, appear);
    assert_eq!(seen, read(&["new"]));
}

#[tokio::test]
async fn a_crash_and_a_half_written_line_neither_repeat_nor_lose_an_event() {
    let host = Host::new();
    let half = event("b", 1);
    let (start, end) = half.split_at(half.len() / 2);
    host.write("tetragon.log", &(event("a", 5) + start));
    assert_eq!(host.run("a", true).await.0, ["a"]);
    host.append(end);
    assert_eq!(host.run("b", false).await, read(&["b"]));
}

#[tokio::test]
async fn a_rotation_while_running_is_remembered_too() {
    let host = Host::new();
    host.write("tetragon.log", &event("a", 5));
    let first = host.run("b", false);
    let rotate = async {
        while host.pods().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        host.rename("tetragon-2026-01-02T03-04-05.000.log");
        host.write("tetragon.log", &event("b", 1));
    };
    let (seen, ()) = tokio::join!(first, rotate);
    assert_eq!(seen, read(&["a", "b"]));
    host.append(&event("c", 0));
    assert_eq!(host.run("c", false).await, read(&["c"]));
}

/// A log that grows fast is rotated more than once while a slow sink holds up the reader.
#[tokio::test]
async fn rotations_during_a_slow_event_skip_no_file() {
    let cases = [
        ("tetragon-2026-01-02T03-04-05.000.log", true),
        ("tetragon-2026-01-02T03-04-05.000.log", false),
        // Compressed at once: gone, but read to its end before.
        ("tetragon.log.1.gz", true),
        ("tetragon.log.1.gz", false),
    ];
    for (first, remember) in cases {
        for last in ["c", "b"] {
            let host = Host::new();
            // Rotated before the reader started. Its event is recent, so only the file tells.
            let old = "tetragon-2026-01-02T03-03-05.000.log";
            host.write(old, &event("not-ours", 60));
            let date_old = |time: SystemTime| {
                let file = std::fs::File::options().write(true).open(host.path(old)).expect("open");
                file.set_modified(time).expect("set time");
            };
            date_old(SystemTime::now() - Duration::from_secs(3_600));
            host.write("tetragon.log", &event("a", 5));
            let (stop, stopped) = watch::channel(false);
            let sink = Notes::new(|pod: &str| {
                if pod == "a" {
                    host.rename(first);
                    if !first.ends_with(".gz") {
                        // Same time as `a`, as on file systems that keep whole seconds.
                        date_old(std::fs::metadata(host.path(first)).and_then(|meta| meta.modified()).expect("time"));
                    }
                    host.write("tetragon.log", &event("b", 3));
                    host.rename("tetragon-2026-01-02T03-05-05.000.log");
                    host.write("tetragon.log", &event("c", 1));
                }
                if pod == last {
                    stop.send_replace(true);
                }
            });
            let position = remember.then(|| host.path("pos.position"));
            let cfg = TetragonFilterConfig::default();
            let run = JsonStreamIngestor::tail_file_resuming(host.path("tetragon.log"), position, &cfg, &sink, stopped);
            tokio::time::timeout(Duration::from_secs(10), run).await.expect("stopped").expect("reader ok");
            let expected: &[&str] = if last == "c" { &["a", "b", "c"] } else { &["a", "b"] };
            assert_eq!(sink.seen(), expected, "{first} {remember}");
            if remember {
                // Stopped before `c`, the next run takes it up; otherwise nothing is repeated.
                host.append(&event("d", 0));
                let rest: &[&str] = if last == "c" { &["d"] } else { &["c", "d"] };
                assert_eq!(host.run("d", false).await, read(rest), "{first}");
            }
        }
    }
}

/// Tetragon starts while the reader still catches up on what was rotated before.
#[tokio::test]
async fn rotations_during_the_catch_up_without_a_log_skip_no_file() {
    let host = Host::new();
    host.write("tetragon-2026-01-02T03-04-05.000.log", &event("a", 5));
    let (stop, stopped) = watch::channel(false);
    let sink = Notes::new(|pod: &str| match pod {
        "a" => {
            host.write("tetragon.log", &event("b", 3));
            host.rename("tetragon-2026-01-02T03-05-05.000.log");
            host.write("tetragon.log", &event("c", 1));
        }
        "c" => drop(stop.send_replace(true)),
        _ => {}
    });
    let cfg = TetragonFilterConfig::default();
    let run = JsonStreamIngestor::tail_file_resuming(host.path("tetragon.log"), None, &cfg, &sink, stopped);
    tokio::time::timeout(Duration::from_secs(10), run).await.expect("stopped").expect("reader ok");
    assert_eq!(sink.seen(), ["a", "b", "c"]);
}

#[cfg(unix)]
mod unreadable {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const A_WHILE: Duration = Duration::from_millis(200);

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// Root reads everything, so there is nothing to test.
    fn is_root(host: &Host) -> bool {
        host.write("probe", "");
        chmod(&host.path("probe"), 0o000);
        std::fs::File::open(host.path("probe")).is_ok()
    }

    /// Rotators create the new file first and hand it to its owner and group afterwards.
    #[tokio::test]
    async fn a_new_log_that_is_not_readable_at_once_is_read_later() {
        let host = Host::new();
        if is_root(&host) {
            return;
        }
        host.write("tetragon.log", &event("a", 5));
        let first = host.run("b", false);
        let rotate = async {
            while host.pods().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            host.rename("tetragon-2026-01-02T03-04-05.000.log");
            host.write("new", "");
            chmod(&host.path("new"), 0o000);
            std::fs::rename(host.path("new"), host.path("tetragon.log")).expect("rename");
            tokio::time::sleep(A_WHILE).await;
            chmod(&host.path("tetragon.log"), 0o640);
            host.append(&event("b", 0));
        };
        let (seen, ()) = tokio::join!(first, rotate);
        assert_eq!(seen, read(&["a", "b"]));
    }

    /// Once the permissions are fixed, the history in the log is as old as it was at the start.
    #[tokio::test]
    async fn a_log_not_readable_at_start_is_read_later_without_its_old_events() {
        let host = Host::new();
        if is_root(&host) {
            return;
        }
        host.write("tetragon.log", &(event("old", 3_600) + &event("new", 5)));
        chmod(&host.path("tetragon.log"), 0o000);
        let first = host.run("new", false);
        let fix = async {
            tokio::time::sleep(A_WHILE).await;
            chmod(&host.path("tetragon.log"), 0o640);
        };
        let (seen, ()) = tokio::join!(first, fix);
        assert_eq!(seen, read(&["new"]));
    }

    /// The same for a log that was created after the start: by the time somebody notices that it
    /// cannot be read, it may hold days of events.
    #[tokio::test]
    async fn a_log_not_readable_for_long_does_not_bring_back_events_of_days_ago() {
        let host = Host::new();
        if is_root(&host) {
            return;
        }
        let first = host.run("new", false);
        let create = async {
            tokio::time::sleep(A_WHILE).await;
            host.write("tmp", &(event("stale", 2 * DAY_SECS) + &event("new", 5)));
            chmod(&host.path("tmp"), 0o000);
            std::fs::rename(host.path("tmp"), host.path("tetragon.log")).expect("rename");
            tokio::time::sleep(A_WHILE).await;
            chmod(&host.path("tetragon.log"), 0o640);
        };
        let (seen, ()) = tokio::join!(first, create);
        assert_eq!(seen, read(&["new"]));
    }

    /// Not being able to look for the log is no sign that it was rotated, let alone the end.
    #[tokio::test]
    async fn a_directory_closed_for_a_while_neither_ends_nor_repeats_the_log() {
        let host = Host::new();
        if is_root(&host) {
            return;
        }
        let dir = host.path("logs");
        let log = dir.join("tetragon.log");
        std::fs::create_dir(&dir).expect("mkdir");
        std::fs::write(&log, event("a", 5)).expect("write");
        let (stop, stopped) = watch::channel(false);
        let sink = Notes::new(|pod: &str| {
            if pod == "b" {
                stop.send_replace(true);
            }
        });
        let cfg = TetragonFilterConfig::default();
        let run = JsonStreamIngestor::tail_file_resuming(&log, None, &cfg, &sink, stopped);
        let close = async {
            while sink.seen().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            chmod(&dir, 0o000);
            tokio::time::sleep(A_WHILE).await;
            chmod(&dir, 0o755);
            std::fs::write(&log, event("a", 5) + &event("b", 0)).expect("write");
        };
        let (stats, ()) = tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(run, close) })
            .await
            .expect("stopped");
        assert_eq!(sink.seen(), ["a", "b"]);
        assert_eq!(stats.expect("reader ok").events_seen, 2);
    }

    /// A stop is still a stop while the log cannot be read.
    #[tokio::test]
    async fn waiting_for_an_unreadable_log_ends_at_shutdown() {
        let host = Host::new();
        if is_root(&host) {
            return;
        }
        host.write("tetragon.log", "");
        chmod(&host.path("tetragon.log"), 0o000);
        let (stop, stopped) = watch::channel(false);
        let (cfg, sink) = (TetragonFilterConfig::default(), Notes::new(|_: &str| {}));
        let run = JsonStreamIngestor::tail_file_resuming(host.path("tetragon.log"), None, &cfg, &sink, stopped);
        let end = async {
            tokio::time::sleep(A_WHILE).await;
            stop.send_replace(true);
        };
        let (stats, ()) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(run, end) })
            .await
            .expect("stopped");
        assert_eq!(stats.expect("not an error").events_seen, 0);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn tet2_position_write_uses_0600_unique_tmp_and_rejects_symlink_read() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let host = Host::new();
    let victim = host.path("victim.txt");
    std::fs::write(&victim, "untouched").expect("write victim");
    // Pre-plant a symlink at the old predictable `pos.tmp` path.
    symlink(&victim, host.path("pos.tmp")).expect("symlink pos.tmp");

    host.write("tetragon.log", &event("a", 5));
    assert_eq!(host.run("a", false).await, read(&["a"]));
    assert_eq!(
        std::fs::read_to_string(&victim).expect("read victim"),
        "untouched",
        "Checkpoint::write must not clobber predictable .tmp symlink"
    );
    let mode = std::fs::metadata(host.path("pos.position"))
        .expect("pos meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "position file must be created with mode 0600, got {mode:o}");

    // Position path ending in `.tmp` itself must save cleanly without truncating in place.
    let dot_tmp = host.path("state.tmp");
    let (stop, stopped) = watch::channel(false);
    let sink = Notes::new(|pod: &str| {
        if pod == "a" {
            stop.send_replace(true);
        }
    });
    let cfg = TetragonFilterConfig::default();
    JsonStreamIngestor::tail_file_resuming(host.path("tetragon.log"), Some(dot_tmp.clone()), &cfg, &sink, stopped)
        .await
        .expect("reader ok");
    let tmp_mode = std::fs::metadata(&dot_tmp).expect("dot_tmp meta").permissions().mode() & 0o777;
    assert_eq!(tmp_mode, 0o600, "`.tmp` position file must be mode 0600");
    assert!(std::fs::read_to_string(&dot_tmp).expect("read").contains("\"offset\""));

    // Symlink position file must be rejected on read (so recent event is NOT skipped as already read).
    let sym_pos = host.path("sym.position");
    symlink(host.path("pos.position"), &sym_pos).expect("symlink position");
    let (stop2, stopped2) = watch::channel(false);
    let sink2 = Notes::new(|pod: &str| {
        if pod == "a" {
            stop2.send_replace(true);
        }
    });
    let run2 = JsonStreamIngestor::tail_file_resuming(host.path("tetragon.log"), Some(sym_pos), &cfg, &sink2, stopped2);
    tokio::time::timeout(Duration::from_secs(3), run2)
        .await
        .expect("symlink position must be ignored so recent event 'a' is read")
        .expect("reader ok");
    assert_eq!(sink2.seen(), ["a"]);
}

#[tokio::test]
async fn tet7_caught_up_persists_read_until_ms_before_crash() {
    let host = Host::new();
    host.write("tetragon.log", &event("a", 500));
    assert_eq!(host.run("a", true).await.0, ["a"]);

    let raw = std::fs::read_to_string(host.path("pos.position")).expect("position saved before crash");
    let json: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
    let saved_ms = json["read_until_ms"].as_u64().expect("read_until_ms");
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;
    assert!(
        now_ms.saturating_sub(saved_ms) < 10_000,
        "read_until_ms on disk must be persisted on catch-up before crash, got saved={saved_ms} vs now={now_ms}"
    );

    host.rename("tetragon.log.1.gz");
    host.write("tetragon.log", &(event("before-crash", 200) + &event("after-crash", 0)));
    assert_eq!(host.run("after-crash", false).await, read(&["after-crash"]));
}

#[tokio::test]
async fn tet7_same_offset_rotation_persists_new_tail_hash_before_crash() {
    let host = Host::new();
    let line_a = event("a", 10);
    let line_b = event("b", 10);
    assert_eq!(line_a.len(), line_b.len(), "test setup requires identical byte offset");

    host.write("tetragon.log", &line_a);
    let policy = HaldirConfig { shadow_mode: false, ..HaldirConfig::default() };
    let sink = CorePipelineSink::new(policy, Arc::new(BanTable::new(Vec::new())), host.store.clone());
    let (_stop, stopped) = watch::channel(false);
    let (log, position) = (host.path("tetragon.log"), host.path("pos.position"));
    let reader = tokio::spawn(async move {
        let cfg = TetragonFilterConfig::default();
        JsonStreamIngestor::tail_file_resuming(log, Some(position), &cfg, &sink, stopped).await
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while host.pods().as_slice() != ["a"] {
        assert!(Instant::now() < deadline, "waiting for 'a': {:?}", host.pods());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Rotate to a brand new file containing a different event with the exact same byte length.
    host.rename("tetragon.log.1");
    host.write("tetragon.log", &line_b);
    let deadline = Instant::now() + Duration::from_secs(5);
    while host.pods().as_slice() != ["a", "b"] {
        assert!(Instant::now() < deadline, "waiting for 'b': {:?}", host.pods());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Wait past SAVE_INTERVAL, then crash without graceful shutdown.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    reader.abort();

    host.append(&event("c", 0));
    assert_eq!(
        host.run("c", false).await,
        read(&["c"]),
        "same-offset rotation must have persisted new tail hash so 'b' is not replayed"
    );
}

#[tokio::test]
async fn tet10_equal_mtime_numeric_rotations_order_oldest_to_newest() {
    let host = Host::new();
    let ev_a = event("a", 30);
    host.write("tetragon.log", &ev_a);
    assert_eq!(host.run("a", false).await, read(&["a"]));

    // Classic logrotate numeric scheme: .10 (oldest) -> .2 -> .1 (newest), all sharing identical mtime.
    let same_time = SystemTime::now() - Duration::from_secs(5);
    for (name, content) in [
        ("tetragon.log.10", ev_a + &event("b", 25)),
        ("tetragon.log.2", event("c", 20)),
        ("tetragon.log.1", event("d", 10)),
    ] {
        let p = host.path(name);
        std::fs::write(&p, content).expect("write rotated");
        std::fs::File::options()
            .write(true)
            .open(&p)
            .expect("open")
            .set_modified(same_time)
            .expect("set_modified");
    }
    host.write("tetragon.log", &event("e", 1));
    assert_eq!(
        host.run("e", false).await,
        read(&["b", "c", "d", "e"]),
        "equal-mtime numeric rotations must sort .10 -> .2 -> .1 (oldest to newest)"
    );
}

#[tokio::test]
async fn first_checkpoint_write_failure_is_throttled_and_retries_once_writable() {
    let host = Host::new();
    let line_a = event("a", 5);
    let line_b = event("b", 4);
    host.write("tetragon.log", &line_a);

    let pos_dir = host.path("missing-pos-dir");
    let pos_path = pos_dir.join("pos.position");
    let (stop, stopped) = watch::channel(false);
    let sink = Arc::new(Notes::new(|_: &str| {}));
    let sink_task = Arc::clone(&sink);
    let log_path = host.path("tetragon.log");
    let pos_task = pos_path.clone();

    let reader = tokio::spawn(async move {
        let cfg = TetragonFilterConfig::default();
        JsonStreamIngestor::tail_file_resuming(log_path, Some(pos_task), &cfg, sink_task.as_ref(), stopped).await
    });

    // Wait for 'a', then append 'b' and wait for 'b' so the first `Checkpoint::save` has definitely
    // already executed and failed on the missing parent directory.
    let deadline = Instant::now() + Duration::from_secs(5);
    while sink.seen().as_slice() != ["a"] {
        assert!(Instant::now() < deadline, "waiting for 'a': {:?}", sink.seen());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let after_a = Instant::now();
    host.append(&line_b);
    let deadline = Instant::now() + Duration::from_secs(5);
    while sink.seen().as_slice() != ["a", "b"] {
        assert!(Instant::now() < deadline, "waiting for 'b': {:?}", sink.seen());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Make the position directory writable well before SAVE_INTERVAL (1s) elapses.
    std::fs::create_dir(&pos_dir).expect("create pos_dir");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        after_a.elapsed() < Duration::from_millis(900),
        "test timing exceeded SAVE_INTERVAL before throttle assertion: {:?}",
        after_a.elapsed()
    );
    assert!(
        !pos_path.exists(),
        "first-write failure must throttle retries to SAVE_INTERVAL (1s) instead of writing on every 50ms tick"
    );

    // Once SAVE_INTERVAL elapses, the dirty checkpoint must retry automatically without new events or shutdown.
    let retry_deadline = Instant::now() + Duration::from_secs(3);
    while !pos_path.exists() {
        assert!(
            Instant::now() < retry_deadline,
            "checkpoint remained stuck dirty and did not retry after SAVE_INTERVAL"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let raw = std::fs::read_to_string(&pos_path).expect("read retried position");
    let json: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
    assert_eq!(
        json["offset"].as_u64(),
        Some((line_a.len() + line_b.len()) as u64),
        "retried position offset mismatch: {raw}"
    );
    assert!(json["read_until_ms"].as_u64().is_some_and(|ms| ms > 0));

    stop.send(true).expect("stop reader");
    reader.await.expect("join").expect("reader ok");

    host.append(&event("c", 0));
    // Verify resuming from the retried position file does not replay 'a' or 'b'.
    let (stop2, stopped2) = watch::channel(false);
    let sink2 = Notes::new(|pod: &str| {
        if pod == "c" {
            stop2.send_replace(true);
        }
    });
    let cfg = TetragonFilterConfig::default();
    tokio::time::timeout(
        Duration::from_secs(5),
        JsonStreamIngestor::tail_file_resuming(host.path("tetragon.log"), Some(pos_path), &cfg, &sink2, stopped2),
    )
    .await
    .expect("resume timeout")
    .expect("resume ok");
    assert_eq!(sink2.seen(), ["c"]);
}
