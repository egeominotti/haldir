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
