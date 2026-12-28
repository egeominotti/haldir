//! Log lines are written by a thread of their own, so that a reader that stopped or a disk that
//! does not answer never holds up a request.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

/// What may wait for a slow destination. Lines beyond it are left out and counted.
const MAX_WAITING_BYTES: usize = 4 * 1024 * 1024;
/// What a waiting line costs besides its text.
const LINE_OVERHEAD: usize = 64;

enum Job {
    Line(Vec<u8>),
    /// Everything before this was written.
    Reached(Sender<()>),
}

struct Shared {
    destination: Mutex<Box<dyn Write + Send>>,
    jobs: OnceLock<Sender<Job>>,
    waiting: AtomicUsize,
    left_out: AtomicU64,
    max_waiting: usize,
}

/// A destination for log lines. Until [`LogQueue::start`] each line is written directly.
#[derive(Clone)]
pub struct LogQueue(Arc<Shared>);

impl LogQueue {
    pub fn new(destination: impl Write + Send + 'static) -> Self {
        Self::with_limit(destination, MAX_WAITING_BYTES)
    }

    fn with_limit(destination: impl Write + Send + 'static, max_waiting: usize) -> Self {
        Self(Arc::new(Shared {
            destination: Mutex::new(Box::new(destination)),
            jobs: OnceLock::new(),
            waiting: AtomicUsize::new(0),
            left_out: AtomicU64::new(0),
            max_waiting,
        }))
    }

    /// Starts the thread. It inherits the sandbox of its caller, so call this inside the sandbox.
    pub fn start(&self) -> io::Result<()> {
        let (jobs, received) = channel();
        let shared = Arc::clone(&self.0);
        std::thread::Builder::new()
            .name("haldir-log".to_owned())
            .spawn(move || write_lines(&shared, &received))?;
        let _ = self.0.jobs.set(jobs);
        Ok(())
    }

    /// Waits until every line so far was written; `false` if that takes longer than `limit`.
    pub fn flush_within(&self, limit: Duration) -> bool {
        let Some(jobs) = self.0.jobs.get() else { return true };
        let (reached, wait) = channel();
        jobs.send(Job::Reached(reached)).is_ok() && wait.recv_timeout(limit).is_ok()
    }
}

impl Write for LogQueue {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        let shared = &self.0;
        let Some(jobs) = shared.jobs.get() else {
            shared.destination.lock().unwrap_or_else(PoisonError::into_inner).write_all(line)?;
            return Ok(line.len());
        };
        let cost = line.len().saturating_add(LINE_OVERHEAD);
        let waiting = shared.waiting.fetch_add(cost, Ordering::Relaxed);
        if waiting.saturating_add(cost) > shared.max_waiting || jobs.send(Job::Line(line.to_vec())).is_err() {
            shared.waiting.fetch_sub(cost, Ordering::Relaxed);
            shared.left_out.fetch_add(1, Ordering::Relaxed);
            metrics::counter!("haldir_log_lines_left_out_total").increment(1);
        }
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_lines(shared: &Shared, jobs: &Receiver<Job>) {
    for job in jobs {
        let line = match job {
            Job::Line(line) => line,
            Job::Reached(reached) => {
                let _ = reached.send(());
                continue;
            }
        };
        let written = shared.destination.lock().unwrap_or_else(PoisonError::into_inner).write_all(&line);
        shared.waiting.fetch_sub(line.len().saturating_add(LINE_OVERHEAD), Ordering::Relaxed);
        if written.is_ok() {
            let lines = shared.left_out.swap(0, Ordering::Relaxed);
            if lines > 0 {
                tracing::warn!(lines, "log lines were left out because the log was not read or written fast enough");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, Sender, channel};

    use super::*;

    /// A destination that takes one line for each permit.
    struct Slow(Receiver<()>, Sender<Vec<u8>>);

    impl Write for Slow {
        fn write(&mut self, line: &[u8]) -> io::Result<usize> {
            self.0.recv().map_err(io::Error::other)?;
            self.1.send(line.to_vec()).map_err(io::Error::other)?;
            Ok(line.len())
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }

    #[test]
    fn a_line_is_written_directly_until_the_thread_runs() {
        let (permit, permits) = channel();
        let (line, lines) = channel();
        let mut queue = LogQueue::new(Slow(permits, line));
        permit.send(()).expect("permit");
        queue.write_all(b"first\n").expect("write");
        assert_eq!(lines.try_recv().expect("written before write returned"), b"first\n");
        assert!(queue.flush_within(Duration::ZERO));
    }

    #[test]
    fn a_stuck_destination_costs_a_bounded_amount_of_memory_and_no_time() {
        let (permit, permits) = channel();
        let (line, lines) = channel();
        let queue = LogQueue::with_limit(Slow(permits, line), 10 * (100 + LINE_OVERHEAD));
        queue.start().expect("start");
        for n in 0..50 {
            let text = format!("{n:099}\n");
            assert_eq!(queue.clone().write(text.as_bytes()).expect("never fails"), 100);
        }
        assert!(!queue.flush_within(Duration::from_millis(50)), "nothing was written yet");
        assert_eq!(queue.0.left_out.load(Ordering::Relaxed), 40, "ten lines fit");
        for _ in 0..10 { permit.send(()).expect("permit"); }
        assert!(queue.flush_within(Duration::from_secs(10)));
        let kept: Vec<_> = lines.try_iter().collect();
        assert_eq!(kept.len(), 10);
        assert!(kept[9].ends_with(b"9\n"), "the oldest lines are kept in their order");
        assert_eq!(queue.0.waiting.load(Ordering::Relaxed), 0);
        assert_eq!(queue.0.left_out.load(Ordering::Relaxed), 0, "reported once");
        permit.send(()).expect("permit");
        queue.clone().write_all(b"later\n").expect("write");
        assert!(queue.flush_within(Duration::from_secs(10)));
        assert_eq!(lines.try_recv().expect("a new line is taken again"), b"later\n");
    }

    #[test]
    fn a_destination_that_fails_does_not_end_the_thread() {
        let (permit, permits) = channel::<()>();
        let (line, lines) = channel();
        drop(lines);
        let queue = LogQueue::new(Slow(permits, line));
        queue.start().expect("start");
        for _ in 0..3 {
            permit.send(()).expect("permit");
            queue.clone().write_all(b"x\n").expect("write");
        }
        assert!(queue.flush_within(Duration::from_secs(10)));
        assert_eq!(queue.0.waiting.load(Ordering::Relaxed), 0);
    }
}
