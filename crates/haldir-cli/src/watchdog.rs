//! Ends the process when the daemon no longer works, so that the service manager starts it again.
//! A task proves again and again that the daemon works; a thread outside the runtime counts how
//! long no proof came.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::CliError;
use crate::runtime::HaldirRuntime;
use crate::telemetry::LogOutput;

const TICK: Duration = Duration::from_secs(5);
/// One minute. Ticks are counted, not time: a machine or a process that was paused for an hour
/// goes on with the tick it was in.
const TICKS_WITHOUT_PROOF: u32 = 12;
/// How long the daemon may take to answer itself.
const ANSWER_LIMIT: Duration = Duration::from_secs(10);

/// Watches the daemon until it is dropped.
pub struct Watchdog(Arc<AtomicBool>);

impl Drop for Watchdog {
    fn drop(&mut self) { self.0.store(true, Ordering::Relaxed); }
}

impl Watchdog {
    /// Must be called inside the Tokio runtime of `runtime`.
    pub fn start(runtime: &HaldirRuntime, log: LogOutput) -> Result<Self, CliError> {
        let proofs = Arc::new(AtomicU64::new(0));
        tokio::spawn(prove(runtime.admin_addr(), Arc::clone(&proofs), TICK, ANSWER_LIMIT));
        Self::watch(proofs, TICK, move || {
            tracing::error!("haldir has not answered its own requests for a minute; ending the process so that it is started again");
            log.finish();
            std::process::abort();
        })
        .map_err(|err| CliError::TaskJoin(format!("failed to start the watchdog: {err}")))
    }

    fn watch(proofs: Arc<AtomicU64>, tick: Duration, dead: impl FnOnce() + Send + 'static) -> std::io::Result<Self> {
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopped);
        std::thread::Builder::new().name("haldir-watchdog".to_owned()).spawn(move || {
            let (mut seen, mut missed) = (proofs.load(Ordering::Relaxed), 0_u32);
            while missed < TICKS_WITHOUT_PROOF {
                std::thread::sleep(tick);
                if stop.load(Ordering::Relaxed) { return; }
                let now = proofs.load(Ordering::Relaxed);
                missed = if now == seen { missed.saturating_add(1) } else { 0 };
                seen = now;
                if missed == TICKS_WITHOUT_PROOF / 2 {
                    tracing::warn!("haldir has not answered its own requests for half a minute");
                }
            }
            dead();
        })?;
        Ok(Self(stopped))
    }
}

async fn prove(admin: Option<SocketAddr>, proofs: Arc<AtomicU64>, tick: Duration, limit: Duration) {
    let mut works = true;
    loop {
        if let Some(addr) = admin { works = serves(reachable(addr), limit, works).await; }
        if works { proofs.fetch_add(1, Ordering::Relaxed); }
        tokio::time::sleep(tick).await;
    }
}

/// The admin listener shares its task with all other HTTP listeners. Only a connection that was
/// made and then gets nothing at all counts as a failure. A connection that is closed at once was
/// refused by a daemon that works, and one that cannot be made says nothing about the daemon: the
/// address may be gone or the machine short of sockets, and a new start would not help. But after a
/// failure (`before` is false) a connection that nobody takes is one more: the clients of a daemon
/// that hangs fill its queue.
async fn serves(addr: SocketAddr, limit: Duration, before: bool) -> bool {
    let mut stream = match tokio::time::timeout(limit, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => stream,
        // What FreeBSD says for a full queue, where Linux says nothing.
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionReset => return before,
        Ok(Err(_)) => return true,
        Err(_) => return before,
    };
    let answer = async {
        let _ = stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: haldir\r\nConnection: close\r\n\r\n").await;
        let _ = stream.read(&mut [0; 64]).await;
    };
    tokio::time::timeout(limit, answer).await.is_ok()
}

/// A listener on every address is asked on the loopback address.
fn reachable(mut addr: SocketAddr) -> SocketAddr {
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() { IpAddr::V4(Ipv4Addr::LOCALHOST) } else { IpAddr::V6(Ipv6Addr::LOCALHOST) });
    }
    addr
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;

    use tokio::net::TcpListener;

    use super::*;

    const SHORT: Duration = Duration::from_millis(20);

    #[test]
    fn a_daemon_without_a_proof_is_ended_after_the_last_tick_and_only_then() {
        let proofs = Arc::new(AtomicU64::new(0));
        let (dead, died) = channel();
        let _watchdog = Watchdog::watch(Arc::clone(&proofs), SHORT, move || dead.send(()).expect("send")).expect("watch");
        for _ in 0..60 {
            proofs.fetch_add(1, Ordering::Relaxed);
            assert!(died.recv_timeout(SHORT).is_err(), "ended although it works");
        }
        let since = std::time::Instant::now();
        died.recv_timeout(Duration::from_secs(20)).expect("ended");
        assert!(since.elapsed() >= SHORT * (TICKS_WITHOUT_PROOF - 2), "{:?}", since.elapsed());
    }

    #[test]
    fn a_dropped_watchdog_ends_nothing() {
        let (dead, died) = channel::<()>();
        let watchdog = Watchdog::watch(Arc::default(), SHORT, move || dead.send(()).expect("send")).expect("watch");
        drop(watchdog);
        // The thread ends and drops its side of the channel without having used it.
        assert_eq!(died.recv_timeout(Duration::from_secs(20)), Err(std::sync::mpsc::RecvTimeoutError::Disconnected));
    }

    #[tokio::test]
    async fn only_a_connection_without_any_answer_counts_against_the_daemon() {
        let limit = Duration::from_millis(300);
        let silent = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = silent.local_addr().expect("addr");
        assert!(!serves(addr, limit, true).await, "nobody accepted");
        let held = tokio::spawn(async move {
            let mut held = Vec::new();
            loop { held.push(silent.accept().await); }
        });
        assert!(!serves(addr, limit, true).await, "accepted and never answered");
        held.abort();
        let _ = held.await;
        assert!(serves(addr, limit, true).await, "nobody listens there");

        let closing = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = closing.local_addr().expect("addr");
        tokio::spawn(async move { loop { drop(closing.accept().await); } });
        assert!(serves(addr, limit, true).await, "a full server closes at once");
    }

    /// Clients go on connecting to a daemon that hangs, until no connection is accepted any more.
    #[tokio::test]
    async fn a_daemon_that_hangs_is_not_taken_for_a_working_one_once_its_queue_is_full() {
        let socket = tokio::net::TcpSocket::new_v4().expect("socket");
        socket.bind("127.0.0.1:0".parse().expect("addr")).expect("bind");
        let silent = socket.listen(1).expect("listen");
        let (addr, limit) = (silent.local_addr().expect("addr"), Duration::from_millis(100));
        let proofs = Arc::new(AtomicU64::new(0));
        let proving = tokio::spawn(prove(Some(addr), Arc::clone(&proofs), SHORT, limit));
        let full = async { while tokio::time::timeout(limit, TcpStream::connect(addr)).await.is_ok() {} };
        tokio::time::sleep(limit).await;
        tokio::time::timeout(Duration::from_secs(20), full).await.expect("the queue is full");
        tokio::time::sleep(limit * 10).await;
        assert_eq!(proofs.load(Ordering::Relaxed), 0);
        proving.abort();
    }

    #[test]
    fn a_listener_on_every_address_is_asked_on_loopback() {
        for (bound, asked) in [("0.0.0.0:9", "127.0.0.1:9"), ("[::]:9", "[::1]:9"), ("10.1.2.3:9", "10.1.2.3:9")] {
            assert_eq!(reachable(bound.parse().expect("addr")), asked.parse().expect("addr"));
        }
    }
}
