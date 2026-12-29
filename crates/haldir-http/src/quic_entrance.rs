//! A thread of its own for what takes the packets of HTTP/3 from the system. New TCP connections are the business of the system,
//! however busy Haldir is. For QUIC there is one socket for everybody, and one task that empties it. Among the tasks of all
//! requests this one had its turn too seldom in a siege: the system threw a third of the packets away, and most visitors did
//! not even get a connection.

use std::future::Future;
use std::io;
use std::net::UdpSocket;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::effort::{packets_counted, who_pays};
use quinn::{AsyncTimer, AsyncUdpSocket, TokioRuntime};
use tokio::runtime::{Builder, Handle, Runtime};

/// Closes with the end of this.
pub(crate) struct QuicEntrance(Option<Runtime>);

impl QuicEntrance {
    pub(crate) fn open() -> io::Result<Self> {
        Builder::new_multi_thread().worker_threads(1).thread_name("haldir-quic").enable_all().build().map(|thread| Self(Some(thread)))
    }

    /// For one endpoint. Its connections stay where they are used: with those on other threads too, eight downloads at once
    /// had half the speed.
    pub(crate) fn runtime(&self) -> Arc<dyn quinn::Runtime> {
        match &self.0 {
            Some(thread) => Arc::new(Through { entrance: thread.handle().clone(), taken: AtomicBool::new(false) }),
            None => Arc::new(TokioRuntime),
        }
    }
}

impl Drop for QuicEntrance {
    /// A task may not wait for the end of threads, as an ordinary drop does.
    fn drop(&mut self) { if let Some(thread) = self.0.take() { thread.shutdown_background(); } }
}

#[derive(Debug)]
struct Through { entrance: Handle, taken: AtomicBool }

impl quinn::Runtime for Through {
    /// Only connections have timers.
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> { TokioRuntime.new_timer(at) }

    /// The first task is the one that empties the socket. After that there is one for each connection.
    fn spawn(&self, task: Pin<Box<dyn Future<Output = ()> + Send>>) {
        if self.taken.swap(true, Ordering::Relaxed) { TokioRuntime.spawn(Box::pin(packets_counted(who_pays(), task))); } else { self.entrance.spawn(task); }
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let _here = self.entrance.enter();
        TokioRuntime.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant { TokioRuntime.now() }
}
