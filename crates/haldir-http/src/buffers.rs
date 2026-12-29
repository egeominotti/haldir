//! How much one connection may hold of what its other end does not take.
//!
//! Left alone, Linux lets every TCP connection keep up to 4 MiB to send and 6 MiB received, and counts
//! that towards the `MemoryMax` of the service: 64 unread downloads of one address would be enough to
//! have it killed. So every socket has a small share, and only the first few get more.

use std::os::fd::AsFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use socket2::SockRef;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Received data that waits for Haldir, on any connection. Linux doubles the value, for its own bookkeeping,
/// and usually starts with as much. Half of it is too little for a proxy on the same machine: it sends parts
/// of 64 KiB, and the window would be shut after each.
const RECEIVE: usize = 64 * 1024;
/// The same for answers of the app, where the size is set before connecting.
const RECEIVE_FROM_APP: usize = 32 * 1024;
/// The first few get this, which is as much as Linux allows unless `net.core.rmem_max` was raised. It often is, for QUIC,
/// and with more, 64 unread downloads had 50 MB beyond what is counted for them.
const RECEIVE_FAST_FROM_APP: usize = 208 * 1024;
/// The same for a visitor on a long line with much data to come. Linux allows no more than `net.core.rmem_max`.
const RECEIVE_FAST: usize = 512 * 1024;
/// Data to send that the other end did not make room for. What is on its way does not count, so this
/// does not slow a fast line down.
#[cfg(target_os = "linux")]
const UNSENT: u32 = 16 * 1024;
/// How many connections to the app may have the large value at a time.
const FAST_CONNECTIONS: usize = 64;
/// How many visitors may have it who upload over a long line.
const FAST_UPLOADS: usize = 16;
/// How many of them may have as much as Linux gives them, usually up to 6 MiB.
const WHOLE_LINES: usize = 6;
/// If the first part of an upload takes less than this, the line is so short that the small value does.
const SHORT_LINE: Duration = Duration::from_millis(10);
/// How many uploads over a short line may have the large value all the same. When a size is set, Linux drops what no longer
/// has room: half of the uploads that came from a proxy on the same machine stood still for 0.2 s.
const NEAR_UPLOADS: usize = 8;
/// From here on a transfer is taken for a large one.
const LARGE_TRANSFER: usize = 64 * 1024;
/// Shorter writes are acknowledgements of HTTP/2 or TLS, not answers.
const ANSWER: usize = 1024;

/// The heads of HTTP/1 requests, and what is written at once: room for an address as long as the WAF
/// reads one, 64 KiB, and for the headers that nginx takes.
pub(crate) const HTTP1_BUFFER: usize = 96 * 1024;
/// The same for the app: the heads of its answers, and the parts in which their bodies are read.
pub(crate) const HTTP1_APP_BUFFER: usize = 32 * 1024;
/// Encrypted data that waits for the socket.
pub(crate) const TLS_UNSENT: usize = 32 * 1024;
/// What one HTTP/2 stream may have waiting for its client.
pub(crate) const HTTP2_UNSENT_PER_STREAM: usize = 32 * 1024;

/// The receive window of one HTTP/2 or HTTP/3 connection. The least is the smallest that HTTP/2 allows.
pub(crate) const LARGEST_WINDOW: u32 = 1024 * 1024;
pub(crate) const LARGE_WINDOW: u32 = 256 * 1024;
pub(crate) const LEAST_WINDOW: u32 = 64 * 1024;
/// That of one stream over HTTP/3. One upload may not fill the largest window of its connection, so that others can go on.
pub(crate) const STREAM_WINDOW: u32 = LARGEST_WINDOW / 4 * 3;
/// For all of them, if the memory of the service has no limit.
const ALL_WINDOWS: u64 = 64 * 1024 * 1024;

/// The receive windows of whole HTTP/2 and HTTP/3 connections: that much can be waiting for an app that does not read.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Windows(u64);

impl Windows {
    pub(crate) fn within(memory_limit: Option<u64>) -> Self {
        Self(memory_limit.map_or(ALL_WINDOWS, |limit| (for_requests(limit) / 4).min(ALL_WINDOWS)))
    }

    /// The size of one, if so many connections are open.
    pub(crate) fn of_one(self, open_connections: usize) -> u32 {
        let fits = |window: &u32| u64::try_from(open_connections).unwrap_or(u64::MAX).saturating_mul(u64::from(*window)) <= self.0;
        [LARGEST_WINDOW, LARGE_WINDOW].into_iter().find(fits).unwrap_or(LEAST_WINDOW)
    }
}

/// What one request whose client reads nothing can cost, over all layers, with its connection.
const PER_REQUEST: u64 = 512 * 1024;

/// What the service needs besides: for connections, requests that wait, and SSH sessions.
const BESIDES: u64 = 96 * 1024 * 1024;

/// The part of the memory that the system allows this service which is for open requests: half of it, if that leaves
/// enough for the rest.
pub(crate) fn for_requests(memory_limit: u64) -> u64 { (memory_limit / 2).min(memory_limit.saturating_sub(BESIDES)) }

/// The limit of the memory that counts for all of these if there is HTTP/3 too: with it there is a third less for requests, and
/// half as much with 256 MB or less. What its connections take came on top of all the rest, and with every kind of attack at the
/// same time, over TCP and over QUIC, the service was killed. Each on its own had left enough. After some time only half of
/// what it has from the system is in use, and the other half is in pieces.
pub(crate) fn beside_http3(memory_limit: u64) -> u64 {
    let less = memory_limit.saturating_sub(BESIDES / 3 * 4) / 2;
    let rest = (memory_limit / 3).min(less).max(memory_limit / 8).min(for_requests(memory_limit));
    (2 * rest).max(rest + BESIDES)
}

/// What one connection over HTTP/3 can cost beside what is counted for its requests. 340 KiB were measured with all of them
/// open, and 100 KiB while nothing is asked.
const HTTP3_CONNECTION: u64 = 640 * 1024;
/// What everything else takes with every kind of attack at the same time.
const BESIDES_HTTP3: u64 = 192 * 1024 * 1024;

/// How many connections over HTTP/3 may be open at a time: 512 with a limit of 512 MiB, 102 with 256. There were 404 of them,
/// and the service was killed. Browsers that are refused here go on over TCP, which has its own.
pub(crate) fn http3_connections_within(memory_limit: Option<u64>) -> usize {
    let fit = |limit: u64| usize::try_from(limit.saturating_sub(BESIDES_HTTP3) / HTTP3_CONNECTION).ok();
    memory_limit.and_then(fit).unwrap_or(usize::MAX).max(64)
}

/// How many requests may be open at a time, of `wanted`.
pub(crate) fn permits_within(memory_limit: Option<u64>, wanted: usize) -> usize {
    let fit = memory_limit.and_then(|limit| usize::try_from(for_requests(limit) / PER_REQUEST).ok()).unwrap_or(usize::MAX);
    wanted.min(fit.max(16))
}

/// How many requests fit in at worst, if nothing is left for anything else.
pub(crate) fn permits_at_worst(memory_limit: Option<u64>, with_http3: bool) -> usize {
    let besides = if with_http3 { BESIDES_HTTP3 } else { BESIDES };
    memory_limit.and_then(|limit| usize::try_from(limit.saturating_sub(besides) / PER_REQUEST).ok()).unwrap_or(usize::MAX)
}

/// What fails here only leaves the defaults of the system.
pub(crate) fn bound_unsent(socket: &impl AsFd) {
    #[cfg(target_os = "linux")]
    let _ = SockRef::from(socket).set_tcp_notsent_lowat(UNSENT);
    #[cfg(not(target_os = "linux"))]
    let _ = socket;
}

/// Nothing more is wanted from the other end. Whoever goes on sending would else get an ever larger window, since
/// Linux looks only at how fast it is read: 150 such connections had 340 MB. With less than this, an upload that is
/// refused would not be over in time, and its client would get an error instead of the answer.
pub(crate) fn receive_little(socket: &TcpStream) { let _ = SockRef::from(socket).set_recv_buffer_size(RECEIVE); }

/// The receive buffer for a new connection to the app, of which `in_use` serve a request now. It must
/// be set before connecting.
pub(crate) fn receive_from_app(in_use: usize) -> usize {
    if in_use <= FAST_CONNECTIONS { RECEIVE_FAST_FROM_APP } else { RECEIVE_FROM_APP }
}

/// The large receive buffers for visitors who are sending a large file.
#[derive(Clone)]
pub(crate) struct FastUploads { large: Arc<Semaphore>, whole_line: Arc<Semaphore>, near: Arc<Semaphore> }

impl FastUploads {
    pub(crate) fn new() -> Self {
        let [large, whole_line, near] = [FAST_UPLOADS, WHOLE_LINES, NEAR_UPLOADS].map(|many| Arc::new(Semaphore::new(many)));
        Self { large, whole_line, near }
    }
}

/// Follows the receive buffer of one connection of a visitor. Linux makes it as large as the line needs,
/// but only until somebody sets a size: then the window stays as it is, also if the size is raised later.
/// So it is set only once the buffer is larger than this connection may have.
pub(crate) struct Upload {
    fast: FastUploads,
    large: Option<OwnedSemaphorePermit>,
    whole_line: Option<OwnedSemaphorePermit>,
    size_is_set: bool,
    received: usize,
    /// When the first byte of `received` came.
    began: Instant,
    line_is_long: Option<bool>,
    looked_at: Instant,
}

impl Upload {
    pub(crate) fn new(fast: FastUploads, socket: &TcpStream) -> Self {
        let now = Instant::now();
        let mut upload = Self {
            fast, large: None, whole_line: None, size_is_set: false, received: 0, began: now, line_is_long: None, looked_at: now,
        };
        if receive_buffer(socket) > 2 * RECEIVE { upload.set_size(socket, RECEIVE); }
        upload
    }

    pub(crate) fn received(&mut self, bytes: usize, socket: &TcpStream) {
        if self.received == 0 { (self.began, self.line_is_long) = (Instant::now(), None); }
        self.received = self.received.saturating_add(bytes);
        let size = if self.size_is_set { 0 } else { receive_buffer(socket) };
        // The small window can arrive at once also over a long line, so twice as much is waited for.
        let more = if self.size_is_set { self.received > 4 * RECEIVE } else { size > 2 * RECEIVE };
        if more && self.large.is_none() && self.line_is_long != Some(false) {
            let long = *self.line_is_long.get_or_insert_with(|| self.began.elapsed() > SHORT_LINE);
            if long { self.large = Arc::clone(&self.fast.large).try_acquire_owned().ok(); }
            if self.large.is_some() && self.size_is_set { self.set_size(socket, RECEIVE_FAST); }
            if !long && !self.size_is_set { self.large = Arc::clone(&self.fast.near).try_acquire_owned().ok(); }
        }
        if self.size_is_set { return; }
        if more && self.large.is_none() { return self.set_size(socket, RECEIVE); }
        if size > 2 * RECEIVE_FAST && self.whole_line.is_none() {
            self.whole_line = Arc::clone(&self.fast.whole_line).try_acquire_owned().ok();
            if self.whole_line.is_none() { self.set_size(socket, RECEIVE_FAST); }
        }
    }

    /// An answer after little new data: the upload is over. Looked at once a second, as an upload over
    /// HTTP/2 goes on beside the answers to other requests.
    pub(crate) fn answered(&mut self, bytes: usize, socket: &TcpStream) {
        if bytes < ANSWER || self.looked_at.elapsed() < Duration::from_secs(1) { return; }
        self.looked_at = Instant::now();
        if std::mem::take(&mut self.received) <= LARGE_TRANSFER && self.large.take().is_some() {
            self.whole_line = None;
            self.set_size(socket, RECEIVE);
        }
    }

    fn set_size(&mut self, socket: &TcpStream, size: usize) {
        self.size_is_set = true;
        let _ = SockRef::from(socket).set_recv_buffer_size(size);
    }
}

fn receive_buffer(socket: &TcpStream) -> usize { SockRef::from(socket).recv_buffer_size().unwrap_or(usize::MAX) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_requests_fit_into_the_memory_of_the_service() {
        assert_eq!(permits_within(None, 1024), 1024);
        assert_eq!(permits_within(Some(1 << 30), 1024), 1024);
        assert_eq!(permits_within(Some(512 << 20), 1024), 512);
        assert_eq!(permits_within(Some(256 << 20), 1024), 256);
        assert_eq!(permits_within(Some(256 << 20), 100), 100);
        // Half of it would be 128, and then the daemon was killed: it needs memory for more than requests.
        assert_eq!(permits_within(Some(128 << 20), 1024), 64);
        assert_eq!(permits_within(Some(1 << 20), 1024), 16);
        assert_eq!(permits_within(Some(1 << 20), 4), 4);
        // 1,024 came at once, twice as many as fit into half of the memory, and 236 of 268 MB were in use.
        assert_eq!([(256, false), (512, false), (256, true), (512, true)].map(|(mb, http3)| permits_at_worst(Some(mb << 20), http3)), [320, 832, 128, 640]);
        let with_http3 = [100, 128, 192, 256, 384, 512, 1024].map(|mb| permits_within(Some(beside_http3(mb << 20)), 1024));
        assert_eq!(with_http3, [16, 32, 64, 128, 256, 341, 682]);
        assert_eq!([None, Some(128), Some(256), Some(512)].map(|mb| http3_connections_within(mb.map(|mb| mb << 20))), [usize::MAX, 64, 102, 512]);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod upload_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Reads 32 MiB of an upload that takes `start` for its first part, stops, and tells how much is waiting then:
    /// so much can be on its way over a long line. And whether Haldir has set a size.
    async fn under_way(fast: &FastUploads, start: Duration) -> (usize, bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mut visitor = TcpStream::connect(listener.local_addr().expect("addr")).await.expect("connect");
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut upload = Upload::new(fast.clone(), &socket);
        tokio::spawn(async move {
            visitor.write_all(b"x").await.expect("first byte");
            tokio::time::sleep(start).await;
            while visitor.write_all(&[b'x'; 64 * 1024]).await.is_ok() {}
        });
        let (mut read, mut buf) = (0, vec![0u8; 16 * 1024 * 1024]);
        while read < 32 * 1024 * 1024 {
            let bytes = socket.read(&mut buf[..64 * 1024]).await.expect("read");
            upload.received(bytes, &socket);
            read += bytes;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        (socket.peek(&mut buf).await.expect("peek"), upload.size_is_set)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_upload_gets_a_window_that_fits_a_long_line() {
        const LONG: Duration = Duration::from_millis(40);
        let fast = FastUploads::new();
        let (alone, limited) = under_way(&fast, LONG).await;
        // Linux 7.0 has this setting, 6.12 does not: it makes the buffer larger only slowly where an answer takes less than a
        // millisecond, as here. With a real delay of 40 ms this upload had more than 1 MiB there too.
        let by_linux = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_rcvbuf_low_rtt").is_ok_and(|least| least.trim() != "0");
        let _whole_lines = Arc::clone(&fast.whole_line).try_acquire_many_owned(6).expect("nobody else");
        // Linux makes the window larger as the data comes, and Haldir stops that at some point. Without processor time for
        // either, that was too early for one upload in twenty. None may have more than its part.
        let mut one_of_many = 0;
        for _ in 0..3 {
            let (bytes, _) = under_way(&fast, LONG).await;
            assert!(bytes <= 2 * RECEIVE_FAST, "{bytes} bytes for one of many uploads");
            one_of_many = one_of_many.max(bytes);
            if one_of_many >= 150 * 1024 { break; }
        }
        let (near, _) = under_way(&fast, Duration::ZERO).await;
        let _large = Arc::clone(&fast.large).try_acquire_many_owned(16).expect("all are given back");
        let _near = Arc::clone(&fast.near).try_acquire_many_owned(8).expect("all are given back");
        let too_many = [under_way(&fast, LONG).await.0, under_way(&fast, Duration::ZERO).await.0];
        assert!(!limited && (alone > 1024 * 1024 || by_linux), "{alone} bytes for the only upload, limited by Haldir: {limited}");
        assert!(one_of_many >= 150 * 1024, "{one_of_many} bytes for one of many uploads");
        assert!(near <= 2 * RECEIVE_FAST, "{near} bytes on a short line");
        assert!(too_many.iter().all(|bytes| *bytes <= 2 * RECEIVE), "{too_many:?} bytes for one of too many uploads");
    }
}
