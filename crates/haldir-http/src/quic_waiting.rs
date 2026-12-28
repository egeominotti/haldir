//! Request streams of a QUIC connection that `h3` has not taken yet, because there is no room to count their requests.
//! Until somebody reads what comes for a stream, `quinn` keeps up to 32 KiB of whole packets for it, of which a client can
//! use a byte each. With 700 connections that was all of 512 MB. So it is read at once, and packed.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_util::FutureExt as _;
use h3::error::Code;
use tokio::time::Instant;

use crate::quic_streams::var_int;
use crate::quic_window::{LITTLE, QuicReceiveWindow};
use crate::room::{Room, Share};

/// So much of each is read. That much is counted for its request once somebody takes it, and nobody has such heads. The
/// rest of an upload waits in `quinn`, where it counts in the window.
const MOST: usize = 16 * 1024;
/// So much is read at a time.
const PART: usize = 1024;
/// The room for what is read grows by an eighth, or so much. Twice the size each time was twice as much memory.
const STEP: usize = 64;
/// How often it is read.
const EVERY: Duration = Duration::from_millis(20);
/// So much a connection may have of it, and more with shares of this size. What goes beyond counts in its window.
const WITHOUT_SHARE: usize = 16 * 1024;
const SHARE: usize = 64 * 1024;
/// If there may be only [`LITTLE`] left of the window, and those that Haldir has begun with want more and get nothing for so
/// long, the client can probably not send it.
const STUCK: Duration = Duration::from_secs(1);
/// The same if one that waits is an upload, which can take what is left of the window by itself. When that was a second too, the others stood still each
/// time one was sent again: twenty photos took a minute, and some of them never arrived.
const UPLOAD_STAYS: Duration = Duration::from_millis(100);

/// What was read of a stream before somebody took it, and why no more will come. `quinn` says that only once, and after that
/// it seems to have ended well: half an upload passed for a whole one.
#[derive(Default)]
pub(crate) struct Ahead { pub(crate) bytes: Vec<u8>, pub(crate) failed: Option<quinn::ReadError> }

impl Ahead {
    fn add(&mut self, part: &[u8]) {
        let len = self.bytes.len();
        if len + part.len() > self.bytes.capacity() { self.bytes.reserve_exact(part.len().max(len / 8).max(STEP)); }
        self.bytes.extend_from_slice(part);
    }

    /// Of an upload there is probably more, which nobody reads.
    fn is_upload(&self) -> bool { self.failed.is_none() && self.bytes.len() >= MOST }

    fn read(&mut self, recv: &mut quinn::RecvStream) {
        let mut part = [0; PART];
        while self.failed.is_none() && self.bytes.len() < MOST {
            let most = PART.min(MOST - self.bytes.len());
            // It is asked again later, so nobody has to be woken.
            match recv.poll_read(&mut Context::from_waker(Waker::noop()), &mut part[..most]) {
                Poll::Ready(Ok(read)) => { self.add(&part[..read]); if read < most { return; } }
                Poll::Ready(Err(err)) => self.failed = Some(err),
                Poll::Pending => return,
            }
        }
    }
}

pub(crate) type Stream = (quinn::SendStream, quinn::RecvStream, Ahead);

#[derive(Default)]
struct Streams { all: VecDeque<Stream>, shares: Vec<Share> }

/// What is left of the window at least, and how many uploads wait.
struct Left { bytes: u32, uploads: usize }

impl Default for Left { fn default() -> Self { Self { bytes: u32::MAX, uploads: 0 } } }

impl Left {
    fn is_little(&self) -> bool { self.bytes < LITTLE }

    fn patience(&self) -> Duration { if self.uploads > 0 { UPLOAD_STAYS } else { STUCK } }
}

#[derive(Clone)]
pub(crate) struct Waiting { quic: quinn::Connection, receive: Arc<QuicReceiveWindow>, room: Room, client: IpAddr, streams: Arc<Mutex<Streams>> }

impl Waiting {
    pub(crate) fn new(quic: quinn::Connection, receive: Arc<QuicReceiveWindow>, room: Room, client: IpAddr) -> Self {
        Self { quic, receive, room, client, streams: Arc::default() }
    }

    fn lock(&self) -> MutexGuard<'_, Streams> { self.streams.lock().unwrap_or_else(PoisonError::into_inner) }

    pub(crate) fn is_empty(&self) -> bool { self.lock().all.is_empty() }

    pub(crate) fn add(&self, send: quinn::SendStream, recv: quinn::RecvStream) { self.lock().all.push_back((send, recv, Ahead::default())); }

    pub(crate) fn next(&self) -> Option<Stream> {
        let mut streams = self.lock();
        let next = streams.all.pop_front()?;
        self.count(&mut streams);
        Some(next)
    }

    /// Reads what comes for them, until the connection is closed.
    pub(crate) async fn pack(&self) {
        let (mut arrived, mut left, mut came, mut since) = (0, Left::default(), None, Instant::now());
        while self.quic.close_reason().is_none() {
            // Most of those who wait send nothing meanwhile, and each may have 100 streams.
            let now = self.quic.stats().udp_rx.datagrams;
            // There may be room again.
            if now != std::mem::replace(&mut arrived, now) || left.is_little() { left = self.read_ahead(); }
            let last = std::mem::replace(&mut came, self.receive.came());
            if !left.is_little() || came.is_none() || came != last { since = Instant::now(); }
            while left.is_little() && since.elapsed() >= left.patience() { left = self.refuse_the_largest(); }
            tokio::time::sleep(EVERY).await;
        }
    }

    fn read_ahead(&self) -> Left {
        let mut streams = self.lock();
        // There are no more than a connection may have open.
        while let Some(Ok((send, recv))) = self.quic.accept_bi().now_or_never() { streams.all.push_back((send, recv, Ahead::default())); }
        for (_, recv, ahead) in &mut streams.all { ahead.read(recv); }
        self.count(&mut streams)
    }

    fn count(&self, streams: &mut Streams) -> Left {
        let beyond = streams.all.iter().map(|(.., ahead)| ahead.bytes.len()).sum::<usize>().saturating_sub(WITHOUT_SHARE);
        streams.shares.truncate(beyond.div_ceil(SHARE));
        while streams.shares.len() * SHARE < beyond {
            let Some(share) = self.room.share(self.client, SHARE) else { break };
            streams.shares.push(share);
        }
        let uploads = streams.all.iter().filter(|(.., ahead)| ahead.is_upload()).count();
        Left { bytes: self.receive.hold(beyond.saturating_sub(streams.shares.len() * SHARE), uploads), uploads }
    }

    /// Nothing was done with it, and the client may send it again.
    fn refuse_the_largest(&self) -> Left {
        let mut streams = self.lock();
        let largest = (0..streams.all.len()).max_by_key(|n| streams.all[*n].2.bytes.len());
        let Some((mut send, mut recv, _)) = largest.and_then(|n| streams.all.remove(n)) else { return Left::default() };
        metrics::counter!("haldir_http3_heads_not_read_total").increment(1);
        let rejected = var_int(Code::H3_REQUEST_REJECTED.value());
        // It may be over already.
        let _ = (send.reset(rejected), recv.stop(rejected));
        self.count(&mut streams)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use rustls::pki_types::{CertificateDer, pem::PemObject as _};

    use super::*;
    use crate::buffers::{LEAST_WINDOW, STREAM_WINDOW};
    use crate::room::Room;

    const KIB: usize = 1024;

    /// Both ends of a connection over the loopback, and what keeps it open.
    pub(crate) async fn connection() -> (quinn::Connection, quinn::Connection, [quinn::Endpoint; 2]) {
        let dir = tempfile::tempdir().expect("directory");
        let at = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        let args = ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=site",
            "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", &at("key"), "-out", &at("crt")];
        assert!(std::process::Command::new("openssl").args(args).output().expect("openssl").status.success());
        let local = "127.0.0.1:0".parse().expect("address");
        let server = quinn::Endpoint::server(crate::tls::load_quic_server_config(&at("crt"), &at("key")).expect("config"), local).expect("server");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(at("crt")).expect("certificate")).expect("root");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().expect("versions")
            .with_root_certificates(roots).with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = quinn::Endpoint::client(local).expect("client");
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("tls"))));
        let connecting = client.connect(server.local_addr().expect("address"), "127.0.0.1").expect("connect");
        let (ours, theirs) = tokio::join!(async { server.accept().await.expect("incoming").await.expect("handshake") }, async { connecting.await.expect("handshake") });
        (ours, theirs, [server, client])
    }

    fn address(last: u8) -> IpAddr { IpAddr::from([192, 0, 2, last]) }

    /// `theirs` begins requests of so many KiB. They stay open with what this returns.
    async fn begin(theirs: &quinn::Connection, sizes: &[usize]) -> Vec<(quinn::SendStream, quinn::RecvStream)> {
        let mut all = Vec::new();
        for size in sizes {
            let (mut send, recv) = theirs.open_bi().await.expect("stream");
            send.write_all(&vec![1; size * KIB]).await.expect("begin");
            all.push((send, recv));
        }
        all
    }

    async fn until(what: &str, is_so: impl Fn() -> bool) {
        let so = async { while !is_so() { tokio::time::sleep(Duration::from_millis(5)).await; } };
        tokio::time::timeout(Duration::from_secs(10), so).await.unwrap_or_else(|_| panic!("{what}"));
    }

    #[tokio::test]
    async fn what_waits_counts_in_the_window_only_while_there_is_no_room() {
        let (ours, theirs, _endpoints) = connection().await;
        let room = Room::of(2 * SHARE);
        let receive = Arc::new(QuicReceiveWindow::new(ours.clone(), room.clone(), address(1)));
        let (waiting, least) = (Waiting::new(ours, receive, room.clone(), address(1)), LEAST_WINDOW as usize);
        let all_of_it = room.share(address(2), 2 * SHARE).expect("room");
        let _open = begin(&theirs, &[1; 40]).await;
        until("beyond 16 KiB it counts", || waiting.read_ahead().bytes as usize == least - 24 * KIB).await;
        drop(all_of_it);
        assert_eq!((waiting.read_ahead().bytes as usize, room.used()), (least, (SHARE, 1)), "there is room again");
        let taken = std::iter::from_fn(|| waiting.next()).map(|(.., ahead)| ahead.bytes.len()).collect::<Vec<_>>();
        assert_eq!((taken, room.used()), (vec![KIB; 40], (0, 0)));
    }

    #[tokio::test]
    async fn an_upload_that_waits_is_refused_only_if_there_is_no_room_and_others_want_more() {
        let (ours, theirs, _endpoints) = connection().await;
        let (room, stream) = (Room::of(64 * STREAM_WINDOW as usize), STREAM_WINDOW as usize);
        let receive = Arc::new(QuicReceiveWindow::new(ours.clone(), room.clone(), address(1)));
        let waiting = Waiting::new(ours, Arc::clone(&receive), room.clone(), address(1));
        let kept = || waiting.lock().all.iter().map(|(.., ahead)| ahead.bytes.len() / KIB).collect::<Vec<_>>();
        let mut uploads = begin(&theirs, &[30, 30]).await;
        until("no more than their beginning is read", || { waiting.read_ahead(); kept() == [16, 16] }).await;
        let (left, used) = (waiting.read_ahead().bytes, room.used().0);
        assert_eq!((left, used), (LEAST_WINDOW + STREAM_WINDOW, 3 * stream + SHARE), "both may fill their windows, and a fourth of all is left");
        let others: Vec<_> = (2..64).filter_map(|n| room.share(address(n), stream)).collect();
        assert!(others.len() > 32);
        uploads.extend(begin(&theirs, &[30, 2, 2]).await);
        until("with the third there is too little left", || waiting.read_ahead().is_little()).await;
        let _ = tokio::time::timeout(STUCK * 2, waiting.pack()).await;
        assert_eq!(kept(), [16, 16, 16, 2, 2], "nobody wants anything from the client");
        let _wants = receive.wants();
        let _ = tokio::time::timeout(UPLOAD_STAYS * 3, waiting.pack()).await;
        assert_eq!(kept(), [16, 16, 2, 2], "it makes room for the others");
        let refused = tokio::time::timeout(Duration::from_secs(5), uploads[2].0.stopped()).await.expect("in time");
        assert_eq!(refused.expect("stopped"), Some(var_int(Code::H3_REQUEST_REJECTED.value())));
        assert!(!waiting.read_ahead().is_little());
    }

    #[tokio::test]
    async fn small_requests_that_wait_are_refused_only_if_nothing_comes_for_the_others() {
        let (ours, theirs, _endpoints) = connection().await;
        let room = Room::of(SHARE);
        let _all_of_it = room.share(address(2), SHARE).expect("room");
        let receive = Arc::new(QuicReceiveWindow::new(ours.clone(), room.clone(), address(1)));
        let waiting = Waiting::new(ours, Arc::clone(&receive), room, address(1));
        let _first = begin(&theirs, &[4; 12]).await;
        until("the first ones are read", || waiting.read_ahead().bytes as usize == LEAST_WINDOW as usize - 32 * KIB).await;
        let _others = begin(&theirs, &[4; 5]).await;
        until("there is hardly any window left", || waiting.read_ahead().is_little()).await;
        let goes_on = async { loop { receive.wants().got_some(); let _wants = receive.wants(); tokio::time::sleep(STUCK / 2).await; } };
        let _ = tokio::time::timeout(STUCK * 2, async { tokio::join!(waiting.pack(), goes_on) }).await;
        assert_eq!(waiting.lock().all.len(), 17, "somebody still gets what it wants");
        let _wants = receive.wants();
        let _ = tokio::time::timeout(STUCK * 2, waiting.pack()).await;
        let kept = waiting.lock().all.len();
        assert!((14..17).contains(&kept) && !waiting.read_ahead().is_little(), "{kept} are left");
    }

    #[test]
    fn what_is_read_ahead_has_little_room_to_spare() {
        for first in [1, 700, PART] {
            let mut ahead = Ahead::default();
            ahead.add(&vec![1; first]);
            for _ in 0..3 * PART {
                ahead.add(&[2]);
                let len = ahead.bytes.len();
                assert!(ahead.bytes.capacity() <= len + STEP.max(len / 8), "{} for {len}", ahead.bytes.capacity());
            }
        }
    }
}
