use super::*;
use crate::places::Places;
use crate::sending::SendRoom;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket};

const TIMEOUT: Duration = Duration::from_millis(800);

async fn connection() -> (TcpStream, PrefixedIo) {
    let server = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let client = TcpSocket::new_v4().expect("socket");
    client.set_recv_buffer_size(32 * 1024).expect("small receive buffer");
    let client = client.connect(server.local_addr().expect("addr")).await.expect("connect");
    let (accepted, _) = server.accept().await.expect("accept");
    (client, PrefixedIo::new(Vec::new(), accepted, Some(TIMEOUT), FastUploads::new(), SendWindow::new(SendRoom::within(None), Places::default().take(None, Ending::default()).place())))
}

#[tokio::test]
async fn a_write_fails_only_once_the_peer_takes_nothing() {
    let (mut client, mut io) = connection().await;
    let writer = tokio::spawn(async move {
        loop {
            if let Err(err) = io.write_all(&[b'x'; 64 * 1024]).await { break err.kind(); }
        }
    });
    let (started, mut part) = (Instant::now(), vec![0u8; 16 * 1024]);
    // Half a megabyte per timeout. The kernel passes on what was read in steps of up to 256 KiB.
    while started.elapsed() < TIMEOUT * 4 {
        client.read_exact(&mut part).await.expect("a peer that goes on reading was cut");
        tokio::time::sleep(TIMEOUT / 32).await;
    }
    assert!(!writer.is_finished(), "gave up while the peer was reading");
    // Room that the peer made earlier must not count again and again.
    let given_up = tokio::time::timeout(TIMEOUT * 2, writer).await.expect("gives up").expect("join");
    assert_eq!(given_up, io::ErrorKind::TimedOut);
    let mut rest = Vec::new();
    let end = client.read_to_end(&mut rest).await;
    assert!(end.is_err(), "the connection must be reset, not closed");
}

#[tokio::test]
async fn a_connection_without_a_timeout_or_without_writes_is_left_alone() {
    let (_client, mut io) = connection().await;
    io.unread_timeout = None;
    let blocked = tokio::time::timeout(TIMEOUT * 2, io.write_all(&vec![b'x'; 64 * 1024 * 1024])).await;
    assert!(blocked.is_err(), "no timeout was asked for");

    let (_client, mut io) = connection().await;
    let quiet = tokio::time::timeout(TIMEOUT * 2, io.read_u8()).await;
    assert!(quiet.is_err(), "a quiet connection was ended");
}

/// Linux lets the buffer grow as long as somebody reads fast. 150 connections that were at their end had 340 MB.
/// macOS lets it grow again.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn who_sends_on_after_the_end_gets_no_large_buffer() {
    for by_drop in [false, true] {
        let (mut client, mut io) = connection().await;
        let socket = io.inner.as_fd().try_clone_to_owned().expect("socket");
        io.write_all(b"no").await.expect("last words");
        let sender = tokio::spawn(async move { while client.write_all(&[b'x'; 64 * 1024]).await.is_ok() {} });
        tokio::time::sleep(Duration::from_millis(50)).await;
        if by_drop { drop(io); tokio::time::sleep(TIMEOUT * 3 / 4).await; } else { assert!(tokio::time::timeout(TIMEOUT * 3 / 4, io.shutdown()).await.is_err(), "the other end goes on"); }
        let buffer = socket2::SockRef::from(&socket).recv_buffer_size().expect("size");
        assert!(!sender.is_finished() && buffer <= 128 * 1024, "{buffer} bytes, by drop: {by_drop}");
    }
}
