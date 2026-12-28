//! The end of a connection.

use std::io;
use std::time::Duration;

use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long a client may take for the last bytes.
const TIME_TO_CLOSE: Duration = Duration::from_secs(10);
const LOOK_AGAIN: Duration = Duration::from_millis(50);
/// What the client still sends is thrown away. Linux gives whoever sends fast an ever larger window, up to 6 MB.
const RECEIVE: usize = 8 * 1024;

/// Ends a connection while it still counts towards the limits. Otherwise the system keeps what the client has
/// not taken for minutes: no limit knows of it, but Linux counts it towards the `MemoryMax` of the service.
pub(crate) async fn close(mut stream: TcpStream) {
    let mut rest = [0u8; 1024];
    let over = async {
        stream.shutdown().await?;
        let _ = SockRef::from(&stream).set_recv_buffer_size(RECEIVE);
        while stream.read(&mut rest).await? > 0 {}
        // The client is done too. The system knows no peer any more once it has taken everything.
        while stream.peer_addr().is_ok() {
            tokio::time::sleep(LOOK_AGAIN).await;
        }
        io::Result::Ok(())
    };
    if !matches!(tokio::time::timeout(TIME_TO_CLOSE, over).await, Ok(Ok(()))) {
        let _ = stream.set_zero_linger();
    }
}

// macOS lets the buffer grow again.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::fd::AsFd as _;

    use tokio::net::TcpListener;

    use super::*;

    /// Linux lets the buffer grow as long as somebody reads fast, up to 6 MB for each connection.
    #[tokio::test]
    async fn who_sends_on_after_the_end_gets_no_large_buffer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mut client = TcpStream::connect(listener.local_addr().expect("address")).await.expect("connect");
        let (stream, _) = listener.accept().await.expect("accept");
        let socket = stream.as_fd().try_clone_to_owned().expect("socket");
        let sender = tokio::spawn(async move { while client.write_all(&[b'x'; 64 * 1024]).await.is_ok() {} });
        assert!(tokio::time::timeout(Duration::from_millis(400), close(stream)).await.is_err(), "the client goes on");
        let buffer = SockRef::from(&socket).recv_buffer_size().expect("size");
        assert!(!sender.is_finished() && buffer <= 32 * 1024, "{buffer} bytes");
    }
}
