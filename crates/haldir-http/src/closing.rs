//! The end of a connection over TCP. What is still on its way then stays in the memory of this service, so somebody has
//! to wait until the other end has it, and has closed too. A plain close would leave it to the system, where it counts
//! for nobody, and sending on would not end either.

use std::io;
use std::os::fd::AsFd as _;
use std::time::Duration;

use tokio::io::{AsyncWriteExt as _, Interest};
use tokio::net::TcpStream;

use crate::buffers::receive_little;
use crate::on_its_way::{ends_after, fits, is_taken, size_of};
use crate::sending::{FREE, LARGEST_SET, SendRoom};

/// So long the other end has to close too when it has everything. A phone may be without a line for a moment.
const TIME_TO_CLOSE: Duration = Duration::from_secs(10);
/// So long after its end, what was sent last on a connection that nobody counts any more may be under way.
const LAST_WORDS: Duration = Duration::from_secs(2);
/// A line that takes less in a second is as good as none.
const LEAST_PER_SECOND: usize = 8 * 1024;
/// How often it is looked whether somebody who said its end first has everything.
const LOOK: Duration = Duration::from_millis(50);

/// The system is done with the connection: each end has everything and has closed it, or one has reset it.
pub(crate) fn is_over(stream: &TcpStream) -> bool { stream.peer_addr().is_err() }

/// The same connection once more, for who goes on with it alone.
pub(crate) fn again(stream: &TcpStream) -> io::Result<TcpStream> { TcpStream::from_std(stream.as_fd().try_clone_to_owned()?.into()) }

/// Nothing more is written. Completes when the other end has everything and has closed too, or has had enough time:
/// `timeout` in which nothing moves.
pub(crate) async fn close(mut stream: TcpStream, timeout: Duration) -> io::Result<()> {
    let size = size_of(&stream);
    let taken = is_taken(&stream, size.min(LARGEST_SET));
    if !taken && cfg!(target_os = "linux") {
        ends_after(&stream, Some(timeout));
        // A line can get slow at the end, with megabytes on their way.
        let seconds = u64::try_from(size / LEAST_PER_SECOND).unwrap_or(u64::MAX);
        let _ = tokio::time::timeout(timeout + Duration::from_secs(seconds), until_little_is_left(&stream)).await;
    }
    stream.shutdown().await?;
    receive_little(&stream);
    let time = if taken { timeout.min(TIME_TO_CLOSE) } else { timeout };
    let _ = tokio::time::timeout(time, until_over(&stream)).await;
    Ok(())
}

/// Once its end is announced, nobody knows how much is on its way.
async fn until_little_is_left(stream: &TcpStream) {
    while stream.writable().await.is_ok() {
        let look = || if fits(stream, LARGEST_SET) { Ok(()) } else { Err(io::ErrorKind::WouldBlock.into()) };
        if !stream.try_io(Interest::WRITABLE, look).is_err_and(|err| err.kind() == io::ErrorKind::WouldBlock) { return; }
    }
}

/// Throws away what still comes.
async fn until_over(stream: &TcpStream) {
    while stream.readable().await.is_ok() {
        match stream.try_read(&mut [0u8; 16 * 1024]) {
            Ok(bytes) if bytes > 0 => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            _ => break,
        }
    }
    // The other end may have said that it has no more to send, and still be reading.
    while !is_over(stream) { tokio::time::sleep(LOOK).await; }
}

/// Leaves the other end of a connection that nobody counts any more a moment to take what it was sent. Says whether it
/// does: not if much is on its way, or if many others have such a moment. Unless the last answer is `whole`, a reset
/// follows and no end: without a length it would pass for a whole one.
pub(crate) fn say_last_words(stream: &TcpStream, room: &SendRoom, whole: bool) -> bool {
    if cfg!(target_os = "linux") && !fits(stream, FREE) { return false; }
    let (Ok(runtime), Some(one)) = (tokio::runtime::Handle::try_current(), room.last_words()) else { return false };
    let Ok(mut stream) = again(stream) else { return false };
    receive_little(&stream);
    runtime.spawn(async move {
        let _one = one;
        let said = async {
            if whole {
                let _ = stream.shutdown().await;
                until_over(&stream).await;
            } else {
                while !is_taken(&stream, FREE) { tokio::time::sleep(LOOK).await; }
            }
        };
        let _ = tokio::time::timeout(LAST_WORDS, said).await;
        let _ = stream.set_zero_linger();
    });
    true
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;
    use tokio::net::TcpListener;

    use super::*;

    async fn connection() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let client = TcpStream::connect(listener.local_addr().expect("address")).await.expect("connect");
        (client, listener.accept().await.expect("accept").0)
    }

    /// Some clients say at once that they have no more to send. They got the beginning of the answer and then a reset.
    #[tokio::test]
    async fn who_said_its_end_first_still_gets_the_whole_answer() {
        const ANSWER: usize = 1024 * 1024;
        let (mut client, mut server) = connection().await;
        client.shutdown().await.expect("shutdown");
        let answer = async {
            server.write_all(&vec![b'x'; ANSWER]).await.expect("answer");
            close(server, Duration::from_secs(20)).await.expect("close");
        };
        let read = async {
            let (mut got, mut part) = (0, vec![0u8; ANSWER / 16]);
            loop {
                tokio::time::sleep(LOOK).await;
                match client.read(&mut part).await.expect("no reset") { 0 => return got, bytes => got += bytes }
            }
        };
        assert_eq!(tokio::join!(answer, read).1, ANSWER);
    }

    #[tokio::test]
    async fn an_answer_that_was_cut_does_not_end_like_a_whole_one() {
        for whole in [true, false] {
            let ((mut client, mut server), room) = (connection().await, SendRoom::within(None));
            server.write_all(&[b'x'; 30_000]).await.expect("answer");
            assert!(say_last_words(&server, &room, whole));
            drop(server);
            let mut got = Vec::new();
            let end = client.read_to_end(&mut got).await;
            assert_eq!((got.len(), end.is_ok()), (30_000, whole));
        }
    }

    #[tokio::test]
    async fn only_so_many_have_a_moment_for_last_words() {
        let (room, mut all) = (SendRoom::within(None), Vec::new());
        while all.len() < 100 {
            let (client, server) = connection().await;
            if !say_last_words(&server, &room, true) { break; }
            all.push(client);
        }
        assert_eq!(all.len(), 32);
    }
}
