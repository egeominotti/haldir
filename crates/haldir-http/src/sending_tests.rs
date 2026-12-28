//! Tests of [`super`], on Linux: elsewhere no limit counts what is on its way.

use super::*;
use crate::buffers::bound_unsent;
use crate::places::{Ending, Places, Taken};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const MIB: usize = 1024 * 1024;

struct Download { visitor: TcpStream, socket: TcpStream, window: SendWindow, seat: Taken }

impl Download {
    async fn new(room: &SendRoom) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let visitor = TcpStream::connect(listener.local_addr().expect("address")).await.expect("connect");
        let seat = Places::default().take(Some([203, 0, 113, 1].into()), Ending::default());
        Self { visitor, socket: listener.accept().await.expect("accept").0, window: SendWindow::new(room.clone(), seat.place()), seat }
    }

    /// Sends so much, and the visitor takes it as fast as it can.
    async fn fast(&mut self, bytes: usize) {
        let (part, mut taken) = (vec![b'x'; 64 * 1024], vec![0u8; MIB]);
        let (socket, window, visitor) = (&mut self.socket, &mut self.window, &mut self.visitor);
        let send = async { for _ in 0..bytes / part.len() { socket.write_all(&part).await.expect("send"); window.wrote(part.len(), socket); } };
        let take = async { let mut got = 0; while got < bytes { got += visitor.read(&mut taken).await.expect("take"); } };
        tokio::join!(send, take);
    }

    fn size(&self) -> usize { size_of(&self.socket) }
}

#[tokio::test]
async fn one_fast_visitor_gets_what_linux_gives_it() {
    let room = SendRoom::within(Some(512 << 20));
    let mut download = Download::new(&room).await;
    download.fast(64 * MIB).await;
    assert!(download.size() > MIB, "{}", download.size());
    assert!(room.lock().left < 1024);
    drop(download);
    assert_eq!(room.lock().left, 1024, "all is given back");
}

#[tokio::test]
async fn many_fast_visitors_share_the_room() {
    let room = SendRoom::of(32);
    let mut downloads = Vec::new();
    for _ in 0..40 {
        let mut download = Download::new(&room).await;
        download.fast(16 * MIB).await;
        downloads.push(download);
    }
    let all: usize = downloads.iter().map(Download::size).sum();
    assert!(all <= 40 * FREE + 32 * STEP, "{} KiB", all / 1024);
    drop(downloads);
    assert_eq!(room.lock().left, 32);
}

#[tokio::test]
async fn whoever_was_sent_nothing_for_a_while_gives_back_what_it_had() {
    let room = SendRoom::of(16);
    let (mut first, mut second) = (Download::new(&room).await, Download::new(&room).await);
    first.fast(16 * MIB).await;
    assert!(first.size() > FREE && room.lock().left < 16, "{} and {}", first.size(), room.lock().left);
    tokio::time::sleep(QUIET * 11 / 10).await;
    second.fast(16 * MIB).await;
    assert!(first.size() <= FREE && second.size() > FREE + 3 * STEP, "{} and {}", first.size(), second.size());
    first.fast(4 * MIB).await;
    assert!(first.size() > FREE, "and it gets something again");
    assert!(!first.seat.ending().is_set() && !second.seat.ending().is_set());
}

/// Linux also says that there is no room while 8 KiB wait for a client that does not read. Players that pause and
/// downloads on slow lines were cut after five seconds, although almost nothing was on its way.
#[tokio::test]
async fn whoever_pauses_gives_back_what_it_had_and_goes_on() {
    let room = SendRoom::of(16);
    let (mut paused, mut other) = (Download::new(&room).await, Download::new(&room).await);
    bound_unsent(&paused.socket);
    paused.fast(16 * MIB).await;
    while let Ok(Ok(sent)) = tokio::time::timeout(Duration::from_millis(200), paused.socket.write(&[b'x'; 64 * 1024])).await { paused.window.wrote(sent, &paused.socket); }
    let steps = |room: &SendRoom| room.lock().holders.values().map(|holder| holder.steps).max();
    assert!(steps(&room) > Some(0));
    tokio::time::sleep(QUIET * 11 / 10).await;
    let got = room.take(16);
    assert_eq!(got + room.lock().left, 16, "nobody else has any");
    room.give_back(got);
    other.fast(16 * MIB).await;
    assert!(!paused.seat.ending().is_set() && !paused.window.sent.ends.load(Ordering::Relaxed));
}

/// Nobody can say how much of it the client has taken. Megabytes were given back that were still on their way.
#[tokio::test]
async fn what_an_ended_connection_had_is_given_back_when_it_is_over() {
    let room = SendRoom::of(16);
    let mut ended = Download::new(&room).await;
    ended.fast(16 * MIB).await;
    let left = room.lock().left;
    assert!(left < 16);
    ended.window.ends();
    ended.socket.shutdown().await.expect("shutdown");
    tokio::time::sleep(QUIET * 11 / 10).await;
    let got = room.take(16);
    assert_eq!(room.lock().left, left - got);
    room.give_back(got);
    drop(ended);
    assert_eq!(room.lock().left, 16);
}
