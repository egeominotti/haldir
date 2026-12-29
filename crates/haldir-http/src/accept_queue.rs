//! The queue of the kernel for connections that nobody has taken in yet.

use std::net::TcpListener as StdTcpListener;
use std::time::Duration;

use socket2::SockRef;
use tokio::net::TcpListener;
use tokio::time::Instant;

use crate::state::HttpError;

/// For a crowd that comes in the same moment. Whoever finds the queue full tries again after a second, and with the 128
/// of the standard library that was every fourth of a thousand visitors.
const LONG: i32 = 4096;
/// When all seats are taken. This queue has no order, so in a long one visitors wait for seconds behind attackers.
const SHORT: i32 = 128;
/// An attack takes a breath now and then.
const STAYS_SHORT: Duration = Duration::from_secs(5);

pub(crate) fn bind_std_listener(addr: &str) -> Result<StdTcpListener, HttpError> {
    let listener = StdTcpListener::bind(addr).map_err(|source| HttpError::Bind { addr: addr.to_owned(), source })?;
    // The kernel takes its own limit if that is lower.
    SockRef::from(&listener).listen(LONG)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// How long the queue of a listener from [`bind_std_listener`] is.
#[derive(Default)]
pub(crate) struct AcceptQueue { short_until: Option<Instant> }

impl AcceptQueue {
    /// To be told before each look at the listener whether somebody waits for a seat and there is none.
    pub(crate) fn follow(&mut self, listener: &TcpListener, full: bool) {
        let length = match self.short_until {
            None if full => SHORT,
            Some(until) if !full && Instant::now() >= until => LONG,
            _ => {
                if full { self.short_until = Some(Instant::now() + STAYS_SHORT); }
                return;
            }
        };
        // Who is in the queue stays there. If this fails the queue is as long as before, and nobody is lost.
        let _ = SockRef::from(listener).listen(length);
        self.short_until = full.then(|| Instant::now() + STAYS_SHORT);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use tokio::net::TcpStream;
    use tokio::task::JoinSet;
    use tokio::time::timeout;

    use super::*;

    /// How many of 600 get into the queue at once.
    async fn get_in(listener: &TcpListener) -> usize {
        let addr = listener.local_addr().expect("addr");
        let mut all = JoinSet::new();
        for _ in 0..600 {
            all.spawn(async move { timeout(Duration::from_millis(500), TcpStream::connect(addr)).await.ok()?.ok() });
        }
        let inside = all.join_all().await.into_iter().flatten().count();
        while timeout(Duration::from_millis(20), listener.accept()).await.is_ok() {}
        inside
    }

    #[tokio::test]
    async fn the_queue_is_short_only_while_there_are_no_seats() {
        let allowed = std::fs::read_to_string("/proc/sys/net/core/somaxconn").expect("limit of the machine");
        assert!(allowed.trim().parse::<i32>().expect("number") >= 600, "this test needs net.core.somaxconn of 600");
        let listener = TcpListener::from_std(bind_std_listener("127.0.0.1:0").expect("bind")).expect("listener");
        let mut queue = AcceptQueue::default();
        queue.follow(&listener, false);
        assert_eq!(get_in(&listener).await, 600);
        queue.follow(&listener, true);
        assert!(get_in(&listener).await < 200, "they would wait behind attackers");
        queue.follow(&listener, false);
        assert!(get_in(&listener).await < 200, "there was no seat a moment ago");
        queue.short_until = Some(Instant::now());
        queue.follow(&listener, false);
        assert_eq!(get_in(&listener).await, 600, "the attack is over");
    }
}
