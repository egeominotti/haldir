//! How somebody hears that others need its place.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::Notify;

/// Tells a connection or a request that it must end now.
#[derive(Clone, Default)]
pub(crate) struct Ending(Arc<(AtomicBool, Notify)>);

impl Ending {
    pub(crate) fn end(&self) {
        self.0.0.store(true, Ordering::Release);
        self.0.1.notify_one();
    }

    pub(crate) fn is_set(&self) -> bool { self.0.0.load(Ordering::Acquire) }

    pub(crate) async fn wait(&self) {
        while !self.is_set() { self.0.1.notified().await; }
        // On HTTP/1 the request and its connection both wait, and one notice wakes only one of them.
        self.0.1.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn everybody_who_waits_for_the_end_hears_of_it() {
        let ending = Ending::default();
        let both = async { tokio::join!(ending.wait(), ending.wait()) };
        let ended = async { tokio::task::yield_now().await; ending.end(); std::future::pending::<()>().await };
        let heard = async { tokio::select! { _ = both => {} () = ended => {} } };
        assert!(tokio::time::timeout(std::time::Duration::from_secs(5), heard).await.is_ok(), "one of the two still waits");
    }
}
