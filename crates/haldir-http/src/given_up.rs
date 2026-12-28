//! Requests that their clients give up while the app works on them.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::time::{Instant, sleep_until, timeout};

use crate::ending::Ending;
use crate::slots::Slot;

/// For so long the app may go on with one. It does not notice that nobody waits any more, or only when it wants to answer.
const GOES_ON: Duration = Duration::from_secs(5);
/// So long the app has something to do with one at least that ends without an answer, because half an upload is missing.
const AT_LEAST: Duration = Duration::from_secs(1);

/// `sent`, a request on its way to the app, until that has answered. If the client gives up before, the request goes on for
/// a while, and its slot is not free. It once was at once, and a single address brought the app thousands of requests: each
/// was given up after some milliseconds, the app worked on all of them, and visitors waited behind them.
pub(crate) struct AtTheApp<'a, F, R, E, L>
where F: Future<Output = Result<Result<R, E>, L>> + Send + 'static, R: Send + 'static, E: Send + 'static, L: Send + 'static {
    sent: Option<Pin<Box<F>>>,
    slot: &'a mut Option<Slot>,
    /// Set if the slot is needed for somebody else.
    ending: Ending,
}

impl<'a, F, R, E, L> AtTheApp<'a, F, R, E, L>
where F: Future<Output = Result<Result<R, E>, L>> + Send + 'static, R: Send + 'static, E: Send + 'static, L: Send + 'static {
    pub(crate) fn new(sent: F, slot: &'a mut Option<Slot>, ending: Ending) -> Self { Self { sent: Some(Box::pin(sent)), slot, ending } }
}

impl<F, R, E, L> Future for AtTheApp<'_, F, R, E, L>
where F: Future<Output = Result<Result<R, E>, L>> + Send + 'static, R: Send + 'static, E: Send + 'static, L: Send + 'static {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(sent) = self.sent.as_mut() else { return Poll::Pending };
        let answered = ready!(sent.as_mut().poll(cx));
        self.sent = None;
        Poll::Ready(answered)
    }
}

impl<F, R, E, L> Drop for AtTheApp<'_, F, R, E, L>
where F: Future<Output = Result<Result<R, E>, L>> + Send + 'static, R: Send + 'static, E: Send + 'static, L: Send + 'static {
    fn drop(&mut self) {
        let Some(sent) = self.sent.take() else { return };
        if self.ending.is_set() { return; }
        if let (Some(slot), Ok(runtime)) = (self.slot.take(), tokio::runtime::Handle::try_current()) {
            metrics::counter!("haldir_inline_given_up_total").increment(1);
            let least = Instant::now() + AT_LEAST;
            runtime.spawn(async move {
                let answered = matches!(timeout(GOES_ON, sent).await, Ok(Ok(Ok(_))));
                if !answered { sleep_until(least).await; }
                drop(slot);
            });
        }
    }
}
