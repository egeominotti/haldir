//! Requests that their clients give up while the app works on them.

use std::cmp::Reverse;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::time::{Instant, sleep_until, timeout};

use crate::ending::Ending;
use crate::places::{Places, Table};
use crate::slots::{Slot, Slots};

/// For so long the app may go on with one. It does not notice that nobody waits any more, or only when it wants to answer.
const GOES_ON: Duration = Duration::from_secs(5);
/// So long the app has something to do with one at least that ends without an answer, because half an upload is missing.
/// After that time its client may have the slot again for something else.
const AT_LEAST: Duration = Duration::from_secs(1);

/// The slot of such a request.
pub(crate) struct GivenUp { pub(crate) id: u64, client: IpAddr, since: Instant, pub(crate) needed: Ending }

impl GivenUp {
    pub(crate) fn new(id: u64, client: IpAddr) -> Self { Self { id, client, since: Instant::now(), needed: Ending::default() } }
}

impl Slots {
    /// The slot comes back by itself. Says whether nobody has taken it before.
    pub(crate) fn forget(&mut self, id: u64) -> bool {
        self.given_up.iter().position(|gone| gone.id == id).map(|n| self.given_up.swap_remove(n)).is_some()
    }
}

/// Who gets a slot that was taken back.
enum Whose { Next, Client }

impl Places {
    /// `client`, who may have `share` slots, waits for one. If there is none, one comes back whose client has given up. Without
    /// that, visitors of a small site who went from page to page kept the slots of the last one, and lost parts of the next.
    pub(crate) fn take_back(&self, client: IpAddr, share: usize) {
        let next = {
            let mut table = self.lock();
            match table.take_back(client, share) {
                None => return,
                Some(Whose::Next) => table.next_in_line(),
                Some(Whose::Client) => table.first_of_client(client),
            }
        };
        if let Some((client, next)) = next { let _ = next.slot.send(Slot::new(self.clone(), client)); }
    }
}

impl Table {
    /// Those of whoever has most come first. Whoever has about as many has to wait for [`AT_LEAST`], and so has the client for
    /// one of its own. Else a few addresses that take turns could bring the app any number of requests. For the same reason one that
    /// comes back sooner is only for `client`: whoever was next was often another of these addresses, which had more already.
    fn take_back(&mut self, client: IpAddr, share: usize) -> Option<Whose> {
        let has = self.slots.of(&client);
        let own = has >= share;
        if !own && !self.slots.none_free() { return None; }
        let slots = &self.slots;
        let may = |gone: &GivenUp| {
            if own && gone.client != client { return false; }
            gone.since.elapsed() >= AT_LEAST || slots.of(&gone.client) > has + 1
        };
        let all = slots.given_up.iter().filter(|gone| may(gone));
        let id = all.max_by_key(|gone| (slots.of(&gone.client), Reverse(gone.since))).map(|gone| gone.id)?;
        let gone = self.slots.given_up.iter().position(|gone| gone.id == id).map(|n| self.slots.given_up.swap_remove(n))?;
        gone.needed.end();
        self.slots.give_back(gone.client);
        self.visits.has_got(gone.client);
        Some(if gone.since.elapsed() >= AT_LEAST { Whose::Next } else { Whose::Client })
    }
}

/// `sent`, a request on its way to the app, until that has answered. If the client gives up before, the request goes on for
/// a while, and its slot is free only for somebody else who needs it. It once was at once, and a single address brought the app
/// thousands of requests: each was given up after some milliseconds, the app worked on all of them, and visitors waited.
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
        if let (Some(mut slot), Ok(runtime)) = (self.slot.take(), tokio::runtime::Handle::try_current()) {
            metrics::counter!("haldir_inline_given_up_total").increment(1);
            let (least, needed) = (Instant::now() + AT_LEAST, slot.give_up());
            runtime.spawn(async move {
                let works = async {
                    let answered = matches!(timeout(GOES_ON, sent).await, Ok(Ok(Ok(_))));
                    if !answered { sleep_until(least).await; }
                };
                tokio::select! { () = works => {} () = needed.wait() => {} }
                drop(slot);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::Come;

    fn client(n: usize) -> IpAddr { IpAddr::from([203, 0, (n / 250) as u8, (n % 250) as u8]) }

    async fn slot(places: &Places, n: usize, share: usize) -> Option<Slot> {
        match places.queue_up(client(n), share, 1_000, 1).expect("room") {
            Come::Slot(slot) => Some(slot),
            Come::Waits(mut waiting) => timeout(Duration::from_millis(50), waiting.slot()).await.ok().flatten(),
        }
    }

    #[tokio::test]
    async fn who_has_less_gets_the_slot_at_once_and_its_own_client_later() {
        const SHARE: usize = 4;
        let places = Places::with_slots(SHARE);
        let mut all = Vec::new();
        for _ in 0..SHARE { all.push(slot(&places, 1, SHARE).await.expect("free")); }
        assert!(slot(&places, 2, SHARE).await.is_none(), "nobody has given up");
        let needed: Vec<_> = all.iter_mut().map(Slot::give_up).collect();
        assert!(slot(&places, 1, SHARE).await.is_none(), "it would bring the app more and more");
        let visitor = slot(&places, 2, SHARE).await;
        assert!(visitor.is_some() && needed[0].is_set() && !needed[1].is_set(), "the first one goes");
        tokio::time::sleep(AT_LEAST).await;
        assert!(slot(&places, 1, SHARE).await.is_some() && needed[1].is_set() && !needed[2].is_set());
        drop((all, visitor));
        assert_eq!((places.slots_in_use(), places.lock().slots.given_up.len()), (0, 0), "each came back once");
    }

    #[tokio::test]
    async fn who_takes_one_back_gets_it_and_not_another_who_waits_with_more() {
        const HALF: usize = 3;
        let places = Places::with_slots(2 * HALF);
        let (mut first, mut second) = (Vec::new(), Vec::new());
        for _ in 0..HALF { first.push(slot(&places, 1, 2 * HALF).await.expect("free")); second.push(slot(&places, 2, 2 * HALF).await.expect("free")); }
        let Some(Come::Waits(mut another)) = places.queue_up(client(2), 2 * HALF, 1_000, 1) else { panic!("none is free") };
        let _needed: Vec<_> = first.iter_mut().map(Slot::give_up).collect();
        let visitor = slot(&places, 9, 2 * HALF).await;
        assert!(visitor.is_some());
        assert!(timeout(Duration::from_millis(50), another.slot()).await.is_err(), "it has as many as those who gave up");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_slot_is_lost_or_there_twice_if_many_give_up() {
        const SLOTS: usize = 20;
        let places = Places::with_slots(SLOTS);
        let mut all = tokio::task::JoinSet::new();
        for n in 0..200 {
            let places = places.clone();
            all.spawn(async move {
                for turn in 0..30 {
                    let Some(mut slot) = slot(&places, n % 40, 5).await else { continue };
                    assert!(places.slots_in_use() <= SLOTS);
                    if (n + turn) % 3 > 0 {
                        let needed = slot.give_up();
                        let _ = timeout(Duration::from_micros(300 * (n % 7) as u64), needed.wait()).await;
                    }
                }
            });
        }
        while let Some(one) = timeout(Duration::from_secs(30), all.join_next()).await.expect("nobody waits for ever") { one.expect("client"); }
        let mut table = places.lock();
        assert!(table.slots.given_up.is_empty() && table.queues.is_empty());
        assert_eq!((0..40).map(|n| table.slots.of(&client(n))).sum::<usize>(), 0);
        drop(table.next_in_line());
        drop(table);
        assert_eq!(places.slots_in_use(), 0);
    }
}
