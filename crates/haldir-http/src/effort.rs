//! Shares the processors among the clients by what their connections cost, not by what they look like. In a siege with every
//! kind of attack at once, two kinds out of 24 took nearly all of four processors, and each of their addresses fifty times as
//! much as a visitor. No rule knew them, and the next attack will be another one.
//!
//! All work for the connections of one network is timed. While others have to wait for a processor, a level falls: how much
//! of a processor each network may use. Whoever needs less does not notice. Whoever wants more has to wait for its turn, and
//! meanwhile its data waits in the system, which lets it send no more. Once nobody waits, the level rises again. Nobody is
//! banned for it. Only if there is no seat left either, whoever has to wait for long gives up its own, and gets no new one.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::net::IpAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep};

use crate::ending::Ending;

/// A network may use so much at once, whatever the level is. A page with ten pictures on a new connection takes about 4 ms.
const AT_ONCE: Duration = Duration::from_millis(50);
/// Of a processor, in nanoseconds per second. The level does not fall below: it is about one such page every second. With twice
/// as much, 400 greedy addresses still had all of four processors. With less than half, visitors over HTTP/3 passed for greedy.
const LEAST: u64 = 5_000_000;
/// For the packets of a QUIC connection its network pays this part only. Haldir does there what the system does for TCP, where
/// nobody pays for it. Paid in full, a visitor over HTTP/3 made half as many visits in a siege as without any turns.
const OF_PACKETS: u64 = 2;
/// So long may somebody wait until it is noticed that it can go on, and then for a processor. A page takes some dozens of such
/// steps. A timer alone is up to a millisecond late.
const LATE: Duration = Duration::from_millis(2);
const TICK: Duration = Duration::from_millis(50);
/// Nobody waits longer without another look at the level.
const LONGEST_WAIT: Duration = Duration::from_secs(1);
/// So long somebody may wait for its turn on a seat that others want.
pub(crate) const KEEPS_SEAT: Duration = Duration::from_millis(500);
/// What a connection has used is added to the account of its network in parts of this size.
const PART: Duration = Duration::from_micros(50);
/// So many networks are remembered after their last connection, at most.
const MANY: usize = 65_536;

const SECOND: u64 = 1_000_000_000;

fn nanos(time: Duration) -> u64 { u64::try_from(time.as_nanos()).unwrap_or(u64::MAX) }

/// What a network has used and not made up for yet. That shrinks by the level in each second.
#[derive(Debug, Clone, Copy)]
struct Debt { nanos: u64, at: Instant }

impl Debt {
    fn left(&self, level: u64, now: Instant) -> u64 {
        let made_up = u128::from(nanos(now.saturating_duration_since(self.at))) * u128::from(level) / u128::from(SECOND);
        self.nanos.saturating_sub(u64::try_from(made_up).unwrap_or(u64::MAX))
    }

    fn add(&mut self, used: u64, level: u64, now: Instant) {
        *self = Self { nanos: self.left(level, now).saturating_add(used), at: now };
    }

    /// Until it may go on.
    fn wait(&self, level: u64, now: Instant) -> Option<Duration> {
        let over = self.left(level, now).checked_sub(nanos(AT_ONCE)).filter(|over| *over > 0)?;
        let wait = u128::from(over) * u128::from(SECOND) / u128::from(level.max(1));
        Some(Duration::from_nanos(u64::try_from(wait).unwrap_or(u64::MAX)).clamp(Duration::from_millis(1), LONGEST_WAIT))
    }
}

/// The next level. `busy` says whether the connections use enough for it to matter: if another program has the processors,
/// nobody is helped when visitors wait too. It rises more slowly than it falls: with a tenth in each tick it went from 1.6 % of a
/// processor to 70 % within two seconds and back, and each time the flood came through.
fn next_level(level: u64, most: u64, late: Duration, busy: bool) -> u64 {
    // The later, the faster: whoever moves the level waits for a processor too.
    let steps = (late.as_millis() / LATE.as_millis()).clamp(1, 8);
    if late > LATE && busy { (0..steps).fold(level, |level, _| level / 5 * 4).max(LEAST) } else { level.saturating_add(level / 32).min(most) }
}

/// One network.
struct Network {
    debt: Mutex<Debt>,
    /// Its tasks go on one after the other. When they all looked again at the same time, that alone took a part of the processors.
    queue: tokio::sync::Mutex<()>,
    /// The period in which it last used something.
    seen: AtomicU64,
}

struct Shared {
    level: AtomicU64,
    /// All processors.
    most: u64,
    used: AtomicU64,
    watched: AtomicBool,
    period: AtomicU64,
    /// So many networks have used something in it.
    payers: AtomicUsize,
    networks: Mutex<HashMap<IpAddr, Arc<Network>>>,
}

impl Shared {
    fn new(most: u64) -> Self {
        Self { level: AtomicU64::new(most), most, used: AtomicU64::new(0), watched: AtomicBool::new(false), period: AtomicU64::new(1), payers: AtomicUsize::new(0), networks: Mutex::default() }
    }

    fn networks(&self) -> MutexGuard<'_, HashMap<IpAddr, Arc<Network>>> { self.networks.lock().unwrap_or_else(PoisonError::into_inner) }

    fn level(&self) -> u64 { self.level.load(Ordering::Relaxed) }

    /// Those that have no connection and owe nothing.
    fn forget(&self) {
        let (level, now, mut networks) = (self.level(), Instant::now(), self.networks());
        let crowded = networks.len() > MANY;
        networks.retain(|_, network| Arc::strong_count(network) > 1 || !crowded && network.debt().left(level, now) > 0);
    }
}

impl Network {
    fn debt(&self) -> MutexGuard<'_, Debt> { self.debt.lock().unwrap_or_else(PoisonError::into_inner) }
}

#[derive(Clone)]
pub(crate) struct Effort(Arc<Shared>);

impl Default for Effort {
    fn default() -> Self {
        let most = std::thread::available_parallelism().map_or(1, |cores| cores.get() as u64).saturating_mul(SECOND);
        Self(Arc::new(Shared::new(most)))
    }
}

impl Effort {
    pub(crate) fn account(&self, network: IpAddr) -> Account {
        if !self.0.watched.swap(true, Ordering::Relaxed) { tokio::spawn(watch(Arc::downgrade(&self.0))); }
        let new = || Arc::new(Network { debt: Mutex::new(Debt { nanos: 0, at: Instant::now() }), queue: tokio::sync::Mutex::default(), seen: AtomicU64::new(0) });
        let network = Arc::clone(self.0.networks().entry(network).or_insert_with(new));
        Account { shared: Arc::clone(&self.0), network }
    }

    /// Whether this one would have to wait for its turn for longer than it may keep a seat. An office behind one address is often
    /// a little over the level.
    pub(crate) fn owes(&self, network: IpAddr) -> bool {
        let level = self.0.level();
        level < self.0.most && self.0.networks().get(&network).is_some_and(|network| network.debt().wait(level, Instant::now()).is_some_and(|wait| wait > KEEPS_SEAT))
    }
}

/// Moves the level as long as there is somebody who uses it.
async fn watch(shared: Weak<Shared>) {
    let (mut ticks, mut late, mut before) = (0_u32, Duration::ZERO, 0);
    loop {
        let begun = Instant::now();
        sleep(TICK).await;
        // To the end of the queue.
        tokio::task::yield_now().await;
        let took = begun.elapsed();
        late = (late * 3 + took.saturating_sub(TICK)) / 4;
        let Some(shared) = shared.upgrade() else { return };
        // A quarter of all processors.
        let busy = u128::from(shared.used.swap(0, Ordering::Relaxed)) * 4 * u128::from(SECOND) > u128::from(shared.most) * took.as_nanos();
        // Somebody alone would wait for nobody. That can be a proxy which is not in `trusted_proxies`.
        let others = before.max(shared.payers.load(Ordering::Relaxed)) > 1;
        let level = next_level(shared.level(), shared.most, late, busy && others);
        shared.level.store(level, Ordering::Relaxed);
        ticks = ticks.wrapping_add(1);
        if ticks.is_multiple_of(20) {
            before = shared.payers.swap(0, Ordering::Relaxed);
            shared.period.fetch_add(1, Ordering::Relaxed);
            metrics::gauge!("haldir_http_processor_share_per_client").set(level as f64 / SECOND as f64);
            metrics::gauge!("haldir_http_processor_wait_seconds").set(late.as_secs_f64());
            shared.forget();
        }
    }
}

/// What a connection has that others may be waiting for.
#[derive(Clone)]
pub(crate) struct Seat { pub(crate) all: Arc<Semaphore>, pub(crate) ending: Ending }

impl Seat {
    /// Completes when it was kept for long enough and there is no other.
    async fn wanted(&self) {
        loop {
            sleep(KEEPS_SEAT).await;
            if self.all.available_permits() == 0 { return; }
        }
    }
}

/// That of one network.
#[derive(Clone)]
pub(crate) struct Account { shared: Arc<Shared>, network: Arc<Network> }

impl Account {
    fn pay(&self, used: u64) {
        self.shared.used.fetch_add(used, Ordering::Relaxed);
        let period = self.shared.period.load(Ordering::Relaxed);
        if self.network.seen.swap(period, Ordering::Relaxed) != period { self.shared.payers.fetch_add(1, Ordering::Relaxed); }
        self.network.debt().add(used, self.shared.level(), Instant::now());
    }

    fn wait(&self) -> Option<Duration> {
        let level = self.shared.level();
        if level >= self.shared.most { return None; }
        self.network.debt().wait(level, Instant::now())
    }

    async fn turn(self, seat: Option<Seat>) {
        let turn = async {
            let _first = self.network.queue.lock().await;
            while let Some(wait) = self.wait() { sleep(wait).await; }
        };
        let Some(seat) = seat else { return turn.await };
        tokio::select! { biased; () = turn => {}, () = seat.wanted() => seat.ending.end() }
    }
}

thread_local! {
    /// Who pays for what this thread does now.
    static PAYS: RefCell<Option<Account>> = const { RefCell::new(None) };
}

/// Who pays for the work that calls this, so that a task it starts can go on the same account.
pub(crate) fn who_pays() -> Option<Account> { PAYS.with_borrow(Clone::clone) }

/// Puts back what was there before.
struct Paying<'a> { account: &'a mut Option<Account>, before: Option<Account> }

impl<'a> Paying<'a> {
    fn new(account: &'a mut Option<Account>) -> Self { let before = PAYS.replace(account.take()); Self { account, before } }
}

impl Drop for Paying<'_> {
    fn drop(&mut self) { *self.account = PAYS.replace(self.before.take()); }
}

/// The account of one task.
struct Meter { account: Option<Account>, unpaid: u64, pause: Option<Pin<Box<dyn Future<Output = ()> + Send>>>, waits: bool, seat: Option<Seat>, part: u64 }

impl Meter {
    fn new(account: Option<Account>, waits: bool, seat: Option<Seat>, part: u64) -> Self { Self { account, unpaid: 0, pause: None, waits, seat, part } }

    fn poll<F: Future>(&mut self, work: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
        if self.account.is_none() { return work.poll(cx); }
        if self.waits && self.pause.is_none() && let Some(account) = &self.account && account.wait().is_some() {
            metrics::counter!("haldir_http_turns_put_off_total").increment(1);
            self.pause = Some(Box::pin(account.clone().turn(self.seat.clone())));
        }
        if let Some(pause) = &mut self.pause { ready!(pause.as_mut().poll(cx)); self.pause = None; }
        let begun = std::time::Instant::now();
        let paying = Paying::new(&mut self.account);
        let polled = work.poll(cx);
        drop(paying);
        self.unpaid = self.unpaid.saturating_add(nanos(begun.elapsed()));
        if self.unpaid >= nanos(PART) { self.settle(); }
        polled
    }

    fn settle(&mut self) {
        let used = std::mem::take(&mut self.unpaid);
        if used > 0 && let Some(account) = &self.account { account.pay(used / self.part); }
    }
}

impl Drop for Meter {
    fn drop(&mut self) { self.settle(); }
}

async fn metered<F: Future>(mut meter: Meter, work: F) -> F::Output {
    let mut work = pin!(work);
    poll_fn(|cx| meter.poll(work.as_mut(), cx)).await
}

/// Runs `work` when it is the turn of this network. Without an account it just runs, as for a proxy with many visitors.
pub(crate) fn in_turn<F: Future>(account: Option<Account>, work: F) -> impl Future<Output = F::Output> { metered(Meter::new(account, true, None, 1), work) }

/// The same for a connection.
pub(crate) fn in_turn_on<F: Future>(seat: Seat, account: Option<Account>, work: F) -> impl Future<Output = F::Output> { metered(Meter::new(account, true, Some(seat), 1), work) }

/// Only counts it. For what has to go on, such as a request that takes memory while it waits.
pub(crate) fn counted<F: Future>(account: Option<Account>, work: F) -> impl Future<Output = F::Output> { metered(Meter::new(account, false, None, 1), work) }

/// The same for the packets of a QUIC connection, see [`OF_PACKETS`].
pub(crate) fn packets_counted<F: Future>(account: Option<Account>, work: F) -> impl Future<Output = F::Output> { metered(Meter::new(account, false, None, OF_PACKETS), work) }

#[cfg(test)]
#[path = "effort_tests.rs"]
mod tests;
