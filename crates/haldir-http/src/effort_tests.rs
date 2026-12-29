use std::hint::black_box;

use super::*;

const MOST: u64 = 4 * SECOND;

/// For tests of others, which cannot wait for a siege.
impl Effort {
    /// `network` has used so much, and the level is at its lowest.
    pub(crate) fn owe(&self, network: IpAddr, used: Duration) {
        self.account(network).network.debt().nanos = nanos(used);
        self.0.level.store(LEAST, Ordering::Relaxed);
    }

    pub(crate) fn payers(&self) -> Vec<IpAddr> { self.0.networks().keys().copied().collect() }
}

fn ip(last: u8) -> IpAddr { IpAddr::from([192, 0, 2, last]) }

/// Uses the processor for so long, in one go.
fn work(time: Duration) {
    let begun = std::time::Instant::now();
    while begun.elapsed() < time { black_box(0); }
}

#[test]
fn who_used_too_much_waits_until_it_is_made_up_for() {
    let now = Instant::now();
    let mut debt = Debt { nanos: 0, at: now };
    debt.add(nanos(AT_ONCE), LEAST, now);
    assert_eq!(debt.wait(LEAST, now), None, "so much is free");
    debt.add(LEAST / 2, LEAST, now);
    assert_eq!(debt.wait(LEAST, now), Some(Duration::from_millis(500)));
    assert_eq!(debt.wait(10 * LEAST, now), Some(Duration::from_millis(50)));
    assert_eq!(debt.wait(LEAST, now + Duration::from_millis(500)), None);
    debt.add(MOST, LEAST, now);
    assert_eq!(debt.wait(LEAST, now), Some(LONGEST_WAIT));
    assert_eq!(debt.left(MOST, now + Duration::from_secs(9)), 0);
}

#[test]
fn the_level_falls_while_others_wait_and_rises_again() {
    let mut level = MOST;
    for _ in 0..5 { level = next_level(level, MOST, LATE * 20, true); }
    assert_eq!(level, LEAST, "at once if everybody waits for long");
    level = MOST;
    for _ in 0..40 { level = next_level(level, MOST, LATE * 3 / 2, true); }
    assert_eq!(level, LEAST, "within two seconds");
    for _ in 0..260 { level = next_level(level, MOST, LATE, true); }
    assert_eq!(level, MOST, "within thirteen seconds");
    assert_eq!(next_level(level, MOST, LATE * 9, false), MOST, "another program has the processors");
}

#[tokio::test]
async fn a_task_that_somebody_starts_goes_on_the_same_account() {
    let effort = Effort::default();
    assert!(who_pays().is_none());
    effort.0.level.store(LEAST, Ordering::Relaxed);
    let account = effort.account(ip(1));
    counted(Some(account.clone()), async {
        assert!(who_pays().is_some_and(|pays| Arc::ptr_eq(&pays.network, &account.network)));
        tokio::spawn(counted(who_pays(), async { work(Duration::from_millis(60)); })).await.expect("task");
    }).await;
    assert!(who_pays().is_none());
    assert!(account.network.debt().nanos >= 55_000_000);
}

/// In a siege over the network, visitors over HTTP/3 completed 177 visits in 50 s, and 541 when nobody timed them.
#[test]
fn a_visitor_over_http3_has_enough_at_the_lowest_level() {
    let (visit, begun) = (Duration::from_millis(10), Instant::now());
    let mut debt = Debt { nanos: 0, at: begun };
    for second in 0..120 {
        let now = begun + Duration::from_secs(second);
        assert_eq!(debt.wait(LEAST, now), None, "after {second} s");
        debt.add(nanos(visit) / OF_PACKETS, LEAST, now);
    }
}

/// Else a flood of them would cost its address nothing.
#[tokio::test]
async fn the_packets_of_quic_count_too_but_not_in_full() {
    let effort = Effort::default();
    effort.0.level.store(LEAST, Ordering::Relaxed);
    packets_counted(Some(effort.account(ip(1))), async { work(Duration::from_millis(400)) }).await;
    let used = effort.account(ip(1)).network.debt().nanos;
    assert!((nanos(Duration::from_millis(190))..nanos(Duration::from_millis(390))).contains(&used), "{used}");
}

#[tokio::test]
async fn a_debt_outlives_the_connection() {
    let effort = Effort::default();
    in_turn(Some(effort.account(ip(1))), async { work(Duration::from_millis(80)) }).await;
    drop(effort.account(ip(2)));
    effort.0.level.store(LEAST, Ordering::Relaxed);
    effort.0.forget();
    assert_eq!(effort.0.networks().keys().copied().collect::<Vec<_>>(), [ip(1)]);
    assert!(effort.account(ip(1)).wait().is_some());
}

#[tokio::test]
async fn who_waits_for_its_turn_keeps_no_seat_that_others_want() {
    let effort = Effort::default();
    let (some, none) = (Arc::new(Semaphore::new(1)), Arc::new(Semaphore::new(0)));
    effort.account(ip(1)).network.debt().nanos = SECOND;
    effort.0.level.store(LEAST, Ordering::Relaxed);
    assert_eq!((effort.owes(ip(1)), effort.owes(ip(2))), (true, false));
    effort.account(ip(3)).network.debt().nanos = nanos(AT_ONCE) + LEAST / 4;
    assert!(effort.account(ip(3)).wait().is_some() && !effort.owes(ip(3)), "it is only a little over");
    let goes = async |last, all: &Arc<Semaphore>| {
        effort.0.level.store(LEAST, Ordering::Relaxed);
        effort.account(ip(1)).network.debt().add(SECOND, LEAST, Instant::now());
        let ending = Ending::default();
        let served = in_turn_on(Seat { all: Arc::clone(all), ending: ending.clone() }, Some(effort.account(ip(last))), std::future::pending::<()>());
        tokio::select! { () = served => false, () = ending.wait() => true, () = sleep(KEEPS_SEAT * 3 / 2) => false }
    };
    assert!(goes(1, &none).await);
    assert!(!goes(1, &some).await, "nobody wants it");
    assert!(!goes(2, &none).await, "it owes nothing");
}

/// It may be a proxy that nobody named in `trusted_proxies`. With another program on the same processors, one address had a
/// quarter of the requests that it had without turns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_is_alone_waits_for_nobody() {
    let most = 2 * SECOND;
    let effort = Effort(Arc::new(Shared::new(most)));
    let flood = |last| (0..100).map(|_| tokio::spawn(in_turn(Some(effort.account(ip(last))), async { loop { work(Duration::from_millis(1)); tokio::task::yield_now().await; } }))).collect::<Vec<_>>();
    let one = flood(1);
    sleep(Duration::from_secs(2)).await;
    assert_eq!(effort.0.level(), most);
    let two = flood(2);
    sleep(Duration::from_secs(2)).await;
    assert!(effort.0.level() < most, "now each is in the way of the other");
    for task in one.into_iter().chain(two) { task.abort(); }
}

/// Twenty addresses want all there is, on two processors. A visitor needs a millisecond, thirty times one after the other,
/// as for a page.
async fn a_page_beside_a_flood(effort: Option<Effort>) -> Duration {
    let account = |last| effort.as_ref().map(|effort| effort.account(ip(last)));
    let flood: Vec<_> = (0..20).flat_map(|last| (0..10).map(move |_| last)).map(|last| {
        tokio::spawn(in_turn(account(last), async { loop { work(Duration::from_millis(1)); tokio::task::yield_now().await; } }))
    }).collect();
    sleep(Duration::from_secs(3)).await;
    let begun = Instant::now();
    tokio::spawn(in_turn(account(99), async { for _ in 0..30 { work(Duration::from_millis(1)); sleep(Duration::from_millis(1)).await; } })).await.expect("visitor");
    let took = begun.elapsed();
    for task in flood { task.abort(); }
    took
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_visitor_does_not_wait_behind_those_who_want_everything() {
    let effort = Effort(Arc::new(Shared::new(2 * SECOND)));
    let (alone, shared) = (a_page_beside_a_flood(None).await, a_page_beside_a_flood(Some(effort)).await);
    assert!(shared * 4 < alone, "{shared:?} with turns, {alone:?} without");
}
