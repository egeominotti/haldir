//! The slots of `http.inline_proxy_permits`: how many of them one client may hold, and how a
//! response that nobody reads gives its slot back.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, Version};
use axum::response::Response;
use haldir_core::HaldirConfig;
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep};

use crate::bound_body::Watch;
use crate::context::client_net;
use crate::given_up::AtTheApp;
use crate::http_conn::OpenRequest;
use crate::http_guards::refuse;
use crate::line::Line;
use crate::memory_room::Ceiling;
use crate::places::{Ending, Place, Places, Taken};
use crate::queue::{Come, Rules};
use crate::quic_activity::QuicActivity;
use crate::request_upload::until_answered;
use crate::requests::Counted;
use crate::slots::Slot;
use crate::waiting_room::{FOR_EACH_SLOT, room_for};

/// One client may hold at most this fraction of the slots.
const CLIENT_SHARE_DIVISOR: usize = 4;
/// Once half of the slots are taken, a client that keeps Haldir waiting this long loses its slot. A phone
/// that changes its cell is back before.
const STANDSTILL: Duration = Duration::from_secs(10);
/// How long a request waits before that for a slot. On a busy site others are done every moment.
const PATIENCE: Duration = Duration::from_millis(100);
/// How long it waits in all: longer than `Rules::long`, so that whoever stands still all the time makes way before.
const LONGEST_PATIENCE: Duration = Duration::from_millis(2_500);

#[derive(Clone)]
pub(crate) struct InlineBulkhead {
    /// Requests that wait take memory too, so there is no more room for them when there are more slots for a while.
    waiting_for: usize,
    unread_timeout: Duration,
    places: Places,
}

impl InlineBulkhead {
    pub(crate) fn new(permits: Ceiling, waiting_for: usize, unread_timeout: Duration) -> Self {
        Self { waiting_for, unread_timeout, places: Places::with_ceiling(permits) }
    }

    fn client_share(&self) -> usize { (self.places.slots() / CLIENT_SHARE_DIVISOR).max(1) }

    pub(crate) fn unread_timeout(&self) -> Duration { self.unread_timeout }
    pub(crate) fn in_use(&self) -> usize { self.places.slots_in_use() }

    /// Takes a slot for a request of `client_ip`, or answers `503` if none comes free in time: one of the client's
    /// own if it holds its share, or else any. Allowlisted clients have no share, and do not make way; an IPv6 client is its
    /// prefix where bans are per prefix.
    pub(crate) fn acquire(
        &self, policy: &HaldirConfig, client_ip: IpAddr, req: &Request<Body>,
    ) -> impl Future<Output = Result<InlinePermit, Response>> + Send + use<> {
        let bulkhead = self.clone();
        let allowlisted = policy.is_allowlisted(client_ip);
        let client = client_net(policy, client_ip);
        let (line, size) = (Line::of(req, client_ip), room_for(req.uri(), req.headers(), req.extensions().get()));
        // HTTP/2 and HTTP/3 clients can leave one stream unread while their connection goes on. For
        // HTTP/1.1 and WebSocket it is the connection that stops: see `PrefixedIo`.
        let watched = matches!(req.version(), Version::HTTP_2 | Version::HTTP_3);
        let watch = watched.then(|| Watch {
            timeout: self.unread_timeout,
            quic: req.extensions().get::<quinn::Connection>().map(|conn| QuicActivity::new(conn, line.clone())),
        });
        let (open, ending) = (req.extensions().get::<OpenRequest>().cloned(), req.extensions().get::<Ending>().cloned().unwrap_or_default());
        async move {
            let share = if allowlisted { usize::MAX } else { bulkhead.client_share() };
            let count = |how: fn(Arc<Place>) -> Counted| open.as_ref().map(|open| how(open.seat()));
            let waits = count(Counted::waiting);
            let slot = bulkhead.take_slot(client, share, size).await.ok_or_else(shed)?;
            let at_work = count(Counted::at_work);
            drop(waits);
            let places = if allowlisted { Places::default() } else { bulkhead.places };
            let place = places.take_on(line, Some(client), ending);
            Ok(InlinePermit { slot: Some(slot), _at_work: at_work, open, _upload: None, linger: (!watched).then(Ending::default), place, watch })
        }
    }

    async fn take_slot(&self, client: IpAddr, share: usize, size: usize) -> Option<Slot> {
        let permits = self.places.slots();
        if self.in_use() >= permits / 2 { counted(self.places.reclaim_idle(STANDSTILL)); }
        let mut waiting = match self.places.queue_up(client, share, permits.min(self.waiting_for).saturating_mul(FOR_EACH_SLOT), size) {
            Some(Come::Slot(slot)) => return Some(slot),
            Some(Come::Waits(waiting)) => waiting,
            None => return self.count_share(client, share),
        };
        let deadline = Instant::now() + LONGEST_PATIENCE;
        while Instant::now() < deadline {
            tokio::select! { slot = waiting.slot() => return slot, () = sleep(PATIENCE) => {} }
            self.places.hand_out();
            self.places.take_back(client, share);
            for _ in 0..waiting.make_way(&Rules::with_crowd(self.client_share())) { counted(true); }
        }
        self.count_share(client, share)
    }

    /// Nothing for this request, and that is counted if its client has its share.
    fn count_share(&self, client: IpAddr, share: usize) -> Option<Slot> {
        if self.places.lock().slots.of(&client) >= share { metrics::counter!("haldir_inline_shed_per_ip_total").increment(1); }
        None
    }
}

fn counted(reclaimed: bool) -> bool {
    if reclaimed { metrics::counter!("haldir_inline_reclaimed_total").increment(1); }
    reclaimed
}

fn shed() -> Response {
    metrics::counter!("haldir_inline_shed_total").increment(1);
    refuse(StatusCode::SERVICE_UNAVAILABLE, "inline proxy busy")
}

/// Counts a response or tunnel ended because its client took nothing of it for too long.
pub(crate) fn count_unread_closed() { metrics::counter!("haldir_inline_unread_closed_total").increment(1); }

/// One slot of `http.inline_proxy_permits`.
pub(crate) struct InlinePermit {
    /// Before the slot, so that it does not count any more when that is handed on.
    pub(crate) place: Taken,
    /// None once the client has given up and the app still works on the request.
    slot: Option<Slot>,
    _at_work: Option<Counted>,
    /// Keeps the connection from counting as idle.
    pub(crate) open: Option<OpenRequest>,
    /// Ends the upload when it is dropped.
    _upload: Option<oneshot::Sender<()>>,
    /// Ends the wait for the rest of an HTTP/1 upload.
    linger: Option<Ending>,
    pub(crate) watch: Option<Watch>,
}

impl InlinePermit {
    /// `body` for as long as this permit is held.
    pub(crate) fn bind_upload(&mut self, body: Body) -> Body {
        let (body, answered) = until_answered(body, self.place.place(), self.linger.clone());
        self._upload = Some(answered);
        body
    }

    /// The app did not answer. A visitor who still sends then does not keep the connection.
    pub(crate) fn give_up(self) {
        if let Some(linger) = &self.linger { linger.end(); }
    }

    pub(crate) fn place(&self) -> &Taken { &self.place }

    /// The app has answered with something that is meant to stay open.
    pub(crate) fn stays_open(&mut self) {
        self.place.stay_open();
        if let Some(slot) = &mut self.slot { slot.stays_open(); }
    }

    /// Waits for the answer of the app to `sent`, or answers `503` if the slot is needed for somebody else.
    pub(crate) async fn at_the_app<R: Send + 'static, E: Send + 'static, L: Send + 'static>(
        &mut self, sent: impl Future<Output = Result<Result<R, E>, L>> + Send + 'static,
    ) -> Result<Result<Result<R, E>, L>, Response> {
        let ending = self.place.ending().clone();
        let answered = AtTheApp::new(sent, &mut self.slot, ending.clone());
        tokio::select! { done = answered => Ok(done), () = ending.wait() => Err(shed()) }
    }

    /// Runs `step` of the request, or answers `503` if the slot is needed for somebody else.
    pub(crate) async fn unless_reclaimed<T>(&self, step: impl Future<Output = T>) -> Result<T, Response> {
        tokio::select! { done = step => Ok(done), () = self.place.ending().wait() => Err(shed()) }
    }
}
