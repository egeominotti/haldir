//! Data on its way to the clients. It stays in the memory of this service until the other end has confirmed it, and
//! Linux lets a fast connection have up to 4 MiB of it. Whoever read fast and then said nothing more kept all that.

use std::collections::HashMap;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::buffers::for_requests;
use crate::line::now_ms;
use crate::on_its_way::{ends_after, fits, set_size, size_of};
use crate::places::{Place, since};

/// Every connection may have so much. Linux starts with a little less.
pub(crate) const FREE: usize = 96 * 1024;
/// What goes beyond comes in such steps from a room for all.
pub(crate) const STEP: usize = 64 * 1024;
/// The size of that room if the memory of the service has no limit.
const WITHOUT_LIMIT: u64 = 128 * 1024 * 1024;
/// So many steps a connection may have whose size Haldir has set: Linux allows no more than `net.core.wmem_max`.
const STEPS_IF_SET: usize = 4;
pub(crate) const LARGEST_SET: usize = FREE + STEPS_IF_SET * STEP;
/// So many connections that nobody counts any more may have the end of an answer on its way.
const LAST_WORDS: usize = 32;
/// A connection is looked at again after so much. With one that wants more than it got, that is tried less often.
const LOOK: usize = 16 * 1024;
const TRY_AGAIN: usize = 256 * 1024;
/// Whoever was sent nothing for so long gives back what its client has taken.
pub(crate) const QUIET: Duration = Duration::from_secs(1);
/// They are looked for at most so often, as there may be a thousand.
const LOOK_AGAIN: Duration = Duration::from_millis(20);
/// A client that has confirmed nothing for so long is gone. The system knows: it sends again after 0.2 s, 0.4 s and so
/// on, so that this is enough for a phone that had no line for ten seconds.
const GONE: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub(crate) struct SendRoom { room: Arc<Mutex<Room>>, last_words: Arc<Semaphore> }

struct Room { left: usize, next: u64, holders: HashMap<u64, Holder>, looked: u64 }

/// A connection over TCP that needed more than [`FREE`].
struct Holder {
    steps: usize,
    /// Haldir has set its size, and Linux no longer changes it.
    is_set: bool,
    socket: OwnedFd,
    seat: Arc<Place>,
    sent: Arc<Sent>,
}

#[derive(Default)]
struct Sent {
    /// When the system last took something.
    last: AtomicU64,
    /// That was all, and how much of it the client has taken is not known any more.
    all: AtomicBool,
    /// The system has been told to end the connection after [`GONE`].
    ends: AtomicBool,
}

impl SendRoom {
    /// A quarter of what the requests may use.
    pub(crate) fn within(memory_limit: Option<u64>) -> Self {
        let bytes = memory_limit.map_or(WITHOUT_LIMIT, |limit| (for_requests(limit) / 4).min(WITHOUT_LIMIT));
        Self::of(usize::try_from(bytes).unwrap_or(usize::MAX) / STEP)
    }

    fn of(steps: usize) -> Self {
        let room = Room { left: steps, next: 0, holders: HashMap::new(), looked: 0 };
        Self { room: Arc::new(Mutex::new(room)), last_words: Arc::new(Semaphore::new(LAST_WORDS)) }
    }

    fn lock(&self) -> MutexGuard<'_, Room> { self.room.lock().unwrap_or_else(PoisonError::into_inner) }

    /// For an HTTP/3 connection, which gives it back itself.
    pub(crate) fn take(&self, steps: usize) -> usize { self.lock().take(steps, None) }

    pub(crate) fn give_back(&self, steps: usize) { self.lock().left += steps; }

    /// For the end of an answer on a connection that nobody counts any more. It takes nothing from the room of others.
    pub(crate) fn last_words(&self) -> Option<OwnedSemaphorePermit> { Arc::clone(&self.last_words).try_acquire_owned().ok() }
}

fn steps_for(size: usize) -> usize { size.saturating_sub(FREE).div_ceil(STEP) }

impl Room {
    /// At most half of what is left, so that there is something for the next one too.
    fn take(&mut self, wanted: usize, asks: Option<u64>) -> usize {
        if wanted > self.left / 2 { self.make_way(asks); }
        let steps = wanted.min(self.left.div_ceil(2));
        self.left -= steps;
        steps
    }

    /// Looks for those who no longer need what they have.
    fn make_way(&mut self, asks: Option<u64>) {
        let now = now_ms();
        if since(self.looked, now) < LOOK_AGAIN { return; }
        self.looked = now;
        for (id, holder) in &mut self.holders {
            let quiet = since(holder.sent.last.load(Ordering::Relaxed), now);
            if holder.steps == 0 || quiet < QUIET || Some(*id) == asks || holder.sent.all.load(Ordering::Relaxed) { continue; }
            holder.is_set = true;
            // Somebody who pauses has confirmed all that was on its way, and only the last KiB wait.
            let needs = if fits(&holder.socket, FREE + STEP) { 0 } else if fits(&holder.socket, LARGEST_SET) { STEPS_IF_SET } else { holder.steps };
            self.left += holder.steps.saturating_sub(needs);
            holder.steps = holder.steps.min(needs);
            set_size(&holder.socket, FREE + holder.steps * STEP);
            // A front proxy would lose the requests of others.
            if holder.steps > 0 && holder.seat.client().is_some() {
                ends_after(&holder.socket, Some(GONE));
                holder.sent.ends.store(true, Ordering::Relaxed);
            }
        }
    }
}

/// Follows how much one connection over TCP may have on its way.
pub(crate) struct SendWindow {
    room: SendRoom,
    seat: Arc<Place>,
    sent: Arc<Sent>,
    holder: Option<u64>,
    size: usize,
    wants_more: bool,
    unseen: usize,
}

impl SendWindow {
    pub(crate) fn new(room: SendRoom, seat: Arc<Place>) -> Self {
        Self { room, seat, sent: Arc::default(), holder: None, size: 0, wants_more: false, unseen: 0 }
    }

    pub(crate) fn room(&self) -> &SendRoom { &self.room }

    pub(crate) fn seat(&self) -> &Place { &self.seat }

    /// Since when nothing was sent, if anything was.
    pub(crate) fn quiet(&self) -> Option<Duration> {
        Some(self.sent.last.load(Ordering::Relaxed)).filter(|last| *last > 0).map(|last| since(last, now_ms()))
    }

    /// Nothing more is sent. What this connection has is given back when it is over.
    pub(crate) fn ends(&self) { self.sent.all.store(true, Ordering::Relaxed); }

    /// The system took `bytes`, so less than the whole size is in use.
    pub(crate) fn wrote(&mut self, bytes: usize, socket: &TcpStream) {
        self.sent.last.store(now_ms(), Ordering::Relaxed);
        // It goes on. From now on the client may pause for longer than that.
        if self.sent.ends.load(Ordering::Relaxed) && self.sent.ends.swap(false, Ordering::Relaxed) { ends_after(socket, None); }
        self.unseen = self.unseen.saturating_add(bytes);
        // No other system counts this towards a limit of the service.
        if self.unseen < LOOK || !cfg!(target_os = "linux") { return; }
        let size = size_of(socket);
        let changed = size != self.size && (size > FREE || self.holder.is_some());
        if !changed && !(self.wants_more && self.unseen >= TRY_AGAIN) {
            if !self.wants_more { self.unseen = 0; }
            return;
        }
        self.unseen = 0;
        self.fit(size, socket);
        self.size = size_of(socket);
    }

    fn fit(&mut self, size: usize, socket: &TcpStream) {
        let mut room = self.room.lock();
        let id = match self.holder {
            Some(id) => id,
            None => {
                let Ok(socket) = socket.as_fd().try_clone_to_owned() else { return set_size(socket, FREE); };
                room.next += 1;
                let id = room.next;
                room.holders.insert(id, Holder { steps: 0, is_set: false, socket, seat: Arc::clone(&self.seat), sent: Arc::clone(&self.sent) });
                *self.holder.insert(id)
            }
        };
        let Some((had, was_set)) = room.holders.get(&id).map(|holder| (holder.steps, holder.is_set)) else { return };
        let mut steps = if was_set { had.min(steps_for(size)) } else { had };
        room.left += had - steps;
        let wanted = if was_set { STEPS_IF_SET } else { steps_for(size) }.saturating_sub(steps);
        let got = if wanted > 0 { room.take(wanted, Some(id)) } else { 0 };
        self.wants_more = got < wanted;
        let is_set = was_set || self.wants_more;
        if is_set && (got > 0 || !was_set) {
            set_size(socket, FREE + (steps + got) * STEP);
            // Linux may have allowed less.
            let used = got.min(steps_for(size_of(socket)).saturating_sub(steps));
            room.left += got - used;
            steps += used;
        } else {
            steps += got;
        }
        if let Some(holder) = room.holders.get_mut(&id) { (holder.steps, holder.is_set) = (steps, is_set); }
    }
}

impl Drop for SendWindow {
    fn drop(&mut self) {
        let Some(id) = self.holder else { return };
        let mut room = self.room.lock();
        if let Some(holder) = room.holders.remove(&id) { room.left += holder.steps; }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "sending_tests.rs"]
mod tests;
