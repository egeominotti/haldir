//! The send window of an HTTP/3 connection. What is on its way there is in the memory of the service itself.

use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::buffers::{LARGE_WINDOW, LARGEST_WINDOW, LEAST_WINDOW};
use crate::room::{Room, Share};
use crate::sending::{QUIET, STEP, SendRoom};

/// What one connection may have at the start, and how many steps more.
const START: usize = 64 * 1024;
const STEPS: usize = 15;
/// How often it is looked whether something was sent.
const LOOK: Duration = Duration::from_millis(250);

/// It grows with what the line turns out to carry, so a client that takes nothing never gets more.
pub(crate) struct QuicSendWindow { quic: quinn::Connection, room: SendRoom, steps: Mutex<usize>, has_more: Notify }

impl QuicSendWindow {
    pub(crate) fn new(quic: quinn::Connection, room: SendRoom) -> Self {
        quic.set_send_window(START as u64);
        Self { quic, room, steps: Mutex::new(0), has_more: Notify::new() }
    }

    /// Called whenever something was sent.
    pub(crate) fn follow(&self) {
        // Twice what is on its way, so that there is always something left to send.
        let wanted = usize::try_from(2 * self.quic.stats().path.cwnd).unwrap_or(usize::MAX) / STEP;
        let mut steps = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        let more = wanted.min(STEPS).saturating_sub(*steps);
        if more == 0 { return; }
        let got = self.room.take(more);
        if got == 0 { return; }
        *steps += got;
        self.quic.set_send_window((START + *steps * STEP) as u64);
        self.has_more.notify_one();
    }

    /// Completes when nothing has been sent for a while and the client has everything, and what this connection had
    /// beyond the start is given back. Browsers keep a connection for minutes. Never completes if it has nothing.
    pub(crate) async fn unused(&self) {
        let look = || { let stats = self.quic.stats(); (stats.frame_tx.stream, stats.udp_rx.datagrams) };
        while *self.steps.lock().unwrap_or_else(PoisonError::into_inner) == 0 { self.has_more.notified().await; }
        let (mut last, mut last_sent, mut confirmed) = (look(), Instant::now(), false);
        loop {
            tokio::time::sleep(LOOK).await;
            let now = look();
            // What is lost is sent again, and if the client is gone, nothing comes back after that.
            let heard = now.1 != last.1;
            if now.0 == last.0 { confirmed |= heard; } else { (last_sent, confirmed) = (Instant::now(), heard); }
            last = now;
            if confirmed && last_sent.elapsed() >= QUIET.max(self.quic.rtt() * 6) { break; }
        }
        let mut steps = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        self.quic.set_send_window(START as u64);
        self.room.give_back(std::mem::take(&mut *steps));
    }
}

impl Drop for QuicSendWindow {
    fn drop(&mut self) { self.room.give_back(*self.steps.get_mut().unwrap_or_else(PoisonError::into_inner)); }
}

/// The receive window of an HTTP/3 connection, which is for all of its streams together. It is small until somebody uploads
/// something. If one upload could fill it, nothing else would arrive as long as the app does not read that.
pub(crate) struct QuicReceiveWindow { quic: quinn::Connection, room: Room, client: IpAddr, now: Mutex<Receive> }

struct Receive { size: u32, more: Option<Share>, held: u32, told: u32 }

impl QuicReceiveWindow {
    pub(crate) fn new(quic: quinn::Connection, room: Room, client: IpAddr) -> Self {
        Self { quic, room, client, now: Mutex::new(Receive { size: LEAST_WINDOW, more: None, held: 0, told: LEAST_WINDOW }) }
    }

    fn change(&self, change: impl FnOnce(&mut Receive)) -> u32 {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut now);
        let window = now.size.saturating_sub(now.held);
        if std::mem::replace(&mut now.told, window) != window { self.quic.set_receive_window(window.into()); }
        window
    }

    /// Makes it larger, if there is room. It stays so: what the client was told it may send, it may send at any time.
    pub(crate) fn upload(&self) {
        self.change(|now| {
            if now.more.is_some() { return; }
            for window in [LARGEST_WINDOW, LARGE_WINDOW] {
                now.more = usize::try_from(window - LEAST_WINDOW).ok().and_then(|size| self.room.share(self.client, size));
                if now.more.is_some() { now.size = window; return; }
            }
        });
    }

    /// So many bytes were read, but are kept: the client may not send others for them. Says what is left of the window.
    pub(crate) fn hold(&self, bytes: usize) -> u32 { self.change(|now| now.held = u32::try_from(bytes).unwrap_or(u32::MAX)) }
}
