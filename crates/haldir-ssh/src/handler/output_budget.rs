use russh::server::{Msg, Session};
use russh::{Channel, ChannelId, ChannelWriteHalf};

use super::end_stalled_session;
use crate::session_limits::MemoryShare;

/// Bytes a session may leave queued in `russh` while the peer keeps its receive window shut.
/// `russh` applies no limit of its own to data sent from `Handler` callbacks.
const MAX_QUEUED_BYTES_PER_SESSION: usize = 1024 * 1024;
/// Output of one callback. `russh` reads no window updates meanwhile, so nothing else limits a peer
/// that announced a huge window. 60 pasted lines with 64 KiB of output each fit, even if all of it
/// is line ends.
const MAX_OUTPUT_PER_CALLBACK: usize = 8 * 1024 * 1024;
/// Smallest packet a client may ask for. `russh` makes a packet of every so many bytes of output,
/// and the ones in use ask for 16 KiB and more.
const MIN_PACKET_SIZE: usize = 1024;
/// Most that a packet takes on top of its data: lengths, padding and the longest MAC.
const PACKET_OVERHEAD: usize = 100;

/// Input the shells of a session may have waiting: the length of every line plus a fixed cost per
/// line. A full data packet (32 KiB) of a script fits several times over.
const MAX_WAITING_INPUT: usize = 512 * 1024;

/// What a session makes the server hold: output nobody took yet and lines that have not run.
pub(super) struct OutputBudget {
    /// Upper bound on the output `russh` still holds for each channel, closed channels included.
    queued: Vec<(ChannelId, usize)>,
    /// Output given to `russh` in this callback that is not in `queued`.
    written: usize,
    /// Channels whose packet size is not known, because their window is shut.
    unknown: Vec<ChannelWriteHalf<Msg>>,
    /// The most output held at once. `russh` keeps a buffer of that size until the session ends,
    /// also if the client took everything.
    most_output: usize,
    waiting_input: usize,
    share: MemoryShare,
}

impl OutputBudget {
    pub(super) fn new(share: MemoryShare) -> Self {
        Self {
            queued: Vec::new(),
            written: 0,
            unknown: Vec::new(),
            most_output: 0,
            waiting_input: 0,
            share,
        }
    }

    /// Takes a new channel into account. False if its client wants absurdly small packets.
    pub(super) async fn open(&mut self, channel: Channel<Msg>) -> bool {
        // The smaller one of the packet size and the window of the client.
        let writable = channel.writable_packet_size().await;
        if writable == 0 {
            // The read half must go: `russh` would wait for somebody to read from it.
            self.unknown.push(channel.split().1);
        }
        writable == 0 || writable >= MIN_PACKET_SIZE
    }

    /// Nothing will be sent on `channel` any more.
    pub(super) fn close(&mut self, channel: ChannelId) {
        self.unknown.retain(|unknown| unknown.id() != channel);
    }

    /// The client made room on `channel`, which may show the size of its packets.
    pub(super) async fn window_grew(&mut self, channel: ChannelId) {
        if let Some(idx) = self.unknown.iter().position(|unknown| unknown.id() == channel)
            && let Some(unknown) = self.unknown.get(idx)
            && unknown.writable_packet_size().await >= MIN_PACKET_SIZE
        {
            self.unknown.swap_remove(idx);
        }
    }

    /// Starts to count the output of one callback. `russh` has sent that of the one before.
    pub(super) fn begin(&mut self, session: &Session) {
        // What the client made room for became packets before this callback.
        let before = self.queued_bytes();
        self.forget_drained(session);
        self.written = before.saturating_sub(self.queued_bytes());
    }

    /// Number of channels the server already closed whose output the peer has not taken yet.
    pub(super) fn draining(&mut self, active: &[ChannelId], session: &Session) -> usize {
        self.forget_drained(session);
        self.queued.iter().filter(|(id, _)| !active.contains(id)).count()
    }

    /// Sends `bytes` on `channel`, ending the session once too much output is stuck.
    pub(super) fn send(
        &mut self,
        channel: ChannelId,
        extended: Option<u32>,
        bytes: Vec<u8>,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.forget_drained(session);
        // Every byte may become a packet of its own if the size is not known.
        let is_unknown = self.unknown.iter().any(|unknown| unknown.id() == channel);
        let len = bytes.len().saturating_mul(if is_unknown { PACKET_OVERHEAD } else { 1 });
        self.written = self.written.saturating_add(len);
        if self.written > MAX_OUTPUT_PER_CALLBACK || (is_unknown && self.written > MAX_QUEUED_BYTES_PER_SESSION) {
            return Err(end_stalled_session("output"));
        }
        self.hold()?;
        match extended {
            Some(ext) => session.extended_data(channel, ext, bytes)?,
            None => session.data(channel, bytes)?,
        }
        if session.has_pending_data(channel) {
            self.written = self.written.saturating_sub(len);
            match self.queued.iter_mut().find(|(id, _)| *id == channel) {
                Some((_, total)) => *total = total.saturating_add(len),
                None => self.queued.push((channel, len)),
            }
        }
        if self.queued_bytes() > MAX_QUEUED_BYTES_PER_SESSION {
            return Err(end_stalled_session("output"));
        }
        Ok(())
    }

    /// The shells of the session now have `bytes` of input waiting.
    pub(super) fn set_waiting_input(&mut self, bytes: usize) -> Result<(), russh::Error> {
        self.waiting_input = bytes;
        if bytes > MAX_WAITING_INPUT {
            return Err(end_stalled_session("input"));
        }
        self.hold()
    }

    /// Ends the session if all sessions together hold too much, and this one more than a little.
    fn hold(&mut self) -> Result<(), russh::Error> {
        let output = self.written.saturating_add(self.queued_bytes());
        self.most_output = self.most_output.max(output);
        if !self.share.hold(self.most_output.saturating_add(self.waiting_input)) {
            return Err(end_stalled_session("memory of all sessions"));
        }
        Ok(())
    }

    fn queued_bytes(&self) -> usize {
        self.queued.iter().fold(0usize, |sum, (_, len)| sum.saturating_add(*len))
    }

    fn forget_drained(&mut self, session: &Session) {
        self.queued.retain(|(id, _)| session.has_pending_data(*id));
    }
}
