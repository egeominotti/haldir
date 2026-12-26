use russh::ChannelId;
use russh::server::Session;

/// Bytes a session may leave queued in `russh` while the peer keeps its receive window shut.
/// `russh` applies no limit of its own to data sent from `Handler` callbacks.
const MAX_QUEUED_BYTES_PER_SESSION: usize = 1024 * 1024;

/// Upper bound on the output `russh` still holds for each channel, closed channels included.
#[derive(Default)]
pub(super) struct OutputBudget {
    queued: Vec<(ChannelId, usize)>,
}

impl OutputBudget {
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
        let len = bytes.len();
        match extended {
            Some(ext) => session.extended_data(channel, ext, bytes)?,
            None => session.data(channel, bytes)?,
        }
        if session.has_pending_data(channel) {
            match self.queued.iter_mut().find(|(id, _)| *id == channel) {
                Some((_, total)) => *total = total.saturating_add(len),
                None => self.queued.push((channel, len)),
            }
        }
        let total = self.queued.iter().fold(0usize, |sum, (_, len)| sum.saturating_add(*len));
        if total > MAX_QUEUED_BYTES_PER_SESSION {
            return Err(super::end_stalled_session("output"));
        }
        Ok(())
    }

    fn forget_drained(&mut self, session: &Session) {
        self.queued.retain(|(id, _)| session.has_pending_data(*id));
    }
}
