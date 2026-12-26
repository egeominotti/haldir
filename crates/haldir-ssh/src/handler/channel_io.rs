use std::collections::VecDeque;

use haldir_core::SafeDeceptionPayload;
use russh::ChannelId;
use russh::server::Session;

use super::{HaldirSshHandler, end_stalled_session};
use crate::shell_parse::{
    PtyLineBuffer, SAFE_STDERR_FALLBACK, ShellReply, format_pty_crlf, sanitize_ssh_text,
};

/// Input one shell may have waiting: the length of every line plus a fixed cost per line. A full
/// data packet (32 KiB) of a script fits several times over.
const MAX_WAITING_INPUT: usize = 512 * 1024;
const WAITING_LINE_COST: usize = 32;
/// Shell output of one callback. `russh` reads no window updates meanwhile, so nothing else limits
/// a peer that announced a huge window.
const MAX_OUTPUT_PER_CALLBACK: usize = 4 * 1024 * 1024;

/// A channel running an interactive shell, with the line being typed and those not run yet.
pub(super) struct ShellChannel {
    id: ChannelId,
    typed: PtyLineBuffer,
    lines: VecDeque<(String, bool)>,
    waiting: usize,
    /// The client sent EOF or Ctrl-D: end the shell after the last waiting line.
    closing: bool,
}

impl ShellChannel {
    pub(super) fn new(id: ChannelId) -> Self {
        Self { id, typed: PtyLineBuffer::new(), lines: VecDeque::new(), waiting: 0, closing: false }
    }

    /// Takes input and returns its echo. Nothing is read after Ctrl-D.
    pub(super) fn feed(&mut self, bytes: &[u8]) -> Result<Vec<u8>, russh::Error> {
        if self.closing {
            return Ok(Vec::new());
        }
        let input = self.typed.feed(bytes);
        for line in input.submitted_lines {
            self.push(line)?;
        }
        self.closing = input.exit_requested;
        Ok(input.echo)
    }

    /// The input has ended: its last line runs even without a line end.
    pub(super) fn end_input(&mut self) -> Result<(), russh::Error> {
        self.closing = true;
        self.typed.take_line().map_or(Ok(()), |line| self.push(line))
    }

    fn push(&mut self, line: (String, bool)) -> Result<(), russh::Error> {
        self.waiting = self.waiting.saturating_add(line.0.len()).saturating_add(WAITING_LINE_COST);
        self.lines.push_back(line);
        if self.waiting > MAX_WAITING_INPUT {
            return Err(end_stalled_session("input"));
        }
        Ok(())
    }

    fn pop(&mut self) -> Option<(String, bool)> {
        let line = self.lines.pop_front()?;
        self.waiting = self.waiting.saturating_sub(line.0.len()).saturating_sub(WAITING_LINE_COST);
        Some(line)
    }
}

impl HaldirSshHandler {
    pub(super) fn shell_channel(&mut self, channel: ChannelId) -> Option<&mut ShellChannel> {
        self.shells.iter_mut().find(|shell| shell.id == channel)
    }

    /// One program per channel (RFC 4254 section 6.5), and none on a channel already closed.
    pub(super) fn may_start_program(&mut self, channel: ChannelId) -> bool {
        self.active_channels.contains(&channel) && self.shell_channel(channel).is_none()
    }

    /// Runs waiting lines for as long as the client takes the output, as a real terminal would.
    pub(super) async fn run_waiting_lines(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let mut emitted = 0usize;
        while !session.has_pending_data(channel)
            && let Some(shell) = self.shell_channel(channel)
        {
            let Some((line, had_typos)) = shell.pop() else {
                return if shell.closing { self.end_shell(channel, session) } else { Ok(()) };
            };
            let trimmed = line.trim();
            if matches!(trimmed, "exit" | "logout") {
                return self.end_shell(channel, session);
            }
            let reply = self
                .shell
                .execute_line(&self.state, &self.session_id, &self.actor_key, trimmed, had_typos)
                .await;
            emitted = emitted
                .saturating_add(reply.stdout.as_str().len())
                .saturating_add(reply.stderr.as_str().len());
            self.emit_pty_payload(channel, None, &reply.stdout, "", session)?;
            self.emit_pty_payload(channel, Some(1), &reply.stderr, SAFE_STDERR_FALLBACK, session)?;
            self.emit_prompt(channel, session)?;
            if emitted > MAX_OUTPUT_PER_CALLBACK {
                return Err(end_stalled_session("output"));
            }
        }
        Ok(())
    }

    fn end_shell(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), russh::Error> {
        session.exit_status_request(channel, 0)?;
        self.close_channel(channel, session)
    }

    fn close_channel(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), russh::Error> {
        self.forget_channel(channel);
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    pub(super) fn forget_channel(&mut self, channel: ChannelId) {
        self.active_channels.retain(|&id| id != channel);
        self.shells.retain(|shell| shell.id != channel);
    }

    pub(super) fn emit_prompt(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), russh::Error> {
        let prompt = self.shell.prompt(&self.state.policy().http.allowed_origin);
        self.output.send(channel, None, prompt.as_str().as_bytes().to_vec(), session)
    }

    pub(super) fn emit_exec_reply(
        &mut self,
        channel: ChannelId,
        reply: ShellReply,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        session.channel_success(channel)?;
        self.output.send(channel, None, reply.stdout.as_str().as_bytes().to_vec(), session)?;
        self.output.send(channel, Some(1), reply.stderr.as_str().as_bytes().to_vec(), session)?;
        let code = u32::try_from(reply.exit_code.max(0)).unwrap_or(1);
        session.exit_status_request(channel, code)?;
        self.close_channel(channel, session)
    }

    fn emit_pty_payload(
        &mut self,
        channel: ChannelId,
        extended: Option<u32>,
        payload: &SafeDeceptionPayload,
        fallback: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let safe_crlf = sanitize_ssh_text(
            &format_pty_crlf(payload.as_str()),
            &self.state.policy().http.allowed_origin,
            &format_pty_crlf(fallback),
        );
        self.output.send(channel, extended, safe_crlf.as_str().as_bytes().to_vec(), session)
    }
}
