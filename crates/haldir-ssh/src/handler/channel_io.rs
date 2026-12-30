use std::collections::VecDeque;
use std::sync::Arc;

use haldir_core::SafeDeceptionPayload;
use russh::ChannelId;
use russh::server::Session;

use super::HaldirSshHandler;
use crate::shell::{Asked, Line};
use crate::shell_parse::{
    PtyLineBuffer, SAFE_STDERR_FALLBACK, ShellReply, format_pty_crlf, sanitize_ssh_text,
};

/// Cost of a waiting line on top of its length.
const WAITING_LINE_COST: usize = 32;

/// A channel running an interactive shell, with the line being typed and those not run yet.
pub(super) struct ShellChannel {
    id: ChannelId,
    typed: PtyLineBuffer,
    lines: VecDeque<(String, bool)>,
    waiting: usize,
    /// The client sent EOF or Ctrl-D: end the shell after the last waiting line.
    closing: bool,
    /// The next line is a password.
    asked: Option<Asked>,
}

impl ShellChannel {
    pub(super) fn new(id: ChannelId) -> Self {
        Self { id, typed: PtyLineBuffer::new(), lines: VecDeque::new(), waiting: 0, closing: false, asked: None }
    }

    /// Takes input and returns its echo. Nothing is read after Ctrl-D.
    pub(super) fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        if self.closing {
            return Vec::new();
        }
        let input = self.typed.feed(bytes);
        for line in input.submitted_lines {
            self.push(line);
        }
        self.closing = input.exit_requested;
        input.echo
    }

    /// The input has ended: its last line runs even without a line end.
    pub(super) fn end_input(&mut self) {
        self.closing = true;
        if let Some(line) = self.typed.take_line() {
            self.push(line);
        }
    }

    fn push(&mut self, line: (String, bool)) {
        self.waiting = self.waiting.saturating_add(line.0.len()).saturating_add(WAITING_LINE_COST);
        self.lines.push_back(line);
    }

    /// Whether the next line is a password for `asked`.
    fn expect_password(&mut self, asked: Option<Asked>) -> bool {
        self.typed.is_hidden = asked.is_some();
        self.asked = asked;
        self.typed.is_hidden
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
        let waiting = self.shells.iter().map(|shell| shell.waiting).fold(0, usize::saturating_add);
        self.output.set_waiting_input(waiting)?;
        while !session.has_pending_data(channel)
            && let Some(shell) = self.shell_channel(channel)
        {
            let Some((line, had_typos)) = shell.pop() else {
                return if shell.closing { self.end_shell(channel, session) } else { Ok(()) };
            };
            let asked = shell.asked.take();
            let trimmed = line.trim();
            if asked.is_none() && matches!(trimmed, "exit" | "logout") {
                return self.end_shell(channel, session);
            }
            let has_terminal = self.terminals.contains(&channel);
            let Some(shell) = self.shell.as_mut() else { return Ok(()) };
            let reply = if let Some(asked) = asked {
                let typed = Some(line.as_str()).filter(|line| !matches!(*line, "\x03" | "\x04"));
                shell.check_password(&self.state, &self.actor_key, asked, typed).await
            } else {
                let line = Line { text: trimmed, has_typos: had_typos, has_terminal, is_typed: true };
                shell.execute_line(&self.state, &self.session_id, &self.actor_key, line).await
            };
            let asked = shell.take_asked();
            let asks = self.shell_channel(channel).is_some_and(|shell| shell.expect_password(asked));
            let state = Arc::clone(&self.state);
            let _running = state.held_memory.run_line().await;
            self.emit_pty_payload(channel, None, &reply.stdout, "", session)?;
            self.emit_pty_payload(channel, Some(1), &reply.stderr, SAFE_STDERR_FALLBACK, session)?;
            if !asks {
                self.emit_prompt(channel, session)?;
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
        self.terminals.retain(|&id| id != channel);
        self.output.close(channel);
    }

    pub(super) fn emit_prompt(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), russh::Error> {
        let Some(shell) = self.shell.as_ref() else { return Ok(()) };
        let prompt = shell.prompt(&self.state.policy().http.allowed_origin);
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
