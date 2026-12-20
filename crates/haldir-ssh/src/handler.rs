use std::sync::Arc;

use haldir_core::{ActorKey, Observation, SafeDeceptionPayload, VirtualFs};
use russh::keys::HashAlg;
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet, Pty};
use tracing::debug;

use crate::auth_policy::MAX_AUTH_TRIES;
use crate::persist::{
    SshState, actor_session_id, evaluate_and_apply, load_actor_vfs, record_auth_attempt,
    session_vfs_lock,
};
use crate::shell::SessionShell;
use crate::shell_parse::{
    MAX_LINE_BYTES, ShellReply, command_too_long_reply, format_pty_crlf, sanitize_ssh_text,
};

const MAX_CHANNELS_PER_SESSION: usize = 4;
const MAX_LINES_PER_PACKET: usize = 16;

pub(crate) struct HaldirSshHandler {
    actor_key: ActorKey,
    session_id: String,
    state: Arc<SshState>,
    shell: SessionShell,
    vfs_loaded: bool,
    active_channels: Vec<ChannelId>,
    failed_auth_attempts: u32,
}

impl HaldirSshHandler {
    pub(crate) fn new(actor_key: ActorKey, state: Arc<SshState>) -> Self {
        let session_id = actor_session_id(&actor_key);
        let initial_vfs = VirtualFs::with_ubuntu_seed(
            &state.env_canaries.aws_canary.token,
            &state.env_canaries.semantic_nonce,
        );
        Self {
            actor_key,
            session_id,
            state,
            shell: SessionShell::new(initial_vfs),
            vfs_loaded: false,
            active_channels: Vec::with_capacity(MAX_CHANNELS_PER_SESSION),
            failed_auth_attempts: 0,
        }
    }

    async fn ensure_vfs_loaded(&mut self) {
        if !self.vfs_loaded {
            let vfs_lock = session_vfs_lock(&self.state, &self.session_id);
            let _guard = vfs_lock.lock().await;
            self.shell.vfs = load_actor_vfs(&self.state, &self.session_id).await;
            self.vfs_loaded = true;
        }
    }

    fn reject_with_methods(&self) -> Auth {
        let methods = MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]);
        Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        }
    }

    fn record_auth_rejection(&mut self, method: &'static str, user: &str, attempt: u32) -> Auth {
        self.failed_auth_attempts = self.failed_auth_attempts.saturating_add(1);
        debug!(
            method,
            user_len = user.len(),
            attempt,
            failed_attempts = self.failed_auth_attempts,
            "rejected SSH authentication attempt"
        );
        self.reject_with_methods()
    }

    fn close_channel(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), russh::Error> {
        self.active_channels.retain(|&id| id != channel);
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    fn emit_exec_reply(
        &mut self,
        channel: ChannelId,
        reply: ShellReply,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        session.channel_success(channel)?;
        if !reply.stdout.as_str().is_empty() {
            session.data(channel, reply.stdout.as_str().as_bytes().to_vec())?;
        }
        if !reply.stderr.as_str().is_empty() {
            session.extended_data(channel, 1, reply.stderr.as_str().as_bytes().to_vec())?;
        }
        let code = u32::try_from(reply.exit_code.max(0)).unwrap_or(1);
        session.exit_status_request(channel, code)?;
        self.close_channel(channel, session)
    }

    fn emit_pty_payload(
        &self,
        channel: ChannelId,
        extended: Option<u32>,
        payload: &SafeDeceptionPayload,
        fallback: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        if payload.as_str().is_empty() {
            return Ok(());
        }
        let policy = self.state.policy();
        let allowed_origin = policy.http.allowed_origin.as_str();
        let safe_crlf = sanitize_ssh_text(&format_pty_crlf(payload.as_str()), allowed_origin, fallback);
        match extended {
            Some(ext) => session.extended_data(channel, ext, safe_crlf.as_str().as_bytes().to_vec())?,
            None => session.data(channel, safe_crlf.as_str().as_bytes().to_vec())?,
        }
        Ok(())
    }
}

impl Handler for HaldirSshHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(self.reject_with_methods())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.failed_auth_attempts >= MAX_AUTH_TRIES {
            return Err(russh::Error::Disconnect);
        }
        let attempt = record_auth_attempt(&self.state, &self.actor_key);
        if attempt <= self.state.policy().ssh.reject_first_n_auth_attempts
            || !self.state.auth_policy().is_accepted_password(user, password)
        {
            return Ok(self.record_auth_rejection("password", user, attempt));
        }
        self.shell.set_username(user);
        self.ensure_vfs_loaded().await;
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fingerprint = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        if let Some(canary_match) = self.state.canary_engine().match_ssh_pubkey(&fingerprint) {
            let vfs_lock = session_vfs_lock(&self.state, &self.session_id);
            let _guard = vfs_lock.lock().await;
            let _ = evaluate_and_apply(
                &self.state,
                self.actor_key.clone(),
                Observation::CanaryTripped(canary_match.clone()),
                Some(canary_match),
            )
            .await;
            self.shell.set_username(user);
            if !self.vfs_loaded {
                self.shell.vfs = load_actor_vfs(&self.state, &self.session_id).await;
                self.vfs_loaded = true;
            }
            return Ok(Auth::Accept);
        }

        if self.failed_auth_attempts >= MAX_AUTH_TRIES {
            return Err(russh::Error::Disconnect);
        }
        let attempt = record_auth_attempt(&self.state, &self.actor_key);
        if attempt <= self.state.policy().ssh.reject_first_n_auth_attempts
            || !self.state.auth_policy().is_accepted_non_canary_pubkey(user)
        {
            return Ok(self.record_auth_rejection("publickey", user, attempt));
        }
        self.shell.set_username(user);
        self.ensure_vfs_loaded().await;
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.active_channels.len() >= MAX_CHANNELS_PER_SESSION {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        let id = channel.id();
        if !self.active_channels.contains(&id) {
            self.active_channels.push(id);
        }
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(&mut self, channel: ChannelId, _session: &mut Session) -> Result<(), Self::Error> {
        self.active_channels.retain(|&id| id != channel);
        Ok(())
    }

    async fn pty_request(
        &mut self, channel: ChannelId, _term: &str, _col_width: u32, _row_height: u32,
        _pix_width: u32, _pix_height: u32, _modes: &[(Pty, u32)], session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shell.pty_active = true;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self, channel: ChannelId, _variable_name: &str, _variable_value: &str, session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self, channel: ChannelId, _col_width: u32, _row_height: u32,
        _pix_width: u32, _pix_height: u32, session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        self.ensure_vfs_loaded().await;
        self.shell.pty_active = true;
        session.channel_success(channel)?;
        let prompt = self.shell.prompt(&self.state.policy().http.allowed_origin);
        session.data(channel, prompt.as_str().as_bytes().to_vec())?;
        Ok(())
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        if data.len() > MAX_LINE_BYTES {
            let reply = command_too_long_reply(&self.state.policy().http.allowed_origin);
            return self.emit_exec_reply(channel, reply, session);
        }
        self.ensure_vfs_loaded().await;
        let cmdline = String::from_utf8_lossy(data);
        let reply = self.shell.execute_line(&self.state, &self.session_id, &self.actor_key, &cmdline, false).await;
        self.emit_exec_reply(channel, reply, session)
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        if !self.shell.pty_active { return Ok(()); }
        self.ensure_vfs_loaded().await;
        let res = self.shell.feed_pty_bytes(data);
        if !res.echo.is_empty() { session.data(channel, res.echo)?; }
        for (line, had_typos) in res.submitted_lines.into_iter().take(MAX_LINES_PER_PACKET) {
            let trimmed = line.trim();
            if matches!(trimmed, "exit" | "logout") {
                session.exit_status_request(channel, 0)?;
                return self.close_channel(channel, session);
            }
            let reply = self.shell.execute_line(&self.state, &self.session_id, &self.actor_key, trimmed, had_typos).await;
            self.emit_pty_payload(channel, None, &reply.stdout, "", session)?;
            self.emit_pty_payload(channel, Some(1), &reply.stderr, "command output blocked by policy\r\n", session)?;
            let prompt = self.shell.prompt(&self.state.policy().http.allowed_origin);
            session.data(channel, prompt.as_str().as_bytes().to_vec())?;
        }
        if res.exit_requested {
            session.exit_status_request(channel, 0)?;
            self.close_channel(channel, session)?;
        }
        Ok(())
    }
}
