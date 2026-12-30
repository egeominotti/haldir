use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use haldir_core::{ActorKey, Observation};
use russh::keys::{Algorithm, HashAlg};
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet, Pty};
use tracing::debug;

mod channel_io;
mod output_budget;

use crate::auth_policy::MAX_AUTH_TRIES;
use crate::persist::{SshState, actor_session_id, evaluate_and_apply, record_auth_attempt};
use crate::session_disk::{host_after_login, session_vfs_lock};
use crate::session_limits::MemoryShare;
use crate::shell::{Line, SessionShell};
use crate::shell_parse::{MAX_LINE_BYTES, command_too_long_reply};

use channel_io::ShellChannel;
use output_budget::OutputBudget;

const MAX_CHANNELS_PER_SESSION: usize = 4;

pub(crate) struct HaldirSshHandler {
    actor_key: ActorKey,
    port: u16,
    is_unnamed: bool,
    session_id: String,
    state: Arc<SshState>,
    /// There is one from the login on.
    shell: Option<SessionShell>,
    active_channels: Vec<ChannelId>,
    /// Those with a terminal.
    terminals: Vec<ChannelId>,
    shells: Vec<ShellChannel>,
    output: OutputBudget,
    failed_auth_attempts: u32,
    tripped_fingerprints: Vec<String>,
    authenticated: Arc<AtomicBool>,
}

/// Counts and names a session ended because its peer left too much input or output waiting.
fn end_stalled_session(what: &'static str) -> russh::Error {
    metrics::counter!("haldir_ssh_stalled_sessions_closed_total").increment(1);
    debug!(what, "SSH peer left too much waiting; ending session");
    russh::Error::Disconnect
}

impl HaldirSshHandler {
    /// `port` is the one of the peer. `authenticated` is set once the peer has logged in. For
    /// `is_unnamed` see [`evaluate_and_apply`].
    pub(crate) fn new(
        actor_key: ActorKey, port: u16, is_unnamed: bool, state: Arc<SshState>, authenticated: Arc<AtomicBool>,
    ) -> Self {
        let session_id = actor_session_id(&actor_key);
        let memory = MemoryShare::new(&state.held_memory);
        Self {
            actor_key,
            port,
            is_unnamed,
            session_id,
            state,
            shell: None,
            active_channels: Vec::with_capacity(MAX_CHANNELS_PER_SESSION),
            terminals: Vec::new(),
            shells: Vec::new(),
            output: OutputBudget::new(memory),
            failed_auth_attempts: 0,
            tripped_fingerprints: Vec::new(),
            authenticated,
        }
    }

    /// Opens the shell of `user`, who used the key with this name and fingerprint, or a password.
    fn log_in(&mut self, user: &str, key: Option<String>) -> Auth {
        let host = host_after_login(&self.state, &self.actor_key, self.port, user, key);
        let seat = (!self.is_unnamed).then(|| self.state.logins.enter(&self.actor_key, &host));
        self.shell = Some(SessionShell::new(host, seat));
        Auth::Accept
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

    /// True for a registered public-key canary. The trip is recorded once per key and session,
    /// because `russh` reports a key when it is offered and again with its signature.
    async fn trip_pubkey_canary(&mut self, fingerprint: &str) -> bool {
        let Some(hit) = self.state.canary_engine().match_ssh_pubkey(fingerprint) else {
            return false;
        };
        if !self.tripped_fingerprints.iter().any(|seen| seen == fingerprint) {
            self.tripped_fingerprints.push(fingerprint.to_owned());
            let vfs_lock = session_vfs_lock(&self.state, &self.session_id);
            let _guard = vfs_lock.lock().await;
            let obs = Observation::CanaryTripped(hit.clone());
            let _ = evaluate_and_apply(&self.state, self.actor_key.clone(), self.is_unnamed, obs, Some(hit)).await;
        }
        true
    }
}

/// The type of a key as sshd writes it into its log.
fn key_type(algorithm: &Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Rsa { .. } => "RSA",
        Algorithm::Ecdsa { .. } => "ECDSA",
        Algorithm::SkEd25519 => "ED25519-SK",
        Algorithm::SkEcdsaSha2NistP256 => "ECDSA-SK",
        _ => "ED25519",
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
        Ok(self.log_in(user, None))
    }

    /// Refuses unknown keys here, as sshd does: accepting the offer (`USERAUTH_PK_OK`) and then
    /// refusing the signature would identify the honeypot. A canary counts without a signature,
    /// because the planted `.pub` file has no private half.
    async fn auth_publickey_offered(&mut self, user: &str, offer: PublicKeyOffer<'_>) -> Result<Auth, Self::Error> {
        let fingerprint = offer.public_key.fingerprint(HashAlg::Sha256).to_string();
        if self.trip_pubkey_canary(&fingerprint).await
            || self.state.auth_policy().is_accepted_non_canary_pubkey(user)
        {
            return Ok(Auth::Accept);
        }
        if self.failed_auth_attempts >= MAX_AUTH_TRIES {
            return Err(russh::Error::Disconnect);
        }
        let attempt = record_auth_attempt(&self.state, &self.actor_key);
        Ok(self.record_auth_rejection("publickey", user, attempt))
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fingerprint = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        let shown = format!("{} {fingerprint}", key_type(&key.public_key.algorithm()));
        if self.trip_pubkey_canary(&fingerprint).await {
            return Ok(self.log_in(user, Some(shown)));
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
        Ok(self.log_in(user, Some(shown)))
    }

    async fn auth_succeeded(&mut self, _session: &mut Session) -> Result<(), Self::Error> {
        self.authenticated.store(true, Ordering::Relaxed);
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let draining = self.output.draining(&self.active_channels, session);
        if self.active_channels.len().saturating_add(draining) >= MAX_CHANNELS_PER_SESSION {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        let id = channel.id();
        if !self.output.open(channel).await {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        if !self.active_channels.contains(&id) {
            self.active_channels.push(id);
        }
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(&mut self, channel: ChannelId, _session: &mut Session) -> Result<(), Self::Error> {
        self.forget_channel(channel);
        Ok(())
    }

    async fn pty_request(
        &mut self, channel: ChannelId, _term: &str, _col_width: u32, _row_height: u32,
        _pix_width: u32, _pix_height: u32, _modes: &[(Pty, u32)], session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.active_channels.contains(&channel) && !self.terminals.contains(&channel) {
            self.terminals.push(channel);
            if let Some(shell) = &self.shell { shell.open_terminal(); }
        }
        session.channel_success(channel)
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

    /// No subsystem is offered. Without an answer `sftp` and `scp` would wait for one.
    async fn subsystem_request(&mut self, channel: ChannelId, _name: &str, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        if !self.may_start_program(channel) { return session.channel_failure(channel); }
        self.output.begin(session);
        self.shells.push(ShellChannel::new(channel));
        session.channel_success(channel)?;
        self.emit_prompt(channel, session)
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        if !self.may_start_program(channel) { return session.channel_failure(channel); }
        self.output.begin(session);
        if data.len() > MAX_LINE_BYTES {
            let reply = command_too_long_reply(&self.state.policy().http.allowed_origin);
            return self.emit_exec_reply(channel, reply, session);
        }
        let cmdline = String::from_utf8_lossy(data);
        let line = Line { text: &cmdline, has_typos: false, has_terminal: self.terminals.contains(&channel), is_typed: false };
        let Some(shell) = self.shell.as_mut() else { return session.channel_failure(channel) };
        let reply = shell.execute_line(&self.state, &self.session_id, &self.actor_key, line).await;
        self.emit_exec_reply(channel, reply, session)
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let Some(shell) = self.shell_channel(channel) else { return Ok(()); };
        let echo = shell.feed(data);
        self.output.begin(session);
        self.output.send(channel, None, echo, session)?;
        self.run_waiting_lines(channel, session).await
    }

    async fn window_adjusted(&mut self, channel: ChannelId, _new_size: u32, session: &mut Session) -> Result<(), Self::Error> {
        self.output.window_grew(channel).await;
        self.output.begin(session);
        self.run_waiting_lines(channel, session).await
    }

    async fn channel_eof(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        let Some(shell) = self.shell_channel(channel) else { return Ok(()); };
        shell.end_input();
        self.output.begin(session);
        self.run_waiting_lines(channel, session).await
    }
}
