use std::sync::Arc;

use haldir_core::{ActorKey, Observation, VirtualFs};
use russh::keys::HashAlg;
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};

use crate::persist::{
    SshState, actor_session_id, evaluate_and_apply, load_actor_vfs, record_auth_attempt,
};
use crate::shell::{SessionShell, format_pty_crlf};

pub(crate) struct HaldirSshHandler {
    actor_key: ActorKey,
    session_id: String,
    state: Arc<SshState>,
    shell: SessionShell,
    vfs_loaded: bool,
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
        }
    }

    async fn ensure_vfs_loaded(&mut self) {
        if !self.vfs_loaded {
            self.shell.vfs = load_actor_vfs(&self.state, &self.session_id).await;
            self.vfs_loaded = true;
        }
    }
}

impl Handler for HaldirSshHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        let methods = MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]);
        Ok(Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        })
    }

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        let attempt = record_auth_attempt(&self.state, &self.actor_key);
        if attempt <= self.state.policy.ssh.reject_first_n_auth_attempts {
            let methods = MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]);
            return Ok(Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            });
        }
        self.ensure_vfs_loaded().await;
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fingerprint = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        if let Some(canary_match) = self.state.canary_engine.match_ssh_pubkey(&fingerprint) {
            let _ = evaluate_and_apply(
                &self.state,
                self.actor_key.clone(),
                Observation::CanaryTripped(canary_match.clone()),
                Some(canary_match),
            )
            .await;
        }
        self.ensure_vfs_loaded().await;
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shell.pty_active = true;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.ensure_vfs_loaded().await;
        self.shell.pty_active = true;
        session.channel_success(channel)?;
        let prompt = self.shell.prompt();
        session.data(channel, prompt.into_bytes())?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.ensure_vfs_loaded().await;
        let cmdline = String::from_utf8_lossy(data);
        let out = self
            .shell
            .execute_line(&self.state, &self.session_id, &self.actor_key, &cmdline, false)
            .await;
        session.channel_success(channel)?;
        if !out.stdout.is_empty() {
            session.data(channel, out.stdout.into_bytes())?;
        }
        if !out.stderr.is_empty() {
            session.extended_data(channel, 1, out.stderr.into_bytes())?;
        }
        let code = u32::try_from(out.exit_code.max(0)).unwrap_or(1);
        session.exit_status_request(channel, code)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.shell.pty_active {
            return Ok(());
        }
        self.ensure_vfs_loaded().await;
        let res = self.shell.feed_pty_bytes(data);
        if !res.echo.is_empty() {
            session.data(channel, res.echo)?;
        }
        for (line, had_typos) in res.submitted_lines {
            let trimmed = line.trim();
            if matches!(trimmed, "exit" | "logout") {
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
                return Ok(());
            }
            let out = self
                .shell
                .execute_line(
                    &self.state,
                    &self.session_id,
                    &self.actor_key,
                    trimmed,
                    had_typos,
                )
                .await;
            if !out.stdout.is_empty() {
                let crlf = format_pty_crlf(&out.stdout);
                session.data(channel, crlf.into_bytes())?;
            }
            if !out.stderr.is_empty() {
                let crlf = format_pty_crlf(&out.stderr);
                session.extended_data(channel, 1, crlf.into_bytes())?;
            }
            let prompt = self.shell.prompt();
            session.data(channel, prompt.into_bytes())?;
        }
        if res.exit_requested {
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}
