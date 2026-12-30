//! The password that `sudo` asks for in a terminal.

use std::time::Duration;

use haldir_core::{ActorKey, Observation};

use super::SessionShell;
use crate::canary_scan::scan_command_for_canary;
use crate::persist::{SshState, evaluate_and_apply};
use crate::shell_parse::{ShellReply, sanitize_ssh_text, sanitize_stderr};

const MAX_TRIES: u32 = 3;
/// How long PAM lets somebody wait after a wrong password.
const WRONG_PASSWORD_DELAY: Duration = Duration::from_secs(2);

/// A line with `sudo` that waits for a password.
pub(crate) struct Asked {
    line: String,
    wrong: u32,
}

impl SessionShell {
    /// What `sudo` says first if `line`, typed in a terminal, needs a password: the question on the
    /// screen, or an error if the password was given a while ago. After the question the next line
    /// goes to [`check_password`](Self::check_password).
    pub(super) fn begin_sudo(&mut self, line: &str) -> Option<(String, String)> {
        if !(self.is_typed && self.has_terminal && self.vfs.sudo_asks(line)) {
            return None;
        }
        if self.sudo_is_open {
            return Some((String::new(), self.vfs.sudo_refusal(line)));
        }
        self.asked = Some(Asked { line: line.to_owned(), wrong: 0 });
        Some((self.password_prompt(), String::new()))
    }

    fn password_prompt(&self) -> String {
        format!("[sudo] password for {}: ", self.host.user())
    }

    /// Goes on with a line after `typed` was given as the password: `None` for Ctrl-C. Even the right
    /// one opens nothing.
    pub(crate) async fn check_password(
        &mut self, state: &SshState, actor_key: &ActorKey, mut asked: Asked, typed: Option<&str>,
    ) -> ShellReply {
        let origin = state.policy().http.allowed_origin.clone();
        let reply = |stdout: &str, stderr: &str| ShellReply {
            stdout: sanitize_ssh_text(stdout, &origin, ""),
            stderr: sanitize_ssh_text(&sanitize_stderr(stderr, &origin), &origin, ""),
            exit_code: 1,
        };
        let Some(typed) = typed else { return reply("", "sudo: a password is required\n") };
        if let Some(hit) = scan_command_for_canary(&state.canary_engine(), typed) {
            let trip = Observation::CanaryTripped(hit.clone());
            let _ = evaluate_and_apply(state, actor_key.clone(), self.seat.is_none(), trip, Some(hit)).await;
        }
        if state.auth_policy().is_accepted_password(self.host.user(), typed) {
            self.sudo_is_open = true;
            return reply("", &self.vfs.sudo_refusal(&asked.line));
        }
        tokio::time::sleep(WRONG_PASSWORD_DELAY).await;
        asked.wrong += 1;
        if asked.wrong >= MAX_TRIES {
            return reply("", &format!("sudo: {MAX_TRIES} incorrect password attempts\n"));
        }
        self.asked = Some(asked);
        reply(&format!("Sorry, try again.\n{}", self.password_prompt()), "")
    }

    /// What waits for the next line.
    pub(crate) fn take_asked(&mut self) -> Option<Asked> {
        self.asked.take()
    }
}
