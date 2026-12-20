use haldir_core::{ActorKey, BuiltinResult, LlmTier, Observation, SafeDeceptionPayload, VirtualFs};
use haldir_llm::ShellSimRequest;
use tracing::debug;

use crate::canary_scan::scan_command_for_canary;
use crate::persist::{
    RouterReservationGuard, SshState, current_actor_class, evaluate_and_apply, persist_actor_vfs,
};
use crate::shell_parse::{
    ChainSep, MAX_LINE_BYTES, PtyInputResult, PtyLineBuffer, ShellReply, command_too_long_reply,
    deterministic_not_found, is_mutating_command, sanitize_ssh_text, split_command_chain,
};

const MAX_HISTORY_ITEMS: usize = 16;
const SAFE_PROMPT_FALLBACK: &str = "deploy@prod-app-01:~$ ";
const SAFE_STDERR_FALLBACK: &str = "command output blocked by policy\n";

pub(crate) struct SessionShell {
    pub(crate) vfs: VirtualFs,
    pub(crate) cwd: String,
    pub(crate) pty_active: bool,
    history: Vec<String>,
    pty_buf: PtyLineBuffer,
    turn_depth: u32,
}

impl SessionShell {
    pub(crate) fn new(vfs: VirtualFs) -> Self {
        Self {
            vfs,
            cwd: "/home/deploy".to_owned(),
            pty_active: false,
            history: Vec::with_capacity(MAX_HISTORY_ITEMS),
            pty_buf: PtyLineBuffer::new(),
            turn_depth: 0,
        }
    }

    pub(crate) fn prompt(&self, allowed_origin: &str) -> SafeDeceptionPayload {
        let display_cwd = if self.cwd == "/home/deploy" {
            "~".to_owned()
        } else {
            self.cwd.clone()
        };
        let raw = format!("deploy@prod-app-01:{display_cwd}$ ");
        sanitize_ssh_text(&raw, allowed_origin, SAFE_PROMPT_FALLBACK)
    }

    pub(crate) fn feed_pty_bytes(&mut self, bytes: &[u8]) -> PtyInputResult {
        self.pty_buf.feed(bytes)
    }

    pub(crate) async fn execute_line(
        &mut self,
        state: &SshState,
        session_id: &str,
        actor_key: &ActorKey,
        cmdline: &str,
        has_typos: bool,
    ) -> ShellReply {
        let allowed_origin = state.policy.http.allowed_origin.as_str();
        if cmdline.len() > MAX_LINE_BYTES {
            return command_too_long_reply(allowed_origin);
        }
        let trimmed = cmdline.trim();
        if trimmed.is_empty() {
            return ShellReply {
                stdout: SafeDeceptionPayload::default(),
                stderr: SafeDeceptionPayload::default(),
                exit_code: 0,
            };
        }

        self.turn_depth = self.turn_depth.saturating_add(1);
        if self.history.len() >= MAX_HISTORY_ITEMS {
            self.history.remove(0);
        }
        self.history.push(trimmed.to_owned());

        if let Some(canary_match) = scan_command_for_canary(&state.canary_engine, trimmed) {
            let _ = evaluate_and_apply(
                state,
                actor_key.clone(),
                Observation::CanaryTripped(canary_match.clone()),
                Some(canary_match),
            )
            .await;
        }

        let _ = evaluate_and_apply(
            state,
            actor_key.clone(),
            Observation::ShellCommand {
                has_typos,
                cmd_len: trimmed.len(),
            },
            None,
        )
        .await;

        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut exit_code = 0;
        let mut dirty = false;

        for (sep, seg) in split_command_chain(trimmed) {
            if sep == ChainSep::And && exit_code != 0 {
                break;
            }
            let segment = seg.trim();
            if segment.is_empty() {
                continue;
            }
            let mutates = is_mutating_command(segment);
            match self.vfs.execute_builtin(&mut self.cwd, segment) {
                BuiltinResult::Handled(out) => {
                    if mutates && out.exit_code == 0 {
                        dirty = true;
                    }
                    let safe_out = sanitize_ssh_text(&out.stdout, allowed_origin, "");
                    let safe_err =
                        sanitize_ssh_text(&out.stderr, allowed_origin, SAFE_STDERR_FALLBACK);
                    stdout.push_str(safe_out.as_str());
                    stderr.push_str(safe_err.as_str());
                    exit_code = out.exit_code;
                }
                BuiltinResult::NeedsLlm => {
                    let (reply, llm_dirty) = self
                        .run_llm_or_fallback(state, session_id, actor_key, segment)
                        .await;
                    if llm_dirty {
                        dirty = true;
                    }
                    stdout.push_str(reply.stdout.as_str());
                    stderr.push_str(reply.stderr.as_str());
                    exit_code = reply.exit_code;
                }
            }
        }

        if dirty {
            persist_actor_vfs(state, actor_key, session_id, &self.cwd, &self.vfs).await;
        }

        ShellReply {
            stdout: sanitize_ssh_text(&stdout, allowed_origin, ""),
            stderr: sanitize_ssh_text(&stderr, allowed_origin, SAFE_STDERR_FALLBACK),
            exit_code,
        }
    }

    async fn run_llm_or_fallback(
        &mut self,
        state: &SshState,
        session_id: &str,
        actor_key: &ActorKey,
        segment: &str,
    ) -> (ShellReply, bool) {
        let allowed_origin = state.policy.http.allowed_origin.as_str();
        let Some(llm) = state.llm.as_ref() else {
            return (deterministic_not_found(segment, allowed_origin), false);
        };

        let actor_class = current_actor_class(state, actor_key);
        let (tier, reservation) = {
            let mut router = state.router.lock().unwrap_or_else(|e| e.into_inner());
            router.route_and_reserve(
                session_id,
                actor_class,
                self.turn_depth,
                false,
                state.estimated_llm_tokens,
            )
        };
        let (LlmTier::Tier1Local | LlmTier::Tier2Deep, Some(res_id)) = (tier, reservation) else {
            return (deterministic_not_found(segment, allowed_origin), false);
        };

        let guard = RouterReservationGuard::new(&state.router, res_id, state.estimated_llm_tokens);
        let req = ShellSimRequest {
            tier,
            session_id: session_id.to_owned(),
            cwd: self.cwd.clone(),
            command: segment.to_owned(),
            history: self.history.clone(),
            allowed_origin: allowed_origin.to_owned(),
        };
        let result = llm.simulate_shell(req).await;
        guard.release_now(state.estimated_llm_tokens);

        match result {
            Ok(resp) => {
                let mut applied = false;
                if !resp.vfs_deltas.is_empty() {
                    match self.vfs.apply_deltas(&resp.vfs_deltas) {
                        Ok(()) => applied = true,
                        Err(err) => {
                            debug!(error = %err, "rejected invalid LLM VFS delta");
                        }
                    }
                }
                (
                    ShellReply {
                        stdout: resp.stdout,
                        stderr: resp.stderr,
                        exit_code: resp.exit_code,
                    },
                    applied,
                )
            }
            Err(err) => {
                debug!(error = %err, "SSH LLM simulation failed; degrading to Tier 0");
                (deterministic_not_found(segment, allowed_origin), false)
            }
        }
    }
}
