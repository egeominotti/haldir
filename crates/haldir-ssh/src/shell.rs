use haldir_core::{ActorKey, BuiltinResult, LlmTier, Observation, ShellOutput, VirtualFs};
use haldir_llm::ShellSimRequest;
use tracing::debug;

use crate::persist::{
    SshState, current_actor_class, evaluate_and_apply, persist_actor_vfs, scan_command_for_canary,
};
use crate::shell_parse::{
    ChainSep, PtyInputResult, PtyLineBuffer, deterministic_not_found, is_mutating_command,
    split_command_chain,
};

pub(crate) use crate::shell_parse::format_pty_crlf;

const MAX_HISTORY_ITEMS: usize = 16;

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

    pub(crate) fn prompt(&self) -> String {
        let display_cwd = if self.cwd == "/home/deploy" {
            "~".to_owned()
        } else {
            self.cwd.clone()
        };
        format!("deploy@prod-app-01:{display_cwd}$ ")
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
    ) -> ShellOutput {
        let trimmed = cmdline.trim();
        if trimmed.is_empty() {
            return ShellOutput {
                stdout: String::new(),
                stderr: String::new(),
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
                    stdout.push_str(&out.stdout);
                    stderr.push_str(&out.stderr);
                    exit_code = out.exit_code;
                }
                BuiltinResult::NeedsLlm => {
                    let (out, llm_dirty) = self
                        .run_llm_or_fallback(state, session_id, actor_key, segment)
                        .await;
                    if llm_dirty {
                        dirty = true;
                    }
                    stdout.push_str(&out.stdout);
                    stderr.push_str(&out.stderr);
                    exit_code = out.exit_code;
                }
            }
        }

        if dirty {
            persist_actor_vfs(state, actor_key, session_id, &self.cwd, &self.vfs).await;
        }

        ShellOutput {
            stdout,
            stderr,
            exit_code,
        }
    }

    async fn run_llm_or_fallback(
        &mut self,
        state: &SshState,
        session_id: &str,
        actor_key: &ActorKey,
        segment: &str,
    ) -> (ShellOutput, bool) {
        let Some(llm) = state.llm.as_ref() else {
            return (deterministic_not_found(segment), false);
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
            return (deterministic_not_found(segment), false);
        };

        let req = ShellSimRequest {
            tier,
            session_id: session_id.to_owned(),
            cwd: self.cwd.clone(),
            command: segment.to_owned(),
            history: self.history.clone(),
            allowed_origin: state.policy.http.allowed_origin.clone(),
        };
        let result = llm.simulate_shell(req).await;
        {
            let mut router = state.router.lock().unwrap_or_else(|e| e.into_inner());
            router.release(res_id, state.estimated_llm_tokens);
        }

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
                    ShellOutput {
                        stdout: resp.stdout.as_str().to_owned(),
                        stderr: resp.stderr.as_str().to_owned(),
                        exit_code: resp.exit_code,
                    },
                    applied,
                )
            }
            Err(err) => {
                debug!(error = %err, "SSH LLM simulation failed; degrading to Tier 0");
                (deterministic_not_found(segment), false)
            }
        }
    }
}
