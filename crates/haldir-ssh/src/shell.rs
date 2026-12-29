use haldir_core::{
    ActorKey, LlmTier, MAX_CHAIN_SEGMENTS, MAX_SHELL_OUTPUT_BYTES, Observation,
    SafeDeceptionPayload, ScanBudget, VirtualFs,
};
use haldir_llm::{LlmError, ShellSimRequest};
use tracing::debug;

mod exec;

use crate::canary_scan::scan_command_for_canary;
use crate::lateral::audit_lateral_movement;
use crate::persist::{
    RouterReservationGuard, SshState, current_actor_class, evaluate_and_apply, load_actor_vfs,
    persist_actor_vfs, session_vfs_lock,
};
use crate::shell_parse::{
    ChainSep, MAX_LINE_BYTES, SAFE_STDERR_FALLBACK, ShellReply, command_too_long_reply,
    push_capped, sanitize_ssh_text, sanitize_stderr, split_command_chain,
};
use crate::shell_stage::{command_name, deterministic_not_found};

const DEFAULT_USERNAME: &str = "deploy";
const MAX_USERNAME_LEN: usize = 32;
const MAX_HISTORY_ITEMS: usize = 16;
const SAFE_PROMPT_FALLBACK: &str = "deploy@prod-app-01:~$ ";

pub(crate) struct SessionShell {
    pub(crate) vfs: VirtualFs,
    pub(crate) cwd: String,
    is_unnamed: bool,
    username: String,
    history: Vec<String>,
    turn_depth: u32,
}

impl SessionShell {
    pub(crate) fn new(vfs: VirtualFs, is_unnamed: bool) -> Self {
        Self {
            vfs,
            cwd: "/home/deploy".to_owned(),
            is_unnamed,
            username: DEFAULT_USERNAME.to_owned(),
            history: Vec::with_capacity(MAX_HISTORY_ITEMS),
            turn_depth: 0,
        }
    }

    pub(crate) fn set_username(&mut self, raw: &str) {
        self.username = sanitize_username(raw);
        self.cwd = self.home_dir().to_owned();
    }

    fn home_dir(&self) -> &'static str {
        if self.username == "root" { "/root" } else { "/home/deploy" }
    }

    pub(crate) fn prompt(&self, allowed_origin: &str) -> SafeDeceptionPayload {
        let display_cwd = if self.cwd == self.home_dir() {
            "~"
        } else {
            self.cwd.as_str()
        };
        let sigil = if self.username == "root" { '#' } else { '$' };
        let raw = format!("{}@prod-app-01:{display_cwd}{sigil} ", self.username);
        sanitize_ssh_text(&raw, allowed_origin, SAFE_PROMPT_FALLBACK)
    }

    pub(crate) async fn execute_line(
        &mut self,
        state: &SshState,
        session_id: &str,
        actor_key: &ActorKey,
        cmdline: &str,
        has_typos: bool,
    ) -> ShellReply {
        let allowed_origin = state.policy().http.allowed_origin.clone();
        if cmdline.len() > MAX_LINE_BYTES {
            return command_too_long_reply(&allowed_origin);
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
        if self.history.len() >= MAX_HISTORY_ITEMS { self.history.remove(0); }
        self.history.push(trimmed.to_owned());

        let vfs_lock = session_vfs_lock(state, session_id);
        let _vfs_guard = vfs_lock.lock().await;
        let mut running = state.held_memory.run_line().await;
        if state.store.is_some() {
            self.vfs = load_actor_vfs(state, session_id).await;
        }
        let canary_match = scan_command_for_canary(&state.canary_engine(), trimmed);
        if let Some(canary_match) = canary_match {
            let obs = Observation::CanaryTripped(canary_match.clone());
            let _ = evaluate_and_apply(state, actor_key.clone(), self.is_unnamed, obs, Some(canary_match)).await;
        }
        let obs = Observation::ShellCommand { has_typos, cmd_len: trimmed.len() };
        let _ = evaluate_and_apply(state, actor_key.clone(), self.is_unnamed, obs, None).await;
        audit_lateral_movement(state, session_id, actor_key, trimmed).await;

        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut exit_code = 0;
        let mut dirty = false;
        let mut budget = ScanBudget::new();

        for (sep, seg) in split_command_chain(trimmed).into_iter().take(MAX_CHAIN_SEGMENTS) {
            if (sep == ChainSep::And && exit_code != 0) || (sep == ChainSep::Or && exit_code == 0) {
                continue;
            }
            let segment = seg.trim();
            if segment.is_empty() {
                continue;
            }
            let capped = if let Some(run) = self.run_local(segment, &allowed_origin, &mut budget) {
                dirty |= run.wrote;
                exit_code = run.exit_code;
                budget.check(&run.stdout);
                budget.check(&run.stderr);
                let safe_out = sanitize_ssh_text(&run.stdout, &allowed_origin, "");
                let safe_err = sanitize_stderr(&run.stderr, &allowed_origin);
                !push_capped(&mut stdout, safe_out.as_str(), MAX_SHELL_OUTPUT_BYTES)
                    || !push_capped(&mut stderr, &safe_err, MAX_SHELL_OUTPUT_BYTES)
            } else {
                // Another line may run while this one waits for the model.
                drop(running.take());
                let (reply, llm_dirty) =
                    self.run_llm_or_fallback(state, session_id, actor_key, segment).await;
                running = state.held_memory.run_line().await;
                dirty |= llm_dirty;
                exit_code = reply.exit_code;
                !push_capped(&mut stdout, reply.stdout.as_str(), MAX_SHELL_OUTPUT_BYTES)
                    || !push_capped(&mut stderr, reply.stderr.as_str(), MAX_SHELL_OUTPUT_BYTES)
            };
            if capped
                || !budget.may_check_more()
                || stdout.len() >= MAX_SHELL_OUTPUT_BYTES
                || stderr.len() >= MAX_SHELL_OUTPUT_BYTES
            {
                break;
            }
        }

        if dirty {
            persist_actor_vfs(state, actor_key, session_id, &self.cwd, &self.vfs).await;
        }
        if state.store.is_some() {
            // The next line loads them again; another session may have changed them by then.
            self.vfs.discard_changes();
        }

        ShellReply {
            stdout: sanitize_ssh_text(&stdout, &allowed_origin, ""),
            stderr: sanitize_ssh_text(&stderr, &allowed_origin, SAFE_STDERR_FALLBACK),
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
        let allowed_origin = state.policy().http.allowed_origin.clone();
        let Some(llm) = state.llm.as_ref() else {
            return (deterministic_not_found(segment, &allowed_origin), false);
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
            return (deterministic_not_found(segment, &allowed_origin), false);
        };

        let guard = RouterReservationGuard::new(&state.router, res_id, state.estimated_llm_tokens);
        let req = ShellSimRequest {
            tier,
            session_id: session_id.to_owned(),
            cwd: self.cwd.clone(),
            command: segment.to_owned(),
            history: self.history.clone(),
            allowed_origin: allowed_origin.clone(),
        };
        let result = llm.simulate_shell(req).await;
        // A call that was not sent costs nothing. A tier 2 that is not configured, or whose circuit
        // is open, still counts it: only a used-up tier 2 budget moves the session on to tier 1.
        let unsent = matches!(
            result,
            Err(LlmError::InputTooLarge { .. } | LlmError::CircuitOpen { tier: LlmTier::Tier1Local })
        );
        guard.release_now(if unsent { 0 } else { state.estimated_llm_tokens });

        match result {
            Ok(resp) => {
                let tier_label = match tier {
                    LlmTier::Tier1Local => "tier1",
                    LlmTier::Tier2Deep => "tier2",
                    LlmTier::Tier0Deterministic => "tier0",
                };
                metrics::counter!("haldir_llm_calls_total", "surface" => "ssh", "tier" => tier_label).increment(1);
                if let Some(st) = state.store.as_ref() {
                    let _ = st.record_llm_call_async(
                        crate::config::now_unix_ms(), "ssh", tier_label, state.estimated_llm_tokens,
                    ).await;
                }
                let mut applied = false;
                if !resp.vfs_deltas.is_empty() {
                    match self.vfs.apply_deltas(&resp.vfs_deltas) {
                        Ok(()) => applied = true,
                        Err(err) => debug!(error = %err, "rejected invalid LLM VFS delta"),
                    }
                }
                (ShellReply { stdout: resp.stdout, stderr: resp.stderr, exit_code: resp.exit_code }, applied)
            }
            Err(err) => {
                debug!(error = %err, "SSH LLM simulation failed; degrading to Tier 0");
                (deterministic_not_found(segment, &allowed_origin), false)
            }
        }
    }

    fn execute_persona_builtin(&mut self, segment: &str) -> Option<String> {
        let mut args = segment.split_whitespace().skip(1);
        let arg1 = args.next();
        let arg2 = args.next();
        match command_name(segment).as_str() {
            "whoami" => Some(format!("{}\n", self.username)),
            "id" => Some(self.render_id(arg1)),
            "env" => Some(self.render_env()),
            "cd" if self.username == "root"
                && arg2.is_none()
                && matches!(arg1, None | Some("~")) =>
            {
                self.cwd = "/root".to_owned();
                Some(String::new())
            }
            _ => None,
        }
    }

    fn render_env(&self) -> String {
        format!(
            "USER={u}\nLOGNAME={u}\nHOME={home}\nPWD={cwd}\nSHELL=/bin/bash\n\
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nLANG=C.UTF-8\n",
            u = self.username,
            home = self.home_dir(),
            cwd = self.cwd,
        )
    }

    fn render_id(&self, arg: Option<&str>) -> String {
        match (arg, self.username == "root") {
            (Some("-u"), true) => "0\n".to_owned(),
            (Some("-u"), false) => "1000\n".to_owned(),
            (Some("-un"), _) => format!("{}\n", self.username),
            (_, true) => "uid=0(root) gid=0(root) groups=0(root)\n".to_owned(),
            (_, false) => format!(
                "uid=1000({u}) gid=1000({u}) groups=1000({u}),27(sudo)\n",
                u = self.username
            ),
        }
    }
}

fn sanitize_username(raw: &str) -> String {
    let valid = !raw.is_empty()
        && raw.len() <= MAX_USERNAME_LEN
        && !matches!(raw, "." | "..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid { raw.to_owned() } else { DEFAULT_USERNAME.to_owned() }
}
