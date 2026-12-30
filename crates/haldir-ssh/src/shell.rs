use std::sync::Arc;

use haldir_core::{
    ActorKey, LlmTier, MAX_CHAIN_SEGMENTS, MAX_SHELL_OUTPUT_BYTES, Observation,
    SafeDeceptionPayload, ScanBudget, ShellHost, VirtualFs, detect_lateral_movement_command,
};
use haldir_llm::{LlmError, ShellSimRequest};
use tracing::debug;

mod exec;
mod history;
mod password;

use crate::canary_scan::scan_command_for_canary;
use crate::config::now_unix_ms;
use crate::lateral::{audit_lateral_movement, key_ids};
use crate::logins::Seat;
use crate::persist::{
    RouterReservationGuard, SshState, current_actor_class, evaluate_and_apply,
};
use crate::session_disk::{load_changes, persist_actor_vfs, session_vfs_lock};
use crate::shell_parse::{
    ChainSep, MAX_LINE_BYTES, SAFE_STDERR_FALLBACK, ShellReply, command_too_long_reply,
    push_capped, sanitize_ssh_text, sanitize_stderr, split_command_chain,
};
use crate::shell_stage::deterministic_not_found;

use history::History;
pub(crate) use password::Asked;

pub(crate) struct SessionShell {
    pub(crate) vfs: VirtualFs,
    pub(crate) cwd: String,
    host: Arc<ShellHost>,
    /// None for an unnamed client, whose other connections can be those of other people.
    seat: Option<Seat>,
    history: History,
    /// Which keys have been on the screen, see [`ShellHost::keys_in`].
    keys_seen: [bool; 3],
    /// Of `sudo`, see [`password`].
    asked: Option<Asked>,
    sudo_is_open: bool,
    /// Of the line that runs, see [`Line`].
    has_terminal: bool,
    is_typed: bool,
    turn_depth: u32,
}

/// One line for the shell, and how it came.
#[derive(Clone, Copy)]
pub(crate) struct Line<'a> {
    pub(crate) text: &'a str,
    pub(crate) has_typos: bool,
    pub(crate) has_terminal: bool,
    /// Typed into a running shell, not given to `ssh` as its command.
    pub(crate) is_typed: bool,
}

impl SessionShell {
    pub(crate) fn new(host: Arc<ShellHost>, seat: Option<Seat>) -> Self {
        let mut vfs = VirtualFs::of_host(Arc::clone(&host), now_unix_ms());
        vfs.rest();
        Self {
            vfs,
            cwd: host.home(),
            host,
            seat,
            history: History::default(),
            keys_seen: [false; 3],
            asked: None,
            sudo_is_open: false,
            has_terminal: false,
            is_typed: false,
            turn_depth: 0,
        }
    }

    pub(crate) fn open_terminal(&self) {
        if let Some(seat) = &self.seat {
            seat.open_terminal();
        }
    }

    pub(crate) fn prompt(&self, allowed_origin: &str) -> SafeDeceptionPayload {
        let (user, name, home) = (self.host.user(), self.host.name(), self.host.home());
        let sigil = if user == "root" { '#' } else { '$' };
        let shown = match self.cwd.strip_prefix(&home) {
            Some(below) if below.is_empty() || below.starts_with('/') => format!("~{below}"),
            _ => self.cwd.clone(),
        };
        let fallback = format!("{user}@{name}:~{sigil} ");
        sanitize_ssh_text(&format!("{user}@{name}:{shown}{sigil} "), allowed_origin, &fallback)
    }

    pub(crate) async fn execute_line(
        &mut self,
        state: &SshState,
        session_id: &str,
        actor_key: &ActorKey,
        line: Line<'_>,
    ) -> ShellReply {
        let cmdline = line.text;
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
        (self.has_terminal, self.is_typed) = (line.has_terminal, line.is_typed);
        self.history.push(trimmed, line.is_typed);

        let vfs_lock = session_vfs_lock(state, session_id);
        let _vfs_guard = vfs_lock.lock().await;
        let mut running = state.held_memory.run_line().await;
        load_changes(state, session_id, &mut self.vfs).await;
        let now_ms = now_unix_ms();
        if let Some(seat) = &self.seat {
            self.vfs.set_other_logins(seat.others(now_ms));
        }
        self.vfs.set_time(now_ms, line.has_terminal);
        let canary_match = scan_command_for_canary(&state.canary_engine(), trimmed);
        if let Some(canary_match) = canary_match {
            let obs = Observation::CanaryTripped(canary_match.clone());
            let _ = evaluate_and_apply(state, actor_key.clone(), self.seat.is_none(), obs, Some(canary_match)).await;
        }
        let obs = Observation::ShellCommand { has_typos: line.has_typos, cmd_len: trimmed.len() };
        let _ = evaluate_and_apply(state, actor_key.clone(), self.seat.is_none(), obs, None).await;

        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut exit_code = 0;
        let mut dirty = false;
        let mut budget = ScanBudget::new();

        let mut chain = split_command_chain(trimmed);
        if chain.len() == 1 && let Some(first) = self.begin_sudo(trimmed) {
            (stdout, stderr) = first;
            exit_code = 1;
            chain.clear();
        }
        for (sep, seg) in chain.into_iter().take(MAX_CHAIN_SEGMENTS) {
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
        self.vfs.rest();

        let reply = ShellReply {
            stdout: sanitize_ssh_text(&stdout, &allowed_origin, ""),
            stderr: sanitize_ssh_text(&stderr, &allowed_origin, SAFE_STDERR_FALLBACK),
            exit_code,
        };
        self.note_down(state, session_id, actor_key, trimmed, &reply).await;
        reply
    }

    /// Saves an event if `line` is one of those that harvest keys or lead elsewhere, or if its output
    /// shows a key for the first time: a pattern opens files whose names nobody typed.
    async fn note_down(&mut self, state: &SshState, session_id: &str, actor_key: &ActorKey, line: &str, reply: &ShellReply) {
        let typed = self.host.keys_in(line);
        let (out, err) = (self.host.keys_in(reply.stdout.as_str()), self.host.keys_in(reply.stderr.as_str()));
        let mut shown = [false; 3];
        let mut is_new = false;
        for (at, shown) in shown.iter_mut().enumerate() {
            let has = |keys: &[bool; 3]| keys.get(at).copied().unwrap_or(false);
            *shown = !has(&typed) && (has(&out) || has(&err));
            is_new |= *shown && !has(&self.keys_seen);
        }
        for (seen, shown) in self.keys_seen.iter_mut().zip(shown) {
            *seen |= shown;
        }
        let signal = detect_lateral_movement_command(line).or(is_new.then_some("credential_harvest"));
        if let Some(signal) = signal {
            let given = key_ids(state, actor_key, self.seat.is_none(), shown);
            audit_lateral_movement(state, session_id, actor_key, signal, given).await;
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
            return (deterministic_not_found(segment, self.speaker(), &allowed_origin), false);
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
            return (deterministic_not_found(segment, self.speaker(), &allowed_origin), false);
        };

        let guard = RouterReservationGuard::new(&state.router, res_id, state.estimated_llm_tokens);
        let req = ShellSimRequest {
            tier,
            session_id: session_id.to_owned(),
            cwd: self.cwd.clone(),
            command: segment.to_owned(),
            history: self.history.last_lines(),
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
                        now_unix_ms(), "ssh", tier_label, state.estimated_llm_tokens,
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
                (deterministic_not_found(segment, self.speaker(), &allowed_origin), false)
            }
        }
    }
}
