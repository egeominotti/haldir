use std::collections::BTreeMap;
use std::sync::Arc;

use crate::Moment;

mod access;
mod budget;
mod builtins_basic;
mod builtins_copy;
mod builtins_date;
mod builtins_echo;
mod builtins_find;
mod builtins_ls;
mod builtins_mut;
mod builtins_net;
mod builtins_os;
mod builtins_ps;
mod builtins_search;
mod builtins_sys;
mod builtins_systemctl;
mod builtins_text;
mod builtins_units;
mod builtins_usage;
mod builtins_who;
mod charset;
mod clock;
mod deltas;
mod find_expr;
mod find_parse;
mod glob;
mod grep_options;
mod host;
#[cfg(kani)]
pub mod kani_proofs;
mod kernel;
mod logins;
mod metadata;
mod overlay;
mod parser;
mod path;
mod pipe;
mod regex;
mod regex_compile;
mod regex_parse;
mod seed;
mod seed_key;
mod seed_log;
mod seed_proc;
mod seed_users;
mod text_slice;
mod tree;
mod types;

pub use budget::ScanBudget;
pub use builtins_os::detect_lateral_movement_command;
pub use host::{ShellHost, Visit};
pub use logins::Login;
pub use types::{
    BuiltinResult, MAX_VFS_FILE_BYTES, MAX_VFS_INODES, MAX_VFS_NAME_BYTES, MAX_VFS_OVERLAY_BYTES,
    MAX_VFS_PATH_BYTES, MAX_VFS_PATH_DEPTH, ShellOutput, VfsDelta, VfsQuotaError, validate_overlay_write,
};

/// Maximum stdout/stderr bytes produced by any Tier 0 VFS builtin or pipeline stage (64 KiB).
pub const MAX_SHELL_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum chained shell command segments permitted per input line across VFS/SSH shells.
pub const MAX_CHAIN_SEGMENTS: usize = 16;

use host::SAMPLE_NOW;
use logins::Session;
use overlay::{BaseEntry, OverlayState, read_file_in};
use parser::{err_output, ok_output, tokenize_command, truncate_utf8_in_place};
use path::{normalize_vfs_path, path_depth};
use pipe::split_pipeline;
use seed::build_ubuntu_base;

/// Copy-on-Write stateful virtual filesystem supporting realistic Ubuntu/Debian deception sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualFs {
    pub(in crate::vfs) base: BTreeMap<String, BaseEntry>,
    pub(in crate::vfs) overlay: OverlayState,
    pub(in crate::vfs) host: Arc<ShellHost>,
    now: Moment,
    now_ms: u64,
    has_terminal: bool,
    others: Vec<Login>,
    /// All sessions until `now`, see [`ShellHost::sessions`].
    sessions: Vec<Session>,
    /// When the last line was added to the login log.
    log_written: Moment,
}

/// What a command costs whose output is put together from many parts, as if it had read that much.
const REPORT_COST: usize = 4_096;

impl VirtualFs {
    /// The disk of `host` as a session finds it at `now_ms`.
    pub fn of_host(host: Arc<ShellHost>, now_ms: u64) -> Self {
        let mut vfs = Self {
            base: build_ubuntu_base(&host),
            overlay: OverlayState::new(host.login),
            now: host.login,
            now_ms,
            log_written: host.login,
            host,
            has_terminal: false,
            others: Vec::new(),
            sessions: Vec::new(),
        };
        vfs.set_time(now_ms, false);
        vfs
    }

    /// A fixed sample of an Ubuntu 24.04 machine, for tests and the simulator. It carries
    /// `canary_env_secret` in `/srv/app/.env` and `semantic_readme_nonce` in `/srv/app/README.md`.
    pub fn with_ubuntu_seed(canary_env_secret: &str, semantic_readme_nonce: &str) -> Self {
        let host = Arc::new(ShellHost::sample(canary_env_secret, semantic_readme_nonce));
        let mut vfs = Self::of_host(host, SAMPLE_NOW.secs() * 1_000);
        vfs.set_time(SAMPLE_NOW.secs() * 1_000, true);
        vfs
    }

    pub fn overlay_inode_count(&self) -> usize {
        self.overlay.entries.len()
    }

    /// Bytes of the changed files and of the names of all new entries.
    pub fn overlay_bytes(&self) -> usize {
        self.overlay.content_bytes.saturating_add(self.overlay.name_bytes())
    }

    pub fn max_overlay_depth(&self) -> usize {
        self.overlay
            .entries
            .keys()
            .map(|p| path_depth(p))
            .max()
            .unwrap_or(0)
    }

    /// Reads a file from the effective copy-on-write view, honoring tombstones.
    pub fn read_file(&self, path: &str) -> Option<&str> {
        let normalized = normalize_vfs_path("/", path).ok()?;
        read_file_in(&self.base, &self.overlay, &normalized)
    }

    /// Evaluates a shell command line using deterministic Tier 0 builtins without executing OS commands.
    pub fn execute_builtin(&mut self, cwd: &mut String, cmdline: &str) -> BuiltinResult {
        let home = self.host.home();
        self.execute_builtin_with_home(cwd, &home, cmdline, &mut ScanBudget::new())
    }

    /// Like [`execute_builtin`](Self::execute_builtin) for a session user whose home directory,
    /// for `~` and a plain `cd`, is `home`. Commands typed on one line must share its `budget`.
    pub fn execute_builtin_with_home(
        &mut self,
        cwd: &mut String,
        home: &str,
        cmdline: &str,
        budget: &mut ScanBudget,
    ) -> BuiltinResult {
        let safe_cwd = normalize_vfs_path("/", cwd).unwrap_or_else(|_| home.to_owned());
        if *cwd != safe_cwd {
            *cwd = safe_cwd;
        }

        let trimmed = cmdline.trim();
        if trimmed.is_empty() {
            return BuiltinResult::Handled(ok_output(""));
        }

        let Ok(stages) = split_pipeline(trimmed) else {
            return BuiltinResult::NeedsLlm;
        };
        if stages.len() > 1 {
            return self.execute_pipeline(cwd, home, &stages, budget);
        }

        let Ok(parsed) = tokenize_command(trimmed, home, &self.host) else {
            return BuiltinResult::NeedsLlm;
        };
        let words = self.expand_words(cwd, &parsed.words, budget);
        let Some((cmd, args)) = words.split_first() else {
            return BuiltinResult::Handled(ok_output(""));
        };

        if parsed.redirect.is_some() && cmd != "echo" {
            return BuiltinResult::NeedsLlm;
        }

        if parsed.redirect.is_none()
            && cmd != "sudo"
            && let Some(mut out) = self.dispatch_pure_builtin(cwd, cmd, args, None, budget)
        {
            truncate_utf8_in_place(&mut out.stdout, MAX_SHELL_OUTPUT_BYTES);
            truncate_utf8_in_place(&mut out.stderr, MAX_SHELL_OUTPUT_BYTES);
            return BuiltinResult::Handled(out);
        }

        let mut out = match cmd.as_str() {
            "cd" => self.cmd_cd(cwd, home, args),
            "echo" => self.cmd_echo(cwd, args, parsed.redirect.as_ref()),
            "mkdir" => self.cmd_mkdir(cwd, args),
            "touch" => self.cmd_touch(cwd, args),
            "rm" => self.cmd_rm(cwd, args),
            "cp" => self.cmd_cp(cwd, args, budget),
            "mv" => self.cmd_mv(cwd, args, budget),
            "sudo" if parsed.redirect.is_none() => self.cmd_sudo_mut(cwd, args, budget),
            _ => return BuiltinResult::NeedsLlm,
        };
        truncate_utf8_in_place(&mut out.stdout, MAX_SHELL_OUTPUT_BYTES);
        truncate_utf8_in_place(&mut out.stderr, MAX_SHELL_OUTPUT_BYTES);

        BuiltinResult::Handled(out)
    }

    fn dispatch_pure_builtin(
        &self,
        cwd: &str,
        cmd: &str,
        args: &[String],
        stdin: Option<&str>,
        budget: &mut ScanBudget,
    ) -> Option<ShellOutput> {
        if matches!(cmd, "w" | "who" | "uptime" | "last" | "ps" | "ss" | "netstat" | "systemctl" | "df" | "free" | "date") && !budget.spend(REPORT_COST) {
            return Some(ok_output(""));
        }
        let out = match cmd {
            "pwd" => ok_output(&format!("{cwd}\n")),
            "whoami" => ok_output(&format!("{}\n", self.host.user)),
            "id" => self.cmd_id(args),
            "uname" => self.cmd_uname(args),
            "env" => ok_output(&(self.environment(cwd) + "_=/usr/bin/env\n")),
            "w" => self.cmd_w(args),
            "who" => self.cmd_who(args),
            "uptime" => self.cmd_uptime(args),
            "last" => self.cmd_last(args),
            "date" => return self.cmd_date(args, budget),
            "df" => return self.cmd_df(cwd, args),
            "free" => return self.cmd_free(args),
            "ps" => self.cmd_ps(args),
            "systemctl" => return self.cmd_systemctl(args),
            "ls" => self.cmd_ls(cwd, args, budget),
            "cat" => self.cmd_cat(cwd, args, stdin),
            "echo" => ok_output(&builtins_echo::render_echo(args)),
            "grep" => self.cmd_grep(cwd, args, stdin, budget),
            "find" => self.cmd_find(cwd, args, budget),
            "head" => self.cmd_head(cwd, args, stdin, budget),
            "tail" => self.cmd_tail(cwd, args, stdin, budget),
            "wc" => self.cmd_wc(cwd, args, stdin, budget),
            "hostname" => self.cmd_hostname(args),
            "sudo" => self.cmd_sudo(cwd, args, budget),
            "ss" => self.cmd_ss(args),
            "netstat" => self.cmd_netstat(args),
            "ip" => self.cmd_ip(args),
            "ssh" => self.cmd_ssh(args),
            "scp" => self.cmd_scp(args),
            "psql" => self.cmd_psql(args),
            "mysql" => self.cmd_mysql(args),
            "redis-cli" => err_output("NOAUTH Authentication required.\n"),
            "nc" => self.cmd_nc(args),
            _ => return None,
        };
        Some(out)
    }
}
