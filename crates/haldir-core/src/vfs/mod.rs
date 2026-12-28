use std::collections::BTreeMap;

mod budget;
mod builtins_basic;
mod builtins_copy;
mod builtins_echo;
mod builtins_find;
mod builtins_ls;
mod builtins_mut;
mod builtins_os;
mod builtins_search;
mod builtins_sys;
mod builtins_text;
mod charset;
mod find_expr;
mod find_parse;
mod glob;
mod grep_options;
#[cfg(kani)]
pub mod kani_proofs;
mod metadata;
mod overlay;
mod parser;
mod path;
mod pipe;
mod regex;
mod regex_compile;
mod regex_parse;
mod seed;
mod seed_proc;
mod text_slice;
mod tree;
mod types;

pub use budget::ScanBudget;
pub use builtins_os::detect_lateral_movement_command;
pub use builtins_sys::app_service_status;
pub use types::{
    BuiltinResult, MAX_VFS_FILE_BYTES, MAX_VFS_INODES, MAX_VFS_OVERLAY_BYTES, MAX_VFS_PATH_DEPTH,
    ShellOutput, VfsDelta, VfsQuotaError, validate_overlay_write,
};

/// Maximum stdout/stderr bytes produced by any Tier 0 VFS builtin or pipeline stage (64 KiB).
pub const MAX_SHELL_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum chained shell command segments permitted per input line across VFS/SSH shells.
pub const MAX_CHAIN_SEGMENTS: usize = 16;

use overlay::{
    BaseEntry, EffectiveKind, OverlayEntry, OverlayState, effective_kind, ensure_parent_dirs,
    read_file_in, remove_recursive,
};
use parser::{ok_output, tokenize_command, truncate_utf8_in_place};
use path::{DEFAULT_HOME, normalize_vfs_path, path_depth};
use pipe::split_pipeline;
use seed::build_ubuntu_base;

/// Copy-on-Write stateful virtual filesystem supporting realistic Ubuntu/Debian deception sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualFs {
    pub(in crate::vfs) base: BTreeMap<String, BaseEntry>,
    pub(in crate::vfs) overlay: OverlayState,
}

impl VirtualFs {
    /// Seeds a read-only Ubuntu 24.04 LTS base tree embedding `canary_env_secret` in
    /// `/srv/app/.env` and `semantic_readme_nonce` in `/srv/app/README.md`.
    pub fn with_ubuntu_seed(canary_env_secret: &str, semantic_readme_nonce: &str) -> Self {
        Self {
            base: build_ubuntu_base(canary_env_secret, semantic_readme_nonce),
            overlay: OverlayState::new(),
        }
    }

    pub fn overlay_inode_count(&self) -> usize {
        self.overlay.entries.len()
    }

    pub const fn overlay_bytes(&self) -> usize {
        self.overlay.total_bytes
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

    /// Exports the mutable overlay as a deterministic replayable sequence of [`VfsDelta`] records.
    pub fn export_overlay(&self) -> Vec<VfsDelta> {
        let mut removes = Vec::new();
        let mut mkdirs = Vec::new();
        let mut writes = Vec::new();

        for (path, entry) in &self.overlay.entries {
            match entry {
                OverlayEntry::Tombstone => removes.push(VfsDelta::Remove { path: path.clone() }),
                OverlayEntry::Dir => {
                    if matches!(self.base.get(path), Some(BaseEntry::File(_))) {
                        removes.push(VfsDelta::Remove { path: path.clone() });
                    }
                    mkdirs.push((path_depth(path), path.clone()));
                }
                OverlayEntry::File(content) => {
                    if matches!(self.base.get(path), Some(BaseEntry::Dir)) {
                        removes.push(VfsDelta::Remove { path: path.clone() });
                    }
                    writes.push(VfsDelta::WriteFile {
                        path: path.clone(),
                        content: content.clone(),
                    });
                }
            }
        }

        mkdirs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut deltas = Vec::with_capacity(
            removes
                .len()
                .saturating_add(mkdirs.len())
                .saturating_add(writes.len()),
        );
        deltas.extend(removes);
        deltas.extend(mkdirs.into_iter().map(|(_, path)| VfsDelta::Mkdir { path }));
        deltas.extend(writes);
        deltas
    }

    /// Atomically validates and applies a slice of [`VfsDelta`] records onto the overlay.
    ///
    /// If any delta violates a path or quota constraint, `self` is left completely unchanged.
    pub fn apply_deltas(&mut self, deltas: &[VfsDelta]) -> Result<(), VfsQuotaError> {
        let mut working = self.overlay.clone();
        for delta in deltas {
            match delta {
                VfsDelta::Mkdir { path } => {
                    let norm = normalize_vfs_path("/", path)?;
                    if norm == "/" {
                        continue;
                    }
                    ensure_parent_dirs(&self.base, &mut working, &norm)?;
                    if matches!(
                        effective_kind(&self.base, &working, &norm),
                        Some(EffectiveKind::File)
                    ) {
                        return Err(VfsQuotaError::InvalidOperation { path: norm });
                    }
                    working.insert_dir(norm.clone(), path_depth(&norm))?;
                }
                VfsDelta::WriteFile { path, content } => {
                    let norm = normalize_vfs_path("/", path)?;
                    if norm == "/" {
                        return Err(VfsQuotaError::InvalidOperation { path: norm });
                    }
                    let depth = path_depth(&norm);
                    // Validate file size before mutating parent directories.
                    if content.len() > MAX_VFS_FILE_BYTES {
                        return Err(VfsQuotaError::FileTooLarge {
                            len: content.len(),
                            max: MAX_VFS_FILE_BYTES,
                        });
                    }
                    ensure_parent_dirs(&self.base, &mut working, &norm)?;
                    if matches!(
                        effective_kind(&self.base, &working, &norm),
                        Some(EffectiveKind::Dir)
                    ) {
                        return Err(VfsQuotaError::InvalidOperation { path: norm });
                    }
                    working.write_file(norm, content.clone(), depth)?;
                }
                VfsDelta::Remove { path } => {
                    let norm = normalize_vfs_path("/", path)?;
                    if norm == "/" {
                        return Err(VfsQuotaError::InvalidOperation { path: norm });
                    }
                    remove_recursive(&self.base, &mut working, &norm)?;
                }
            }
        }
        self.overlay = working;
        Ok(())
    }

    /// Evaluates a shell command line using deterministic Tier 0 builtins without executing OS commands.
    pub fn execute_builtin(&mut self, cwd: &mut String, cmdline: &str) -> BuiltinResult {
        self.execute_builtin_with_home(cwd, DEFAULT_HOME, cmdline, &mut ScanBudget::new())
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
        let safe_cwd = normalize_vfs_path("/", cwd).unwrap_or_else(|_| DEFAULT_HOME.to_owned());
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

        let Ok(parsed) = tokenize_command(trimmed, home) else {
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
        let out = match cmd {
            "pwd" => ok_output(&format!("{cwd}\n")),
            "whoami" => ok_output("deploy\n"),
            "id" => ok_output("uid=1000(deploy) gid=1000(deploy) groups=1000(deploy),27(sudo)\n"),
            "uname" => self.cmd_uname(args),
            "env" => ok_output(&format!(
                "USER=deploy\nLOGNAME=deploy\nHOME=/home/deploy\nPWD={cwd}\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nLANG=C.UTF-8\n"
            )),
            "ps" => ok_output(
                "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n\
root           1  0.0  0.1  21420  9216 ?        Ss   08:11   0:01 /sbin/init\n\
root         612  0.0  0.1  15428  8192 ?        Ss   08:12   0:00 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\n\
deploy      1088  0.0  0.4 184220 34816 ?        Ssl  08:12   0:04 /srv/app/billing-svc --port 8080\n\
deploy      2190  0.0  0.0   9216  4096 pts/0    Ss   09:44   0:00 -bash\n\
deploy      2241  0.0  0.0  11392  3968 pts/0    R+   09:46   0:00 ps aux\n",
            ),
            "ls" => self.cmd_ls(cwd, args, budget),
            "cat" => self.cmd_cat(cwd, args, stdin),
            "echo" => ok_output(&builtins_echo::render_echo(args)),
            "grep" => self.cmd_grep(cwd, args, stdin, budget),
            "find" => self.cmd_find(cwd, args, budget),
            "head" => self.cmd_head(cwd, args, stdin, budget),
            "tail" => self.cmd_tail(cwd, args, stdin, budget),
            "wc" => self.cmd_wc(cwd, args, stdin, budget),
            "hostname" | "sudo" | "ss" | "netstat" | "ip" | "ssh" | "scp" | "psql" | "mysql"
            | "redis-cli" | "nc" => self.dispatch_os_builtin(cmd, args),
            _ => return None,
        };
        Some(out)
    }
}
