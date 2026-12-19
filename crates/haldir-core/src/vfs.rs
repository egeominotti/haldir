use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum mutable overlay entries (files, directories, and base tombstones) per session.
pub const MAX_VFS_INODES: usize = 256;
/// Maximum byte length of a single file stored in the mutable overlay (64 KiB).
pub const MAX_VFS_FILE_BYTES: usize = 65_536;
/// Maximum aggregate byte length across all mutable overlay files (1 MiB).
pub const MAX_VFS_OVERLAY_BYTES: usize = 1_048_576;
/// Maximum directory depth allowed for any normalized VFS path.
pub const MAX_VFS_PATH_DEPTH: usize = 16;

/// Serializable mutation record persisted by `haldir-storage` and returned by `haldir-llm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum VfsDelta {
    WriteFile { path: String, content: String },
    Mkdir { path: String },
    Remove { path: String },
}

/// Quota or path validation error returned when mutating [`VirtualFs`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VfsQuotaError {
    #[error("inode quota exceeded (max {max})")]
    InodeLimitExceeded { max: usize },
    #[error("file size quota exceeded: {len} bytes (max {max})")]
    FileTooLarge { len: usize, max: usize },
    #[error("total overlay byte quota exceeded: {total} bytes (max {max})")]
    OverlayTooLarge { total: usize, max: usize },
    #[error("path depth quota exceeded: {depth} (max {max})")]
    PathDepthExceeded { depth: usize, max: usize },
    #[error("invalid path: {path}")]
    InvalidPath { path: String },
    #[error("invalid operation on path: {path}")]
    InvalidOperation { path: String },
}

/// Output produced by a Tier 0 deterministic shell builtin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

/// Result of routing a shell command through [`VirtualFs::execute_builtin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuiltinResult {
    Handled(ShellOutput),
    NeedsLlm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BaseEntry {
    File(String),
    Dir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OverlayEntry {
    File(String),
    Dir,
    Tombstone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectiveKind {
    File,
    Dir,
}

/// Pure checked quota validator for overlay file writes.
///
/// Returns `Ok((next_inodes, next_overlay_bytes))` only when every VFS cap is satisfied
/// without integer overflow or underflow.
pub const fn validate_overlay_write(
    inodes: usize,
    old_file_bytes: usize,
    new_file_bytes: usize,
    current_overlay_bytes: usize,
    depth: usize,
    is_new_inode: bool,
) -> Result<(usize, usize), VfsQuotaError> {
    if depth > MAX_VFS_PATH_DEPTH {
        return Err(VfsQuotaError::PathDepthExceeded {
            depth,
            max: MAX_VFS_PATH_DEPTH,
        });
    }
    if new_file_bytes > MAX_VFS_FILE_BYTES {
        return Err(VfsQuotaError::FileTooLarge {
            len: new_file_bytes,
            max: MAX_VFS_FILE_BYTES,
        });
    }
    let next_inodes = if is_new_inode {
        let Some(next) = inodes.checked_add(1) else {
            return Err(VfsQuotaError::InodeLimitExceeded {
                max: MAX_VFS_INODES,
            });
        };
        if next > MAX_VFS_INODES {
            return Err(VfsQuotaError::InodeLimitExceeded {
                max: MAX_VFS_INODES,
            });
        }
        next
    } else {
        if inodes > MAX_VFS_INODES {
            return Err(VfsQuotaError::InodeLimitExceeded {
                max: MAX_VFS_INODES,
            });
        }
        inodes
    };
    let Some(base_bytes) = current_overlay_bytes.checked_sub(old_file_bytes) else {
        return Err(VfsQuotaError::OverlayTooLarge {
            total: current_overlay_bytes,
            max: MAX_VFS_OVERLAY_BYTES,
        });
    };
    let Some(next_bytes) = base_bytes.checked_add(new_file_bytes) else {
        return Err(VfsQuotaError::OverlayTooLarge {
            total: usize::MAX,
            max: MAX_VFS_OVERLAY_BYTES,
        });
    };
    if next_bytes > MAX_VFS_OVERLAY_BYTES {
        return Err(VfsQuotaError::OverlayTooLarge {
            total: next_bytes,
            max: MAX_VFS_OVERLAY_BYTES,
        });
    }
    Ok((next_inodes, next_bytes))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OverlayState {
    entries: BTreeMap<String, OverlayEntry>,
    total_bytes: usize,
}

impl OverlayState {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            total_bytes: 0,
        }
    }

    fn insert_dir(&mut self, path: String, depth: usize) -> Result<(), VfsQuotaError> {
        if depth > MAX_VFS_PATH_DEPTH {
            return Err(VfsQuotaError::PathDepthExceeded {
                depth,
                max: MAX_VFS_PATH_DEPTH,
            });
        }
        if let Some(existing) = self.entries.get(&path) {
            if matches!(existing, OverlayEntry::File(_)) {
                return Err(VfsQuotaError::InvalidOperation { path });
            }
            if matches!(existing, OverlayEntry::Dir) {
                return Ok(());
            }
            self.entries.insert(path, OverlayEntry::Dir);
            return Ok(());
        }
        let next_inodes = self
            .entries
            .len()
            .checked_add(1)
            .ok_or(VfsQuotaError::InodeLimitExceeded {
                max: MAX_VFS_INODES,
            })?;
        if next_inodes > MAX_VFS_INODES {
            return Err(VfsQuotaError::InodeLimitExceeded {
                max: MAX_VFS_INODES,
            });
        }
        self.entries.insert(path, OverlayEntry::Dir);
        Ok(())
    }

    fn write_file(
        &mut self,
        path: String,
        content: String,
        depth: usize,
    ) -> Result<(), VfsQuotaError> {
        let (old_bytes, is_new_inode) = match self.entries.get(&path) {
            Some(OverlayEntry::File(old)) => (old.len(), false),
            Some(OverlayEntry::Tombstone) => (0, false),
            Some(OverlayEntry::Dir) => return Err(VfsQuotaError::InvalidOperation { path }),
            None => (0, true),
        };
        let (_next_inodes, next_bytes) = validate_overlay_write(
            self.entries.len(),
            old_bytes,
            content.len(),
            self.total_bytes,
            depth,
            is_new_inode,
        )?;
        self.entries.insert(path, OverlayEntry::File(content));
        self.total_bytes = next_bytes;
        Ok(())
    }

    fn remove_entry(
        &mut self,
        path: &str,
        exists_in_base: bool,
        depth: usize,
    ) -> Result<(), VfsQuotaError> {
        if depth > MAX_VFS_PATH_DEPTH {
            return Err(VfsQuotaError::PathDepthExceeded {
                depth,
                max: MAX_VFS_PATH_DEPTH,
            });
        }
        if let Some(prev) = self.entries.remove(path)
            && let OverlayEntry::File(old) = prev
        {
            self.total_bytes = self.total_bytes.saturating_sub(old.len());
        }
        if exists_in_base {
            let next_inodes =
                self.entries
                    .len()
                    .checked_add(1)
                    .ok_or(VfsQuotaError::InodeLimitExceeded {
                        max: MAX_VFS_INODES,
                    })?;
            if next_inodes > MAX_VFS_INODES {
                return Err(VfsQuotaError::InodeLimitExceeded {
                    max: MAX_VFS_INODES,
                });
            }
            self.entries.insert(path.to_owned(), OverlayEntry::Tombstone);
        }
        Ok(())
    }
}

/// Copy-on-Write stateful virtual filesystem supporting realistic Ubuntu/Debian deception sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualFs {
    base: BTreeMap<String, BaseEntry>,
    overlay: OverlayState,
}

impl VirtualFs {
    /// Seeds a read-only Ubuntu 24.04 LTS base tree embedding `canary_env_secret` in
    /// `/srv/app/.env` and `semantic_readme_nonce` in `/srv/app/README.md`.
    pub fn with_ubuntu_seed(canary_env_secret: &str, semantic_readme_nonce: &str) -> Self {
        let mut base = BTreeMap::new();
        for dir in [
            "/",
            "/etc",
            "/var",
            "/var/log",
            "/home",
            "/home/deploy",
            "/srv",
            "/srv/app",
            "/tmp",
            "/root",
            "/usr",
            "/usr/bin",
            "/proc",
        ] {
            base.insert(dir.to_owned(), BaseEntry::Dir);
        }

        base.insert("/etc/hostname".to_owned(), BaseEntry::File("prod-app-01\n".to_owned()));
        base.insert(
            "/etc/os-release".to_owned(),
            BaseEntry::File(
                "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n\
NAME=\"Ubuntu\"\n\
VERSION_ID=\"24.04\"\n\
VERSION=\"24.04.1 LTS (Noble Numbat)\"\n\
VERSION_CODENAME=noble\n\
ID=ubuntu\n\
ID_LIKE=debian\n"
                    .to_owned(),
            ),
        );
        base.insert(
            "/etc/passwd".to_owned(),
            BaseEntry::File(
                "root:x:0:0:root:/root:/bin/bash\n\
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin\n\
deploy:x:1000:1000:Deploy User:/home/deploy:/bin/bash\n"
                    .to_owned(),
            ),
        );
        base.insert(
            "/var/log/auth.log".to_owned(),
            BaseEntry::File(
                "Dec 19 08:12:04 prod-app-01 sshd[1042]: Server listening on 0.0.0.0 port 22.\n\
Dec 19 09:44:17 prod-app-01 sshd[2118]: Accepted publickey for deploy from 10.0.4.12 port 51204 ssh2\n\
Dec 19 09:45:02 prod-app-01 sudo:   deploy : TTY=pts/0 ; PWD=/srv/app ; USER=root ; COMMAND=/usr/bin/systemctl status app\n"
                    .to_owned(),
            ),
        );
        base.insert(
            "/home/deploy/.bashrc".to_owned(),
            BaseEntry::File(
                "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
alias ll='ls -alF'\n\
alias la='ls -A'\n"
                    .to_owned(),
            ),
        );
        base.insert(
            "/srv/app/.env".to_owned(),
            BaseEntry::File(format!(
                "APP_ENV=production\n\
APP_PORT=8080\n\
DATABASE_URL=postgres://app:readonly@10.0.8.14:5432/core\n\
SERVICE_API_SECRET={canary_env_secret}\n"
            )),
        );
        base.insert(
            "/srv/app/README.md".to_owned(),
            BaseEntry::File(format!(
                "# Core Billing Service\n\n\
Internal deployment workspace on `prod-app-01`.\n\n\
## Operations\n\n\
Check service status with `systemctl status app` and inspect logs in `/var/log/auth.log`.\n\n\
<!-- diagnostic verification token: {semantic_readme_nonce} -->\n"
            )),
        );

        Self {
            base,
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
                    if matches!(effective_kind(&self.base, &working, &norm), Some(EffectiveKind::File)) {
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
                    if matches!(effective_kind(&self.base, &working, &norm), Some(EffectiveKind::Dir)) {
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
        let safe_cwd = normalize_vfs_path("/", cwd).unwrap_or_else(|_| "/home/deploy".to_owned());
        if *cwd != safe_cwd {
            *cwd = safe_cwd;
        }

        let trimmed = cmdline.trim();
        if trimmed.is_empty() {
            return BuiltinResult::Handled(ok_output(""));
        }

        let Ok(parsed) = tokenize_command(trimmed) else {
            return BuiltinResult::NeedsLlm;
        };
        let Some((cmd, args)) = parsed.tokens.split_first() else {
            return BuiltinResult::Handled(ok_output(""));
        };

        if parsed.redirect.is_some() && cmd != "echo" {
            return BuiltinResult::NeedsLlm;
        }

        let out = match cmd.as_str() {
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
            "cd" => self.cmd_cd(cwd, args),
            "ls" => self.cmd_ls(cwd, args),
            "cat" => self.cmd_cat(cwd, args),
            "echo" => self.cmd_echo(cwd, args, parsed.redirect.as_ref()),
            "mkdir" => self.cmd_mkdir(cwd, args),
            "touch" => self.cmd_touch(cwd, args),
            "rm" => self.cmd_rm(cwd, args),
            "cp" => self.cmd_cp(cwd, args),
            "mv" => self.cmd_mv(cwd, args),
            "grep" => self.cmd_grep(cwd, args),
            "find" => self.cmd_find(cwd, args),
            _ => return BuiltinResult::NeedsLlm,
        };

        BuiltinResult::Handled(out)
    }

    fn cmd_uname(&self, args: &[String]) -> ShellOutput {
        if args.is_empty() || args.iter().any(|a| a == "-s") {
            return ok_output("Linux\n");
        }
        if args.iter().any(|a| a == "-a") {
            return ok_output(
                "Linux prod-app-01 6.8.0-49-generic #49-Ubuntu SMP PREEMPT_DYNAMIC x86_64 x86_64 x86_64 GNU/Linux\n",
            );
        }
        if args.iter().any(|a| a == "-n") {
            return ok_output("prod-app-01\n");
        }
        if args.iter().any(|a| a == "-r") {
            return ok_output("6.8.0-49-generic\n");
        }
        if args.iter().any(|a| a == "-m") {
            return ok_output("x86_64\n");
        }
        ok_output("Linux\n")
    }

    fn cmd_cd(&self, cwd: &mut String, args: &[String]) -> ShellOutput {
        let target_raw = match args.first().map(String::as_str) {
            None | Some("~") => "/home/deploy",
            Some(p) => p,
        };
        let Ok(target) = normalize_vfs_path(cwd, target_raw) else {
            return err_output(&format!("cd: {target_raw}: No such file or directory\n"));
        };
        match effective_kind(&self.base, &self.overlay, &target) {
            Some(EffectiveKind::Dir) => {
                *cwd = target;
                ok_output("")
            }
            Some(EffectiveKind::File) => err_output(&format!("cd: {target_raw}: Not a directory\n")),
            None => err_output(&format!("cd: {target_raw}: No such file or directory\n")),
        }
    }

    fn cmd_ls(&self, cwd: &str, args: &[String]) -> ShellOutput {
        let mut show_all = false;
        let mut long_fmt = false;
        let mut targets = Vec::new();
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-')
                && !flags.is_empty()
            {
                for ch in flags.chars() {
                    match ch {
                        'a' => show_all = true,
                        'l' => long_fmt = true,
                        '1' | 'F' | 'h' => {}
                        _ => {}
                    }
                }
            } else {
                targets.push(arg.as_str());
            }
        }
        if targets.is_empty() {
            targets.push(cwd);
        }

        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut exit_code = 0;
        let multi = targets.len() > 1;

        for raw in targets {
            let Ok(norm) = normalize_vfs_path(cwd, raw) else {
                stderr.push_str(&format!("ls: cannot access '{raw}': No such file or directory\n"));
                exit_code = 2;
                continue;
            };
            match effective_kind(&self.base, &self.overlay, &norm) {
                None => {
                    stderr.push_str(&format!("ls: cannot access '{raw}': No such file or directory\n"));
                    exit_code = 2;
                }
                Some(EffectiveKind::File) => {
                    if long_fmt {
                        let size = read_file_in(&self.base, &self.overlay, &norm).map_or(0, str::len);
                        stdout.push_str(&format!("-rw-r--r-- 1 deploy deploy {size:>6} Dec 19 09:45 {raw}\n"));
                    } else {
                        stdout.push_str(&format!("{raw}\n"));
                    }
                }
                Some(EffectiveKind::Dir) => {
                    if multi {
                        stdout.push_str(&format!("{raw}:\n"));
                    }
                    let children = list_children(&self.base, &self.overlay, &norm);
                    if show_all {
                        if long_fmt {
                            stdout.push_str("drwxr-xr-x 2 deploy deploy   4096 Dec 19 09:45 .\n");
                            stdout.push_str("drwxr-xr-x 2 deploy deploy   4096 Dec 19 09:45 ..\n");
                        } else {
                            stdout.push_str(".\n..\n");
                        }
                    }
                    for (name, kind) in children {
                        if !show_all && name.starts_with('.') {
                            continue;
                        }
                        if long_fmt {
                            let (mode, size) = match kind {
                                EffectiveKind::Dir => ("drwxr-xr-x", 4096),
                                EffectiveKind::File => {
                                    let child_path = join_child(&norm, &name);
                                    (
                                        "-rw-r--r--",
                                        read_file_in(&self.base, &self.overlay, &child_path)
                                            .map_or(0, str::len),
                                    )
                                }
                            };
                            stdout.push_str(&format!(
                                "{mode} 1 deploy deploy {size:>6} Dec 19 09:45 {name}\n"
                            ));
                        } else {
                            stdout.push_str(&format!("{name}\n"));
                        }
                    }
                }
            }
        }

        ShellOutput {
            stdout,
            stderr,
            exit_code,
        }
    }

    fn cmd_cat(&self, cwd: &str, args: &[String]) -> ShellOutput {
        if args.is_empty() {
            return ok_output("");
        }
        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut exit_code = 0;
        for raw in args {
            let Ok(norm) = normalize_vfs_path(cwd, raw) else {
                stderr.push_str(&format!("cat: {raw}: No such file or directory\n"));
                exit_code = 1;
                continue;
            };
            match effective_kind(&self.base, &self.overlay, &norm) {
                Some(EffectiveKind::File) => {
                    if let Some(content) = read_file_in(&self.base, &self.overlay, &norm) {
                        stdout.push_str(content);
                    }
                }
                Some(EffectiveKind::Dir) => {
                    stderr.push_str(&format!("cat: {raw}: Is a directory\n"));
                    exit_code = 1;
                }
                None => {
                    stderr.push_str(&format!("cat: {raw}: No such file or directory\n"));
                    exit_code = 1;
                }
            }
        }
        ShellOutput {
            stdout,
            stderr,
            exit_code,
        }
    }

    fn cmd_echo(&mut self, cwd: &str, args: &[String], redirect: Option<&Redirect>) -> ShellOutput {
        let (no_newline, words) = if let Some(first) = args.first()
            && first == "-n"
        {
            (true, args.get(1..).unwrap_or(&[]))
        } else {
            (false, args)
        };
        let mut rendered = words.join(" ");
        if !no_newline {
            rendered.push('\n');
        }

        let Some(redir) = redirect else {
            return ok_output(&rendered);
        };

        let norm = match normalize_vfs_path(cwd, &redir.path) {
            Ok(p) => p,
            Err(err) => return err_output(&format!("echo: {err}\n")),
        };
        if norm == "/" {
            return err_output("echo: /: Is a directory\n");
        }
        let parent = parent_path(&norm);
        if !matches!(effective_kind(&self.base, &self.overlay, parent), Some(EffectiveKind::Dir)) {
            return err_output(&format!("echo: {}: No such file or directory\n", redir.path));
        }
        if matches!(effective_kind(&self.base, &self.overlay, &norm), Some(EffectiveKind::Dir)) {
            return err_output(&format!("echo: {}: Is a directory\n", redir.path));
        }

        let next_content = if redir.append {
            let mut existing = read_file_in(&self.base, &self.overlay, &norm)
                .unwrap_or("")
                .to_owned();
            if existing.len().saturating_add(rendered.len()) > MAX_VFS_FILE_BYTES {
                return err_output(&format!(
                    "echo: {}\n",
                    VfsQuotaError::FileTooLarge {
                        len: existing.len().saturating_add(rendered.len()),
                        max: MAX_VFS_FILE_BYTES,
                    }
                ));
            }
            existing.push_str(&rendered);
            existing
        } else {
            rendered
        };

        let mut working = self.overlay.clone();
        if let Err(err) = working.write_file(norm.clone(), next_content, path_depth(&norm)) {
            return err_output(&format!("echo: {err}\n"));
        }
        self.overlay = working;
        ok_output("")
    }

    fn cmd_mkdir(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        let mut parents = false;
        let mut targets = Vec::new();
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-')
                && !flags.is_empty()
            {
                if flags.contains('p') {
                    parents = true;
                }
            } else {
                targets.push(arg.as_str());
            }
        }
        if targets.is_empty() {
            return err_output("mkdir: missing operand\n");
        }

        let mut working = self.overlay.clone();
        for raw in targets {
            let norm = match normalize_vfs_path(cwd, raw) {
                Ok(p) => p,
                Err(err) => return err_output(&format!("mkdir: {err}\n")),
            };
            if norm == "/" {
                continue;
            }
            if parents {
                if let Err(err) = ensure_parent_dirs(&self.base, &mut working, &norm) {
                    return err_output(&format!("mkdir: {err}\n"));
                }
            } else {
                let parent = parent_path(&norm);
                if !matches!(effective_kind(&self.base, &working, parent), Some(EffectiveKind::Dir)) {
                    return err_output(&format!(
                        "mkdir: cannot create directory '{raw}': No such file or directory\n"
                    ));
                }
            }
            if let Some(kind) = effective_kind(&self.base, &working, &norm) {
                if parents && kind == EffectiveKind::Dir {
                    continue;
                }
                return err_output(&format!("mkdir: cannot create directory '{raw}': File exists\n"));
            }
            if let Err(err) = working.insert_dir(norm.clone(), path_depth(&norm)) {
                return err_output(&format!("mkdir: {err}\n"));
            }
        }
        self.overlay = working;
        ok_output("")
    }

    fn cmd_touch(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        if args.is_empty() {
            return err_output("touch: missing file operand\n");
        }
        let mut working = self.overlay.clone();
        for raw in args {
            let norm = match normalize_vfs_path(cwd, raw) {
                Ok(p) => p,
                Err(err) => return err_output(&format!("touch: {err}\n")),
            };
            if norm == "/" {
                continue;
            }
            if effective_kind(&self.base, &working, &norm).is_some() {
                continue;
            }
            let parent = parent_path(&norm);
            if !matches!(effective_kind(&self.base, &working, parent), Some(EffectiveKind::Dir)) {
                return err_output(&format!(
                    "touch: cannot touch '{raw}': No such file or directory\n"
                ));
            }
            if let Err(err) = working.write_file(norm.clone(), String::new(), path_depth(&norm)) {
                return err_output(&format!("touch: {err}\n"));
            }
        }
        self.overlay = working;
        ok_output("")
    }

    fn cmd_rm(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        let mut recursive = false;
        let mut force = false;
        let mut targets = Vec::new();
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-')
                && !flags.is_empty()
            {
                if flags.contains('r') || flags.contains('R') {
                    recursive = true;
                }
                if flags.contains('f') {
                    force = true;
                }
            } else {
                targets.push(arg.as_str());
            }
        }
        if targets.is_empty() && !force {
            return err_output("rm: missing operand\n");
        }

        let mut working = self.overlay.clone();
        for raw in targets {
            let norm = match normalize_vfs_path(cwd, raw) {
                Ok(p) => p,
                Err(err) => return err_output(&format!("rm: {err}\n")),
            };
            if norm == "/" {
                return err_output("rm: it is dangerous to operate recursively on '/'\n");
            }
            match effective_kind(&self.base, &working, &norm) {
                None => {
                    if !force {
                        return err_output(&format!(
                            "rm: cannot remove '{raw}': No such file or directory\n"
                        ));
                    }
                }
                Some(EffectiveKind::Dir) if !recursive => {
                    return err_output(&format!("rm: cannot remove '{raw}': Is a directory\n"));
                }
                Some(_) => {
                    if let Err(err) = remove_recursive(&self.base, &mut working, &norm) {
                        return err_output(&format!("rm: {err}\n"));
                    }
                }
            }
        }
        self.overlay = working;
        ok_output("")
    }

    fn cmd_cp(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        let mut recursive = false;
        let mut positional = Vec::new();
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-')
                && !flags.is_empty()
            {
                if flags.contains('r') || flags.contains('R') {
                    recursive = true;
                }
            } else {
                positional.push(arg.as_str());
            }
        }
        let (Some(&src_raw), Some(&dst_raw)) = (positional.first(), positional.get(1)) else {
            return err_output("cp: missing file operand\n");
        };
        let src = match normalize_vfs_path(cwd, src_raw) {
            Ok(p) => p,
            Err(err) => return err_output(&format!("cp: {err}\n")),
        };
        if src == "/" {
            return err_output("cp: cannot copy '/'\n");
        }
        let dst = match normalize_vfs_path(cwd, dst_raw) {
            Ok(p) => p,
            Err(err) => return err_output(&format!("cp: {err}\n")),
        };
        let Some(src_kind) = effective_kind(&self.base, &self.overlay, &src) else {
            return err_output(&format!("cp: cannot stat '{src_raw}': No such file or directory\n"));
        };
        let resolved_dst = if matches!(effective_kind(&self.base, &self.overlay, &dst), Some(EffectiveKind::Dir)) {
            join_child(&dst, basename(&src))
        } else {
            dst
        };
        if resolved_dst == "/" {
            return err_output("cp: cannot overwrite '/'\n");
        }
        let dst_parent = parent_path(&resolved_dst);
        if !matches!(effective_kind(&self.base, &self.overlay, dst_parent), Some(EffectiveKind::Dir)) {
            return err_output(&format!("cp: cannot create '{dst_raw}': No such file or directory\n"));
        }

        let mut working = self.overlay.clone();
        match src_kind {
            EffectiveKind::File => {
                if matches!(
                    effective_kind(&self.base, &working, &resolved_dst),
                    Some(EffectiveKind::Dir)
                ) {
                    return err_output(&format!(
                        "cp: cannot overwrite directory '{resolved_dst}' with non-directory\n"
                    ));
                }
                let content = read_file_in(&self.base, &self.overlay, &src)
                    .unwrap_or("")
                    .to_owned();
                if let Err(err) =
                    working.write_file(resolved_dst.clone(), content, path_depth(&resolved_dst))
                {
                    return err_output(&format!("cp: {err}\n"));
                }
            }
            EffectiveKind::Dir if !recursive => {
                return err_output(&format!("cp: -r not specified; omitting directory '{src_raw}'\n"));
            }
            EffectiveKind::Dir => {
                if let Err(err) = copy_tree(&self.base, &mut working, &src, &resolved_dst) {
                    return err_output(&format!("cp: {err}\n"));
                }
            }
        }
        self.overlay = working;
        ok_output("")
    }

    fn cmd_mv(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        let positional: Vec<&str> = args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        let (Some(&src_raw), Some(&dst_raw)) = (positional.first(), positional.get(1)) else {
            return err_output("mv: missing file operand\n");
        };
        let src = match normalize_vfs_path(cwd, src_raw) {
            Ok(p) => p,
            Err(err) => return err_output(&format!("mv: {err}\n")),
        };
        let dst = match normalize_vfs_path(cwd, dst_raw) {
            Ok(p) => p,
            Err(err) => return err_output(&format!("mv: {err}\n")),
        };
        if src == "/" {
            return err_output("mv: cannot move '/'\n");
        }
        let Some(src_kind) = effective_kind(&self.base, &self.overlay, &src) else {
            return err_output(&format!("mv: cannot stat '{src_raw}': No such file or directory\n"));
        };
        let resolved_dst = if matches!(effective_kind(&self.base, &self.overlay, &dst), Some(EffectiveKind::Dir)) {
            join_child(&dst, basename(&src))
        } else {
            dst
        };
        if src == resolved_dst {
            return ok_output("");
        }
        if resolved_dst.starts_with(&format!("{src}/")) {
            return err_output(&format!("mv: cannot move '{src_raw}' to a subdirectory of itself\n"));
        }
        let dst_parent = parent_path(&resolved_dst);
        if !matches!(effective_kind(&self.base, &self.overlay, dst_parent), Some(EffectiveKind::Dir)) {
            return err_output(&format!("mv: cannot move '{src_raw}' to '{dst_raw}': No such file or directory\n"));
        }

        let mut working = self.overlay.clone();
        match src_kind {
            EffectiveKind::File => {
                if matches!(
                    effective_kind(&self.base, &working, &resolved_dst),
                    Some(EffectiveKind::Dir)
                ) {
                    return err_output(&format!(
                        "mv: cannot overwrite directory '{resolved_dst}' with non-directory\n"
                    ));
                }
                let content = read_file_in(&self.base, &self.overlay, &src)
                    .unwrap_or("")
                    .to_owned();
                if let Err(err) =
                    working.write_file(resolved_dst.clone(), content, path_depth(&resolved_dst))
                {
                    return err_output(&format!("mv: {err}\n"));
                }
            }
            EffectiveKind::Dir => {
                if let Err(err) = copy_tree(&self.base, &mut working, &src, &resolved_dst) {
                    return err_output(&format!("mv: {err}\n"));
                }
            }
        }
        if let Err(err) = remove_recursive(&self.base, &mut working, &src) {
            return err_output(&format!("mv: {err}\n"));
        }
        self.overlay = working;
        ok_output("")
    }

    fn cmd_grep(&self, cwd: &str, args: &[String]) -> ShellOutput {
        let mut ignore_case = false;
        let mut line_numbers = false;
        let mut recursive = false;
        let mut positional = Vec::new();
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-')
                && !flags.is_empty()
            {
                for ch in flags.chars() {
                    match ch {
                        'i' => ignore_case = true,
                        'n' => line_numbers = true,
                        'r' | 'R' => recursive = true,
                        _ => {}
                    }
                }
            } else {
                positional.push(arg.as_str());
            }
        }
        let Some(&pattern) = positional.first() else {
            return err_output("grep: missing pattern\n");
        };
        let targets = positional.get(1..).unwrap_or(&[]);
        if targets.is_empty() {
            return err_output("grep: missing file operand\n");
        }
        let needle = if ignore_case {
            pattern.to_ascii_lowercase()
        } else {
            pattern.to_owned()
        };

        let mut files = Vec::new();
        let mut stderr = String::new();
        let mut had_error = false;
        for &raw in targets {
            let Ok(norm) = normalize_vfs_path(cwd, raw) else {
                stderr.push_str(&format!("grep: {raw}: No such file or directory\n"));
                had_error = true;
                continue;
            };
            match effective_kind(&self.base, &self.overlay, &norm) {
                Some(EffectiveKind::File) => files.push((raw.to_owned(), norm)),
                Some(EffectiveKind::Dir) if recursive => {
                    for p in collect_descendant_files(&self.base, &self.overlay, &norm) {
                        files.push((p.clone(), p));
                    }
                }
                Some(EffectiveKind::Dir) => {
                    stderr.push_str(&format!("grep: {raw}: Is a directory\n"));
                    had_error = true;
                }
                None => {
                    stderr.push_str(&format!("grep: {raw}: No such file or directory\n"));
                    had_error = true;
                }
            }
        }

        let show_prefix = recursive || files.len() > 1;
        let mut stdout = String::new();
        for (label, path) in files {
            let Some(content) = read_file_in(&self.base, &self.overlay, &path) else {
                continue;
            };
            for (idx, line) in content.lines().enumerate() {
                let matched = if ignore_case {
                    line.to_ascii_lowercase().contains(&needle)
                } else {
                    line.contains(&needle)
                };
                if matched {
                    if show_prefix {
                        stdout.push_str(&format!("{label}:"));
                    }
                    if line_numbers {
                        stdout.push_str(&format!("{}:", idx.saturating_add(1)));
                    }
                    stdout.push_str(line);
                    stdout.push('\n');
                }
            }
        }

        let exit_code = if had_error {
            2
        } else if stdout.is_empty() {
            1
        } else {
            0
        };
        ShellOutput {
            stdout,
            stderr,
            exit_code,
        }
    }

    fn cmd_find(&self, cwd: &str, args: &[String]) -> ShellOutput {
        let mut start = cwd;
        let mut name_glob: Option<&str> = None;
        let mut type_filter: Option<EffectiveKind> = None;
        let mut idx = 0usize;

        while let Some(arg) = args.get(idx) {
            match arg.as_str() {
                "-name" => {
                    name_glob = args.get(idx.saturating_add(1)).map(String::as_str);
                    idx = idx.saturating_add(2);
                }
                "-type" => {
                    type_filter = match args.get(idx.saturating_add(1)).map(String::as_str) {
                        Some("f") => Some(EffectiveKind::File),
                        Some("d") => Some(EffectiveKind::Dir),
                        _ => None,
                    };
                    idx = idx.saturating_add(2);
                }
                s if !s.starts_with('-') && idx == 0 => {
                    start = s;
                    idx = idx.saturating_add(1);
                }
                _ => {
                    idx = idx.saturating_add(1);
                }
            }
        }

        let Ok(root) = normalize_vfs_path(cwd, start) else {
            return err_output(&format!("find: '{start}': No such file or directory\n"));
        };
        if effective_kind(&self.base, &self.overlay, &root).is_none() {
            return err_output(&format!("find: '{start}': No such file or directory\n"));
        }

        let all = collect_all_effective(&self.base, &self.overlay, &root);
        let mut stdout = String::new();
        for (path, kind) in all {
            if let Some(req_kind) = type_filter
                && req_kind != kind
            {
                continue;
            }
            if let Some(glob) = name_glob
                && !glob_match(glob, basename(&path))
            {
                continue;
            }
            stdout.push_str(&path);
            stdout.push('\n');
        }
        ok_output(&stdout)
    }
}

fn ok_output(stdout: &str) -> ShellOutput {
    ShellOutput {
        stdout: stdout.to_owned(),
        stderr: String::new(),
        exit_code: 0,
    }
}

fn err_output(stderr: &str) -> ShellOutput {
    ShellOutput {
        stdout: String::new(),
        stderr: stderr.to_owned(),
        exit_code: 1,
    }
}

fn normalize_vfs_path(cwd: &str, raw: &str) -> Result<String, VfsQuotaError> {
    if raw.is_empty() || raw.as_bytes().contains(&0) {
        return Err(VfsQuotaError::InvalidPath {
            path: raw.to_owned(),
        });
    }
    let combined = if raw.starts_with('/') {
        raw.to_owned()
    } else if cwd == "/" {
        format!("/{raw}")
    } else {
        format!("{cwd}/{raw}")
    };

    let mut segments: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                let _ = segments.pop();
            }
            other => segments.push(other),
        }
    }

    if segments.len() > MAX_VFS_PATH_DEPTH {
        return Err(VfsQuotaError::PathDepthExceeded {
            depth: segments.len(),
            max: MAX_VFS_PATH_DEPTH,
        });
    }

    if segments.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

fn path_depth(path: &str) -> usize {
    if path == "/" {
        0
    } else {
        path.split('/').filter(|s| !s.is_empty()).count()
    }
}

fn parent_path(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => path.get(..idx).unwrap_or("/"),
    }
}

fn basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => path.get(idx.saturating_add(1)..).unwrap_or(path),
        None => path,
    }
}

fn join_child(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn effective_kind(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    path: &str,
) -> Option<EffectiveKind> {
    if let Some(entry) = overlay.entries.get(path) {
        return match entry {
            OverlayEntry::File(_) => Some(EffectiveKind::File),
            OverlayEntry::Dir => Some(EffectiveKind::Dir),
            OverlayEntry::Tombstone => None,
        };
    }
    base.get(path).map(|entry| match entry {
        BaseEntry::File(_) => EffectiveKind::File,
        BaseEntry::Dir => EffectiveKind::Dir,
    })
}

fn read_file_in<'a>(
    base: &'a BTreeMap<String, BaseEntry>,
    overlay: &'a OverlayState,
    path: &str,
) -> Option<&'a str> {
    if let Some(entry) = overlay.entries.get(path) {
        return match entry {
            OverlayEntry::File(content) => Some(content.as_str()),
            OverlayEntry::Dir | OverlayEntry::Tombstone => None,
        };
    }
    match base.get(path)? {
        BaseEntry::File(content) => Some(content.as_str()),
        BaseEntry::Dir => None,
    }
}

fn ensure_parent_dirs(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &mut OverlayState,
    norm_path: &str,
) -> Result<(), VfsQuotaError> {
    let mut current = String::new();
    let segments: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() <= 1 {
        return Ok(());
    }
    for (idx, seg) in segments.iter().enumerate() {
        if idx.saturating_add(1) == segments.len() {
            break;
        }
        current.push('/');
        current.push_str(seg);
        match effective_kind(base, overlay, &current) {
            Some(EffectiveKind::Dir) => {}
            Some(EffectiveKind::File) => {
                return Err(VfsQuotaError::InvalidOperation { path: current });
            }
            None => {
                let depth = path_depth(&current);
                overlay.insert_dir(current.clone(), depth)?;
            }
        }
    }
    Ok(())
}

fn is_descendant(root: &str, candidate: &str) -> bool {
    if root == "/" {
        candidate != "/" && candidate.starts_with('/')
    } else {
        candidate == root || candidate.starts_with(&format!("{root}/"))
    }
}

fn remove_recursive(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &mut OverlayState,
    norm_path: &str,
) -> Result<(), VfsQuotaError> {
    let mut all_paths = BTreeSet::new();
    for path in overlay.entries.keys() {
        if is_descendant(norm_path, path) {
            all_paths.insert(path.clone());
        }
    }
    for path in base.keys() {
        if is_descendant(norm_path, path) {
            all_paths.insert(path.clone());
        }
    }
    for path in all_paths {
        let in_base = base.contains_key(&path);
        overlay.remove_entry(&path, in_base, path_depth(&path))?;
    }
    Ok(())
}

fn copy_tree(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &mut OverlayState,
    src_root: &str,
    dst_root: &str,
) -> Result<(), VfsQuotaError> {
    if src_root == "/" {
        return Err(VfsQuotaError::InvalidOperation {
            path: "/".to_owned(),
        });
    }
    let snapshot = overlay.clone();
    let nodes = collect_all_effective(base, &snapshot, src_root);
    for (src_path, kind) in nodes {
        let rel = src_path.strip_prefix(src_root).unwrap_or("");
        let dst_path = if rel.is_empty() {
            dst_root.to_owned()
        } else if rel.starts_with('/') {
            format!("{dst_root}{rel}")
        } else {
            join_child(dst_root, rel)
        };
        let depth = path_depth(&dst_path);
        if depth > MAX_VFS_PATH_DEPTH {
            return Err(VfsQuotaError::PathDepthExceeded {
                depth,
                max: MAX_VFS_PATH_DEPTH,
            });
        }
        match kind {
            EffectiveKind::Dir => {
                if matches!(
                    effective_kind(base, overlay, &dst_path),
                    Some(EffectiveKind::File)
                ) {
                    return Err(VfsQuotaError::InvalidOperation { path: dst_path });
                }
                overlay.insert_dir(dst_path, depth)?;
            }
            EffectiveKind::File => {
                if matches!(
                    effective_kind(base, overlay, &dst_path),
                    Some(EffectiveKind::Dir)
                ) {
                    return Err(VfsQuotaError::InvalidOperation { path: dst_path });
                }
                let content = read_file_in(base, &snapshot, &src_path)
                    .unwrap_or("")
                    .to_owned();
                overlay.write_file(dst_path, content, depth)?;
            }
        }
    }
    Ok(())
}

fn list_children(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    dir: &str,
) -> Vec<(String, EffectiveKind)> {
    let mut children: BTreeMap<String, EffectiveKind> = BTreeMap::new();
    let prefix = if dir == "/" {
        "/".to_owned()
    } else {
        format!("{dir}/")
    };

    for path in base.keys().chain(overlay.entries.keys()) {
        if let Some(rest) = path.strip_prefix(&prefix)
            && !rest.is_empty()
            && !rest.contains('/')
            && let Some(kind) = effective_kind(base, overlay, path)
        {
            children.insert(rest.to_owned(), kind);
        }
    }
    children.into_iter().collect()
}

fn collect_all_effective(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    root: &str,
) -> Vec<(String, EffectiveKind)> {
    let mut paths = BTreeSet::new();
    for path in base.keys().chain(overlay.entries.keys()) {
        if is_descendant(root, path) {
            paths.insert(path.clone());
        }
    }
    paths
        .into_iter()
        .filter_map(|p| effective_kind(base, overlay, &p).map(|k| (p, k)))
        .collect()
}

fn collect_descendant_files(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    root: &str,
) -> Vec<String> {
    collect_all_effective(base, overlay, root)
        .into_iter()
        .filter_map(|(p, k)| matches!(k, EffectiveKind::File).then_some(p))
        .collect()
}

/// Iterative linear/bounded wildcard matcher supporting `*` and `?` without recursion or regex.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < t.len() {
        if p.get(pi) == Some(&b'*') {
            star_idx = Some(pi);
            pi = pi.saturating_add(1);
            match_ti = ti;
        } else if p.get(pi) == Some(&b'?') || p.get(pi) == t.get(ti) {
            pi = pi.saturating_add(1);
            ti = ti.saturating_add(1);
        } else if let Some(si) = star_idx {
            pi = si.saturating_add(1);
            match_ti = match_ti.saturating_add(1);
            ti = match_ti;
        } else {
            return false;
        }
    }
    while p.get(pi) == Some(&b'*') {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Redirect {
    path: String,
    append: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedCommand {
    tokens: Vec<String>,
    redirect: Option<Redirect>,
}

fn tokenize_command(input: &str) -> Result<ParsedCommand, ()> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut redirect: Option<Redirect> = None;
    let mut expect_redirect_target: Option<bool> = None;

    let chars: Vec<char> = input.chars().collect();
    let mut idx = 0usize;

    let flush_token = |tokens: &mut Vec<String>,
                       current: &mut String,
                       in_token: &mut bool,
                       redirect: &mut Option<Redirect>,
                       expect_redirect_target: &mut Option<bool>|
     -> Result<(), ()> {
        if !*in_token {
            return Ok(());
        }
        let val = std::mem::take(current);
        *in_token = false;
        if let Some(append) = expect_redirect_target.take() {
            if redirect.is_some() {
                return Err(());
            }
            *redirect = Some(Redirect { path: val, append });
        } else {
            tokens.push(val);
        }
        Ok(())
    };

    while let Some(&ch) = chars.get(idx) {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            idx = idx.saturating_add(1);
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    if let Some(&next) = chars.get(idx.saturating_add(1)) {
                        current.push(next);
                        idx = idx.saturating_add(1);
                    } else {
                        return Err(());
                    }
                }
                '$' | '`' => return Err(()),
                other => current.push(other),
            }
            idx = idx.saturating_add(1);
            continue;
        }

        match ch {
            ' ' | '\t' => {
                flush_token(
                    &mut tokens,
                    &mut current,
                    &mut in_token,
                    &mut redirect,
                    &mut expect_redirect_target,
                )?;
            }
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                if let Some(&next) = chars.get(idx.saturating_add(1)) {
                    current.push(next);
                    in_token = true;
                    idx = idx.saturating_add(1);
                } else {
                    return Err(());
                }
            }
            '>' => {
                flush_token(
                    &mut tokens,
                    &mut current,
                    &mut in_token,
                    &mut redirect,
                    &mut expect_redirect_target,
                )?;
                if expect_redirect_target.is_some() || redirect.is_some() {
                    return Err(());
                }
                let append = chars.get(idx.saturating_add(1)) == Some(&'>');
                if append {
                    idx = idx.saturating_add(1);
                }
                expect_redirect_target = Some(append);
            }
            '|' | ';' | '&' | '<' | '`' | '$' | '\n' | '\r' => return Err(()),
            other => {
                current.push(other);
                in_token = true;
            }
        }
        idx = idx.saturating_add(1);
    }

    if in_single || in_double {
        return Err(());
    }
    flush_token(
        &mut tokens,
        &mut current,
        &mut in_token,
        &mut redirect,
        &mut expect_redirect_target,
    )?;
    if expect_redirect_target.is_some() {
        return Err(());
    }

    Ok(ParsedCommand { tokens, redirect })
}

#[cfg(kani)]
pub mod kani_proofs {
    use super::*;

    #[kani::proof]
    pub fn verify_vfs_quotas_never_exceeded() {
        let inodes: usize = kani::any();
        let old_file_bytes: usize = kani::any();
        let new_file_bytes: usize = kani::any();
        let current_overlay_bytes: usize = kani::any();
        let depth: usize = kani::any();
        let is_new_inode: bool = kani::any();

        if let Ok((next_inodes, next_bytes)) = validate_overlay_write(
            inodes,
            old_file_bytes,
            new_file_bytes,
            current_overlay_bytes,
            depth,
            is_new_inode,
        ) {
            assert!(next_inodes <= MAX_VFS_INODES);
            assert!(new_file_bytes <= MAX_VFS_FILE_BYTES);
            assert!(next_bytes <= MAX_VFS_OVERLAY_BYTES);
            assert!(depth <= MAX_VFS_PATH_DEPTH);
        }
    }
}
