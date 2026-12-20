use super::overlay::{EffectiveKind, effective_kind, read_file_in};
use super::parser::{Redirect, err_output, ok_output, push_bounded};
use super::path::{join_child, normalize_vfs_path, parent_path, path_depth};
use super::tree::list_children;
use super::{MAX_SHELL_OUTPUT_BYTES, MAX_VFS_FILE_BYTES, ShellOutput, VfsQuotaError, VirtualFs};

fn push_out(buf: &mut String, s: &str) -> bool {
    push_bounded(buf, s, MAX_SHELL_OUTPUT_BYTES)
}

impl VirtualFs {
    pub(super) fn cmd_uname(&self, args: &[String]) -> ShellOutput {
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

    pub(super) fn cmd_cd(&self, cwd: &mut String, args: &[String]) -> ShellOutput {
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

    pub(super) fn cmd_ls(&self, cwd: &str, args: &[String]) -> ShellOutput {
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
                let _ = push_out(&mut stderr, &format!("ls: cannot access '{raw}': No such file or directory\n"));
                exit_code = 2;
                continue;
            };
            match effective_kind(&self.base, &self.overlay, &norm) {
                None => {
                    let _ = push_out(&mut stderr, &format!("ls: cannot access '{raw}': No such file or directory\n"));
                    exit_code = 2;
                }
                Some(EffectiveKind::File) if stdout.len() < MAX_SHELL_OUTPUT_BYTES => {
                    let line = if long_fmt {
                        let size = read_file_in(&self.base, &self.overlay, &norm).map_or(0, str::len);
                        format!("-rw-r--r-- 1 deploy deploy {size:>6} Dec 19 09:45 {raw}\n")
                    } else {
                        format!("{raw}\n")
                    };
                    let _ = push_out(&mut stdout, &line);
                }
                Some(EffectiveKind::File) => {}
                Some(EffectiveKind::Dir) if stdout.len() < MAX_SHELL_OUTPUT_BYTES => {
                    if multi && !push_out(&mut stdout, &format!("{raw}:\n")) {
                        continue;
                    }
                    let children = list_children(&self.base, &self.overlay, &norm);
                    if show_all {
                        let dots = if long_fmt {
                            "drwxr-xr-x 2 deploy deploy   4096 Dec 19 09:45 .\ndrwxr-xr-x 2 deploy deploy   4096 Dec 19 09:45 ..\n"
                        } else {
                            ".\n..\n"
                        };
                        if !push_out(&mut stdout, dots) {
                            continue;
                        }
                    }
                    for (name, kind) in children {
                        if !show_all && name.starts_with('.') {
                            continue;
                        }
                        let line = if long_fmt {
                            let (mode, size) = match kind {
                                EffectiveKind::Dir => ("drwxr-xr-x", 4096),
                                EffectiveKind::File => {
                                    let child_path = join_child(&norm, &name);
                                    (
                                        "-rw-r--r--",
                                        read_file_in(&self.base, &self.overlay, &child_path).map_or(0, str::len),
                                    )
                                }
                            };
                            format!("{mode} 1 deploy deploy {size:>6} Dec 19 09:45 {name}\n")
                        } else {
                            format!("{name}\n")
                        };
                        if !push_out(&mut stdout, &line) {
                            break;
                        }
                    }
                }
                Some(EffectiveKind::Dir) => {}
            }
        }

        ShellOutput { stdout, stderr, exit_code }
    }

    pub(super) fn cmd_cat(&self, cwd: &str, args: &[String], stdin: Option<&str>) -> ShellOutput {
        if args.is_empty() {
            return ok_output(stdin.unwrap_or(""));
        }
        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut exit_code = 0;
        for raw in args {
            if raw == "-" {
                let _ = push_out(&mut stdout, stdin.unwrap_or(""));
                continue;
            }
            let Ok(norm) = normalize_vfs_path(cwd, raw) else {
                let _ = push_out(&mut stderr, &format!("cat: {raw}: No such file or directory\n"));
                exit_code = 1;
                continue;
            };
            match effective_kind(&self.base, &self.overlay, &norm) {
                Some(EffectiveKind::File) => {
                    if stdout.len() < MAX_SHELL_OUTPUT_BYTES
                        && let Some(content) = read_file_in(&self.base, &self.overlay, &norm)
                    {
                        let _ = push_out(&mut stdout, content);
                    }
                }
                Some(EffectiveKind::Dir) => {
                    let _ = push_out(&mut stderr, &format!("cat: {raw}: Is a directory\n"));
                    exit_code = 1;
                }
                None => {
                    let _ = push_out(&mut stderr, &format!("cat: {raw}: No such file or directory\n"));
                    exit_code = 1;
                }
            }
        }
        ShellOutput { stdout, stderr, exit_code }
    }

    pub(super) fn cmd_echo(
        &mut self,
        cwd: &str,
        args: &[String],
        redirect: Option<&Redirect>,
    ) -> ShellOutput {
        let (no_newline, words) = if let Some(first) = args.first()
            && first == "-n"
        {
            (true, args.get(1..).unwrap_or(&[]))
        } else {
            (false, args)
        };

        let Some(redir) = redirect else {
            let mut out = String::new();
            for (i, word) in words.iter().enumerate() {
                if (i > 0 && !push_out(&mut out, " ")) || !push_out(&mut out, word) {
                    break;
                }
            }
            if !no_newline {
                let _ = push_out(&mut out, "\n");
            }
            return ShellOutput { stdout: out, stderr: String::new(), exit_code: 0 };
        };

        let mut rendered = words.join(" ");
        if !no_newline {
            rendered.push('\n');
        }

        let norm = match normalize_vfs_path(cwd, &redir.path) {
            Ok(p) => p,
            Err(err) => return err_output(&format!("echo: {err}\n")),
        };
        if norm == "/" {
            return err_output("echo: /: Is a directory\n");
        }
        let parent = parent_path(&norm);
        if !matches!(
            effective_kind(&self.base, &self.overlay, parent),
            Some(EffectiveKind::Dir)
        ) {
            return err_output(&format!("echo: {}: No such file or directory\n", redir.path));
        }
        if matches!(
            effective_kind(&self.base, &self.overlay, &norm),
            Some(EffectiveKind::Dir)
        ) {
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
}
