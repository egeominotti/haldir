use super::overlay::{EffectiveKind, effective_kind, read_file_in};
use super::parser::{err_output, ok_output, push_bounded};
use super::path::normalize_vfs_path;
use super::{MAX_SHELL_OUTPUT_BYTES, ShellOutput, VirtualFs};

fn push_out(buf: &mut String, s: &str) -> bool {
    push_bounded(buf, s, MAX_SHELL_OUTPUT_BYTES)
}

impl VirtualFs {
    pub(super) fn cmd_cd(&self, cwd: &mut String, home: &str, args: &[String]) -> ShellOutput {
        let target_raw = args.first().map_or(home, String::as_str);
        let target = match normalize_vfs_path(cwd, target_raw) {
            Ok(target) => target,
            Err(err) => return err_output(&format!("cd: {target_raw}: {}\n", err.errno_text())),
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
            let norm = match normalize_vfs_path(cwd, raw) {
                Ok(norm) => norm,
                Err(err) => {
                    let _ = push_out(&mut stderr, &format!("cat: {raw}: {}\n", err.errno_text()));
                    exit_code = 1;
                    continue;
                }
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
}
