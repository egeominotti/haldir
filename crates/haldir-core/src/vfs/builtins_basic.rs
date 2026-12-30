use super::access::ENTER;
use super::overlay::{EffectiveKind, read_file_in};
use super::parser::{err_output, ok_output, push_bounded};
use super::types::{IS_A_DIRECTORY, NOT_A_DIRECTORY, PERMISSION_DENIED};
use super::{MAX_SHELL_OUTPUT_BYTES, ShellOutput, VirtualFs};

fn push_out(buf: &mut String, s: &str) -> bool {
    push_bounded(buf, s, MAX_SHELL_OUTPUT_BYTES)
}

impl VirtualFs {
    pub(super) fn cmd_cd(&self, cwd: &mut String, home: &str, args: &[String]) -> ShellOutput {
        let target_raw = args.first().map_or(home, String::as_str);
        let entered = match self.resolve(cwd, target_raw) {
            Ok((_, EffectiveKind::File)) => Err(NOT_A_DIRECTORY),
            Ok((target, kind)) if self.may(&target, kind, ENTER) => Ok(target),
            Ok(_) => Err(PERMISSION_DENIED),
            Err(errno) => Err(errno),
        };
        match entered {
            Ok(target) => {
                *cwd = target;
                ok_output("")
            }
            Err(errno) => err_output(&format!("cd: {target_raw}: {errno}\n")),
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
            let errno = match self.open(cwd, raw) {
                Ok((path, EffectiveKind::File)) => {
                    if stdout.len() < MAX_SHELL_OUTPUT_BYTES
                        && let Some(content) = read_file_in(&self.base, &self.overlay, &path)
                    {
                        let _ = push_out(&mut stdout, content);
                    }
                    continue;
                }
                Ok(_) => IS_A_DIRECTORY,
                Err(errno) => errno,
            };
            let _ = push_out(&mut stderr, &format!("cat: {raw}: {errno}\n"));
            exit_code = 1;
        }
        ShellOutput { stdout, stderr, exit_code }
    }
}
