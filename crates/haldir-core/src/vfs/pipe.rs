use super::budget::ScanBudget;
use super::parser::{push_bounded, tokenize_command, truncate_utf8_in_place};
use super::{BuiltinResult, MAX_SHELL_OUTPUT_BYTES, ShellOutput, VirtualFs};

pub(super) const MAX_PIPE_STAGES: usize = 4;

pub(super) fn is_pipe_safe_builtin(cmd: &str) -> bool {
    matches!(
        cmd,
        "pwd"
            | "whoami"
            | "id"
            | "uname"
            | "env"
            | "ps"
            | "ls"
            | "cat"
            | "echo"
            | "grep"
            | "find"
            | "head"
            | "tail"
            | "wc"
            | "w"
            | "who"
            | "uptime"
            | "last"
            | "date"
            | "systemctl"
    )
}

pub(super) fn split_pipeline(input: &str) -> Result<Vec<&str>, ()> {
    let mut stages = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut iter = input.char_indices().peekable();

    while let Some((idx, ch)) = iter.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '|' => {
                if matches!(iter.peek(), Some((_, '|'))) {
                    return Err(());
                }
                let seg = input.get(start..idx).ok_or(())?.trim();
                if seg.is_empty() || stages.len().saturating_add(1) >= MAX_PIPE_STAGES {
                    return Err(());
                }
                stages.push(seg);
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }

    if in_single || in_double || escaped {
        return Err(());
    }
    let tail = input.get(start..).ok_or(())?.trim();
    if tail.is_empty() {
        return Err(());
    }
    stages.push(tail);
    Ok(stages)
}

impl VirtualFs {
    pub(super) fn execute_pipeline(
        &self,
        cwd: &str,
        home: &str,
        stages: &[&str],
        budget: &mut ScanBudget,
    ) -> BuiltinResult {
        let mut parsed_stages = Vec::with_capacity(stages.len());
        for stage in stages {
            let Ok(parsed) = tokenize_command(stage, home, &self.host) else {
                return BuiltinResult::NeedsLlm;
            };
            let Some(cmd) = parsed.words.first() else {
                return BuiltinResult::NeedsLlm;
            };
            if parsed.redirect.is_some() || !is_pipe_safe_builtin(&cmd.text) {
                return BuiltinResult::NeedsLlm;
            }
            parsed_stages.push(parsed.words);
        }

        let mut prev_stdout: Option<String> = None;
        let mut stderr = String::new();
        let mut exit_code = 0;

        for words in parsed_stages {
            let words = self.expand_words(cwd, &words, budget);
            let Some((cmd, args)) = words.split_first() else {
                return BuiltinResult::NeedsLlm;
            };
            let Some(mut out) =
                self.dispatch_pure_builtin(cwd, cmd, args, prev_stdout.as_deref(), budget)
            else {
                return BuiltinResult::NeedsLlm;
            };
            let _ = push_bounded(&mut stderr, &out.stderr, MAX_SHELL_OUTPUT_BYTES);
            truncate_utf8_in_place(&mut out.stdout, MAX_SHELL_OUTPUT_BYTES);
            exit_code = out.exit_code;
            prev_stdout = Some(out.stdout);
        }

        let mut stdout = prev_stdout.unwrap_or_default();
        truncate_utf8_in_place(&mut stdout, MAX_SHELL_OUTPUT_BYTES);
        truncate_utf8_in_place(&mut stderr, MAX_SHELL_OUTPUT_BYTES);

        BuiltinResult::Handled(ShellOutput {
            stdout,
            stderr,
            exit_code,
        })
    }
}
