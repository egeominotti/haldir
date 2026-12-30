use std::borrow::Cow;

use haldir_core::{BuiltinResult, MAX_CHAIN_SEGMENTS, MAX_SHELL_OUTPUT_BYTES, ScanBudget, ShellOutput};

use super::SessionShell;
use crate::shell_parse::{MAX_LINE_BYTES, push_capped, sanitize_stderr};
use crate::shell_stage::{
    RedirectFile, Sink, Stage, expand_variables, is_local_command, parse_stage, runs_one_of,
    split_unquoted_pipes,
};

/// Builtins that read their standard input in a pipeline; the others ignore it.
const STDIN_READERS: &[&str] = &["cat", "grep", "head", "tail", "wc"];

/// Builtins that change the filesystem.
const WRITERS: &[&str] = &["mkdir", "touch", "rm", "cp", "mv"];

/// Files one chain segment may redirect to. Every write copies the filesystem overlay, so a line of
/// nothing but redirections would otherwise be expensive.
const MAX_REDIRECT_FILES: usize = 8;

/// Outcome of a chain segment run without an LLM.
#[derive(Default)]
pub(super) struct LocalRun {
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) exit_code: i32,
    /// The filesystem may have changed.
    pub(super) wrote: bool,
}

impl LocalRun {
    fn fail(&mut self, message: &str) {
        let _ = push_capped(&mut self.stderr, message, MAX_SHELL_OUTPUT_BYTES);
        self.exit_code = 1;
    }
}

impl SessionShell {
    /// Runs one chain segment as the logged-in user: variables, pipeline stages, redirections.
    /// Returns `None` if it needs a command or syntax only an LLM can answer.
    pub(super) fn run_local(
        &mut self,
        segment: &str,
        allowed_origin: &str,
        budget: &mut ScanBudget,
    ) -> Option<LocalRun> {
        let expanded = expand_variables(segment, |name| self.env_var(name));
        let texts = split_unquoted_pipes(&expanded);
        let piped = texts.len() > 1;
        if texts.len() > MAX_CHAIN_SEGMENTS {
            return None;
        }
        let texts: Vec<Cow<'_, str>> = texts.into_iter().map(|text| self.without_alias(text)).collect();
        let stages = texts.iter().map(|text| parse_stage(text)).collect::<Option<Vec<Stage>>>()?;
        if stages.iter().map(|stage| stage.files.len()).sum::<usize>() > MAX_REDIRECT_FILES {
            return None;
        }
        // Checked before anything runs, so that a segment left to the LLM has no effect here.
        let runnable = |stage: &Stage| match stage.command.trim().is_empty() {
            true => !piped || !stage.files.is_empty(),
            false => is_local_command(&stage.command),
        };
        if (piped || stages.iter().any(|s| !s.files.is_empty())) && !stages.iter().all(runnable) {
            return None;
        }
        if !piped {
            return self.run_stages(&stages, allowed_origin, budget);
        }
        // Every stage runs in a subshell, so `cd` does not outlive the pipeline.
        let cwd = self.cwd.clone();
        let run = self.run_stages(&stages, allowed_origin, budget);
        self.cwd = cwd;
        run
    }

    fn run_stages(
        &mut self,
        stages: &[Stage],
        allowed_origin: &str,
        budget: &mut ScanBudget,
    ) -> Option<LocalRun> {
        let mut run = LocalRun::default();
        let mut stdin: Option<String> = None;
        for stage in stages {
            if !budget.may_check_more() {
                return Some(run);
            }
            self.run_stage(stage, stdin.as_deref(), allowed_origin, &mut run, budget)?;
            stdin = Some(std::mem::take(&mut run.stdout));
        }
        run.stdout = stdin.unwrap_or_default();
        Some(run)
    }

    fn run_stage(
        &mut self,
        stage: &Stage,
        stdin: Option<&str>,
        allowed_origin: &str,
        run: &mut LocalRun,
        budget: &mut ScanBudget,
    ) -> Option<()> {
        for file in &stage.files {
            if let Err(message) = self.write_redirect(file, "", file.append, budget) {
                run.fail(&message);
                return Some(());
            }
            run.wrote = true;
        }
        let out = self.run_command(stage.command.trim(), stdin, budget)?;
        run.exit_code = out.exit_code;
        // Also after a failure: the other operands may have changed something.
        run.wrote |= runs_one_of(&stage.command, WRITERS);
        // Here, because `2>&1` or a file would carry it on as output, which is dropped if rejected.
        budget.check(&out.stderr);
        let stderr = sanitize_stderr(&self.signed(&out.stderr), allowed_origin);
        for (sink, text) in [(stage.stdout, out.stdout), (stage.stderr, stderr)] {
            match sink {
                Sink::Stdout => {
                    let _ = push_capped(&mut run.stdout, &text, MAX_SHELL_OUTPUT_BYTES);
                }
                Sink::Stderr => {
                    let _ = push_capped(&mut run.stderr, &text, MAX_SHELL_OUTPUT_BYTES);
                }
                Sink::Null => {}
                Sink::File(index) => {
                    if let Some(file) = stage.files.get(index)
                        && let Err(message) = self.write_redirect(file, &text, true, budget)
                    {
                        run.fail(&message);
                    }
                }
            }
        }
        Some(())
    }

    fn run_command(
        &mut self,
        command: &str,
        stdin: Option<&str>,
        budget: &mut ScanBudget,
    ) -> Option<ShellOutput> {
        if runs_one_of(command, &["history"]) {
            // A shell that runs one command keeps no history.
            if !(self.is_typed && self.has_terminal) {
                return Some(ShellOutput { stdout: String::new(), stderr: String::new(), exit_code: 0 });
            }
            let saved = self.vfs.read_file(&format!("{}/.bash_history", self.host.home())).unwrap_or("");
            return Some(self.history.list(command.split_whitespace().skip(1), saved));
        }
        let line = match stdin {
            Some(input) if runs_one_of(command, STDIN_READERS) => {
                Cow::Owned(format!("echo -n {} | {command}", single_quoted(input)))
            }
            _ => Cow::Borrowed(command),
        };
        let home = self.host.home();
        match self.vfs.execute_builtin_with_home(&mut self.cwd, &home, &line, budget) {
            BuiltinResult::Handled(out) => Some(out),
            BuiltinResult::NeedsLlm => None,
        }
    }

    /// Writes `text` to a redirection target through the `echo` builtin, which checks the path.
    fn write_redirect(
        &mut self,
        file: &RedirectFile,
        text: &str,
        append: bool,
        budget: &mut ScanBudget,
    ) -> Result<(), String> {
        let operator = if append { ">>" } else { ">" };
        let line = format!("echo -n {} {operator} {}", single_quoted(text), file.word);
        let home = self.host.home();
        match self.vfs.execute_builtin_with_home(&mut self.cwd, &home, &line, budget) {
            BuiltinResult::Handled(out) if out.exit_code == 0 => Ok(()),
            BuiltinResult::Handled(out) => {
                let reason = out.stderr.strip_prefix("echo: ").unwrap_or(&out.stderr);
                Err(format!("{}: {}", self.speaker(), reason.strip_prefix("bash: ").unwrap_or(reason)))
            }
            BuiltinResult::NeedsLlm => Err(format!("{}: {}: ambiguous redirect\n", self.speaker(), file.word)),
        }
    }

    /// Puts in what an alias of `~/.bashrc` stands for, such as `ll`. Only a shell in which somebody
    /// types has them.
    fn without_alias<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let (word, rest) = text.trim_start().split_once(' ').unwrap_or((text.trim(), ""));
        if word.is_empty() || !self.is_typed {
            return Cow::Borrowed(text);
        }
        // Read for every command, so a visitor who makes it long goes without.
        let file = self.vfs.read_file(&format!("{}/.bashrc", self.host.home())).unwrap_or("");
        let value = file.get(..file.len().min(MAX_LINE_BYTES)).unwrap_or("").lines().find_map(|line| {
            line.strip_prefix("alias ")?.strip_prefix(word)?.strip_prefix("='")?.strip_suffix('\'')
        });
        match value {
            Some(value) if value.len() + rest.len() < MAX_LINE_BYTES && !value.contains(['|', ';', '&', '<', '>', '$', '`']) => {
                Cow::Owned(format!("{value} {rest}"))
            }
            _ => Cow::Borrowed(text),
        }
    }

    /// How bash names itself in an error: a login shell with a dash, and with the number of the line
    /// if it was given a command.
    pub(super) const fn speaker(&self) -> &'static str {
        if self.is_typed { "-bash" } else { "bash: line 1" }
    }

    /// The errors of a builtin of bash, `cd` or `history`, and of a redirection begin with its name.
    fn signed<'a>(&self, errors: &'a str) -> Cow<'a, str> {
        match errors.strip_prefix("bash: ") {
            Some(error) => Cow::Owned(format!("{}: {error}", self.speaker())),
            None if errors.starts_with("cd: ") => Cow::Owned(format!("{}: {errors}", self.speaker())),
            None => Cow::Borrowed(errors),
        }
    }

    fn env_var(&self, name: &str) -> Option<String> {
        self.vfs
            .environment(&self.cwd)
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('=').map(str::to_owned))
    }
}

fn single_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}
