use haldir_core::{MAX_SHELL_OUTPUT_BYTES, SafeDeceptionPayload, app_service_status};

use crate::shell_parse::{ShellReply, sanitize_ssh_text};

/// Commands the shell answers itself: `haldir-core` builtins and the session's own identity.
const LOCAL_COMMANDS: &[&str] = &[
    "pwd", "whoami", "id", "uname", "env", "ps", "cd", "ls", "cat", "echo", "mkdir", "touch",
    "rm", "cp", "mv", "grep", "find", "head", "tail", "wc", "hostname", "sudo", "ss", "netstat",
    "ip", "ssh", "scp", "psql", "mysql", "redis-cli", "nc",
];

/// Where one output stream of a command goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sink {
    Stdout,
    Stderr,
    Null,
    /// Index into [`Stage::files`].
    File(usize),
}

/// A redirection target as typed (still quoted), and whether it is appended to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RedirectFile {
    pub(crate) word: String,
    pub(crate) append: bool,
}

/// One pipeline stage: its command without redirections, and where its output goes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Stage {
    pub(crate) command: String,
    pub(crate) stdout: Sink,
    pub(crate) stderr: Sink,
    /// Files to create in order, including those a later redirection replaces.
    pub(crate) files: Vec<RedirectFile>,
}

#[derive(Default)]
struct Quoting {
    open: Option<char>,
    escaped: bool,
}

impl Quoting {
    /// Advances over `ch` and returns true if the shell reads it as syntax or as a plain
    /// character, that is outside quotes, not escaped, and not a quoting character itself.
    fn is_bare(&mut self, ch: char) -> bool {
        if self.escaped {
            self.escaped = false;
        } else if ch == '\\' && self.open != Some('\'') {
            self.escaped = true;
        } else if self.open == Some(ch) {
            self.open = None;
        } else if self.open.is_none() {
            if !matches!(ch, '\'' | '"') {
                return true;
            }
            self.open = Some(ch);
        }
        false
    }
}

pub(crate) fn split_unquoted_pipes(segment: &str) -> Vec<&str> {
    let mut quoting = Quoting::default();
    segment.split(move |ch| quoting.is_bare(ch) && ch == '|').collect()
}

fn unquoted(word: &str) -> String {
    word.replace(['\'', '"', '\\'], "")
}

/// The first word of `command` without its quoting, as in `\ls` or `'id'`.
pub(crate) fn command_name(command: &str) -> String {
    unquoted(command.split_whitespace().next().unwrap_or(""))
}

/// True if `command` runs one of `names`.
pub(crate) fn runs_one_of(command: &str, names: &[&str]) -> bool {
    names.contains(&command_name(command).as_str())
}

/// True for commands the shell answers without an LLM. An empty command only applies redirections.
pub(crate) fn is_local_command(command: &str) -> bool {
    command.trim().is_empty() || runs_one_of(command, LOCAL_COMMANDS)
}

/// Splits the redirections off one pipeline stage. Returns `None` for syntax the shell does not
/// support (input redirection, process substitution, descriptors other than 1 and 2).
pub(crate) fn parse_stage(text: &str) -> Option<Stage> {
    let mut stage = Stage {
        command: String::with_capacity(text.len()),
        stdout: Sink::Stdout,
        stderr: Sink::Stderr,
        files: Vec::new(),
    };
    let mut quoting = Quoting::default();
    let mut word_start = 0usize;
    let mut rest = text;
    while let Some(ch) = rest.chars().next() {
        let bare = quoting.is_bare(ch);
        let mut both = bare && rest.starts_with("&>");
        if !both && !(bare && ch == '>') {
            if bare && ch == '<' {
                return None;
            }
            stage.command.push(ch);
            if bare && ch.is_ascii_whitespace() {
                word_start = stage.command.len();
            }
            rest = rest.get(ch.len_utf8()..)?;
            continue;
        }

        // Digits name a descriptor only as a word of their own: `echo 2>f`, not `echo 2 >f`.
        let word = stage.command.get(word_start..)?;
        let is_fd = !both && !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
        let fd = is_fd.then(|| word.to_owned());
        if is_fd {
            stage.command.truncate(word_start);
        }
        word_start = stage.command.len();

        rest = rest.get(if both { 2 } else { 1 }..)?;
        let append = rest.starts_with('>');
        let duplicate = !both && !append && rest.starts_with('&');
        rest = rest.get(usize::from(append || duplicate)..)?.trim_start_matches([' ', '\t']);
        let mut target_quoting = Quoting::default();
        let ends_word = |c: char| c.is_ascii_whitespace() || matches!(c, '>' | '<' | '&' | '|' | ';');
        let end = rest.find(|c| target_quoting.is_bare(c) && ends_word(c)).unwrap_or(rest.len());
        let (target, tail) = rest.split_at_checked(end)?;
        rest = tail;
        if target.is_empty() || target.starts_with('(') {
            return None;
        }
        let sink = match target {
            "1" if duplicate => stage.stdout,
            "2" if duplicate => stage.stderr,
            "-" if duplicate => Sink::Null,
            _ if duplicate && fd.is_some() => return None,
            _ => {
                both |= duplicate;
                if unquoted(target) == "/dev/null" {
                    Sink::Null
                } else {
                    stage.files.push(RedirectFile { word: target.to_owned(), append });
                    Sink::File(stage.files.len().saturating_sub(1))
                }
            }
        };
        match fd.as_deref() {
            _ if both => (stage.stdout, stage.stderr) = (sink, sink),
            None | Some("1") => stage.stdout = sink,
            Some("2") => stage.stderr = sink,
            Some(_) => return None,
        }
    }
    Some(stage)
}

/// Replaces `$NAME` and `${NAME}` outside single quotes by the value `lookup` knows, escaped so
/// that it is read literally. Everything else, such as `$(cmd)`, stays as it is.
pub(crate) fn expand_variables(text: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quoting = Quoting::default();
    let mut rest = text;
    while let Some(ch) = rest.chars().next() {
        if ch == '$'
            && !quoting.escaped
            && quoting.open != Some('\'')
            && out.len() < MAX_SHELL_OUTPUT_BYTES
            && let Some((name, tail)) = variable_name(rest)
            && let Some(value) = lookup(name)
        {
            for c in value.chars() {
                let special = match quoting.open {
                    Some(_) => matches!(c, '"' | '\\' | '$' | '`'),
                    None => !c.is_ascii_alphanumeric() && !"/._-:@%+=,".contains(c),
                };
                if special {
                    out.push('\\');
                }
                out.push(c);
            }
            rest = tail;
            continue;
        }
        let _ = quoting.is_bare(ch);
        out.push(ch);
        rest = rest.get(ch.len_utf8()..).unwrap_or("");
    }
    out
}

/// Reads `$NAME` or `${NAME}` at the start of `text`; returns the name and what follows it.
fn variable_name(text: &str) -> Option<(&str, &str)> {
    let body = text.strip_prefix('$')?;
    let braced = body.strip_prefix('{');
    let start = braced.unwrap_or(body);
    let end = start
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(start.len());
    let (name, tail) = start.split_at_checked(end)?;
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let tail = if braced.is_some() { tail.strip_prefix('}')? } else { tail };
    Some((name, tail))
}

/// Reply for a segment that nothing could run. `command not found` is said only of commands the
/// shell does not have: an existing one used with unsupported syntax fails without a message.
pub(crate) fn deterministic_not_found(segment: &str, allowed_origin: &str) -> ShellReply {
    // The seeded README and `sudo -l` name this command, so it needs an answer without an LLM.
    if let Some(status) = app_service_status(segment) {
        let stdout = sanitize_ssh_text(status, allowed_origin, "");
        return ShellReply { stdout, stderr: SafeDeceptionPayload::default(), exit_code: 0 };
    }
    let unknown = split_unquoted_pipes(segment)
        .into_iter()
        .map(|text| match parse_stage(text) {
            Some(stage) => (stage.command, stage.stderr),
            None => (text.to_owned(), Sink::Stderr),
        })
        .find(|(command, _)| !is_local_command(command));
    let mut reply = ShellReply {
        stdout: SafeDeceptionPayload::default(),
        stderr: SafeDeceptionPayload::default(),
        exit_code: 1,
    };
    if let Some((command, sink)) = unknown {
        reply.exit_code = 127;
        let text = sanitize_ssh_text(
            &format!("bash: {}: command not found\n", command_name(&command)),
            allowed_origin,
            "bash: command not found\n",
        );
        match sink {
            Sink::Stdout => reply.stdout = text,
            Sink::Stderr => reply.stderr = text,
            Sink::Null | Sink::File(_) => {}
        }
    }
    reply
}
