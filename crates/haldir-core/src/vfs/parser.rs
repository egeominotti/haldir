use super::host::ShellHost;
use super::{MAX_SHELL_OUTPUT_BYTES, ShellOutput};

/// Appends up to `max_bytes - buf.len()` bytes of `s` onto `buf`, truncating at a valid UTF-8
/// character boundary. Returns `true` if all of `s` fit, or `false` once the cap is reached.
pub(super) fn push_bounded(buf: &mut String, s: &str, max_bytes: usize) -> bool {
    let remaining = max_bytes.saturating_sub(buf.len());
    if remaining == 0 {
        return false;
    }
    if s.len() <= remaining {
        buf.push_str(s);
        true
    } else {
        let end = s.floor_char_boundary(remaining);
        if let Some(prefix) = s.get(..end) {
            buf.push_str(prefix);
        }
        false
    }
}

/// Truncates `buf` in place to at most `max_bytes` on a valid UTF-8 character boundary.
pub(super) fn truncate_utf8_in_place(buf: &mut String, max_bytes: usize) {
    if buf.len() > max_bytes {
        let end = buf.floor_char_boundary(max_bytes);
        buf.truncate(end);
    }
}

pub(super) fn ok_output(stdout: &str) -> ShellOutput {
    let mut out = String::new();
    let _ = push_bounded(&mut out, stdout, MAX_SHELL_OUTPUT_BYTES);
    ShellOutput {
        stdout: out,
        stderr: String::new(),
        exit_code: 0,
    }
}

pub(super) fn err_output(stderr: &str) -> ShellOutput {
    let mut out = String::new();
    let _ = push_bounded(&mut out, stderr, MAX_SHELL_OUTPUT_BYTES);
    ShellOutput {
        stdout: String::new(),
        stderr: out,
        exit_code: 1,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Redirect {
    pub(super) path: String,
    pub(super) append: bool,
}

/// Collects the errors of a command that goes on with its other operands after a failing one.
#[derive(Default)]
pub(super) struct OperandErrors {
    stderr: String,
    failed: bool,
}

impl OperandErrors {
    pub(super) fn warn(&mut self, line: &str) {
        let _ = push_bounded(&mut self.stderr, line, MAX_SHELL_OUTPUT_BYTES);
    }

    pub(super) fn fail(&mut self, line: &str) {
        self.warn(line);
        self.failed = true;
    }

    pub(super) fn into_output(self) -> ShellOutput {
        ShellOutput {
            stdout: String::new(),
            stderr: self.stderr,
            exit_code: i32::from(self.failed),
        }
    }
}

/// One word of a command line after quote removal and tilde expansion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Word {
    pub(super) text: String,
    /// The word as a filename pattern, with its quoted characters escaped by a backslash. Set only
    /// if it has an unquoted wildcard.
    pub(super) pattern: Option<String>,
}

#[derive(Default)]
struct WordBuilder {
    text: String,
    pattern: String,
    started: bool,
    has_wildcard: bool,
    /// Length of `text` at the first quoting character.
    quoted_at: Option<usize>,
}

impl WordBuilder {
    fn quote(&mut self) {
        self.started = true;
        self.quoted_at.get_or_insert(self.text.len());
    }

    fn push(&mut self, ch: char) {
        self.started = true;
        self.has_wildcard |= matches!(ch, '*' | '?' | '[');
        self.text.push(ch);
        self.pattern.push(ch);
    }

    fn push_quoted(&mut self, ch: char) {
        if matches!(ch, '*' | '?' | '[' | ']' | '-' | '!' | '^' | '\\') {
            self.pattern.push('\\');
        }
        self.text.push(ch);
        self.pattern.push(ch);
    }

    /// Ends the word, if one was started. A leading `~` or `~user` becomes a home directory unless
    /// a part of it is quoted.
    fn finish(&mut self, home: &str, host: &ShellHost) -> Option<Word> {
        let mut word = std::mem::take(self);
        if !word.started {
            return None;
        }
        let user_len = word.text.find('/').unwrap_or(word.text.len());
        if word.quoted_at.is_none_or(|at| at > user_len) {
            let directory = match word.text.get(..user_len) {
                Some("~") => Some(home.to_owned()),
                Some(user) => user.strip_prefix('~').filter(|user| host.uid_of(user).is_some()).map(ShellHost::home_of),
                _ => None,
            };
            if let Some(directory) = directory {
                word.text.replace_range(..user_len, &directory);
                word.pattern.replace_range(..user_len, &directory);
            }
        }
        Some(Word {
            text: word.text,
            pattern: word.has_wildcard.then_some(word.pattern),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedCommand {
    pub(super) words: Vec<Word>,
    pub(super) redirect: Option<Redirect>,
}

/// Whether a `$` before `next` starts an expansion. Otherwise it is an ordinary character, as in
/// `grep "^$"`.
fn starts_expansion(next: Option<&char>) -> bool {
    next.is_some_and(|c| c.is_alphanumeric() || "_{([*@#?$!-".contains(*c))
}

/// Splits a simple command into words. `home` is what a leading `~` stands for, and `host` knows the
/// homes of the others.
pub(super) fn tokenize_command(input: &str, home: &str, host: &ShellHost) -> Result<ParsedCommand, ()> {
    let mut words = Vec::new();
    let mut current = WordBuilder::default();
    let mut in_single = false;
    let mut in_double = false;
    let mut redirect: Option<Redirect> = None;
    let mut expect_redirect_target: Option<bool> = None;

    let chars: Vec<char> = input.chars().collect();
    let mut idx = 0usize;

    let flush_token = |words: &mut Vec<Word>,
                       current: &mut WordBuilder,
                       redirect: &mut Option<Redirect>,
                       expect_redirect_target: &mut Option<bool>|
     -> Result<(), ()> {
        let Some(word) = current.finish(home, host) else {
            return Ok(());
        };
        if let Some(append) = expect_redirect_target.take() {
            if redirect.is_some() {
                return Err(());
            }
            *redirect = Some(Redirect {
                path: word.text,
                append,
            });
        } else {
            words.push(word);
        }
        Ok(())
    };

    while let Some(&ch) = chars.get(idx) {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push_quoted(ch);
            }
            idx = idx.saturating_add(1);
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    // Inside double quotes a backslash is dropped only before these characters.
                    match chars.get(idx.saturating_add(1)) {
                        Some(&next @ ('$' | '`' | '"' | '\\')) => {
                            current.push_quoted(next);
                            idx = idx.saturating_add(1);
                        }
                        Some('\n') => idx = idx.saturating_add(1),
                        Some(_) => current.push_quoted(ch),
                        None => return Err(()),
                    }
                }
                '`' => return Err(()),
                '$' if starts_expansion(chars.get(idx.saturating_add(1))) => return Err(()),
                other => current.push_quoted(other),
            }
            idx = idx.saturating_add(1);
            continue;
        }

        match ch {
            ' ' | '\t' => {
                flush_token(
                    &mut words,
                    &mut current,
                    &mut redirect,
                    &mut expect_redirect_target,
                )?;
            }
            '\'' => {
                in_single = true;
                current.quote();
            }
            '"' => {
                in_double = true;
                current.quote();
            }
            '\\' => {
                if let Some(&next) = chars.get(idx.saturating_add(1)) {
                    current.quote();
                    current.push_quoted(next);
                    idx = idx.saturating_add(1);
                } else {
                    return Err(());
                }
            }
            '>' => {
                flush_token(
                    &mut words,
                    &mut current,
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
            '|' | ';' | '&' | '<' | '`' | '\n' | '\r' => return Err(()),
            '$' if matches!(chars.get(idx.saturating_add(1)), Some('\'' | '"')) => return Err(()),
            '$' if starts_expansion(chars.get(idx.saturating_add(1))) => return Err(()),
            other => {
                current.push(other);
            }
        }
        idx = idx.saturating_add(1);
    }

    if in_single || in_double {
        return Err(());
    }
    flush_token(
        &mut words,
        &mut current,
        &mut redirect,
        &mut expect_redirect_target,
    )?;
    if expect_redirect_target.is_some() {
        return Err(());
    }

    Ok(ParsedCommand { words, redirect })
}
