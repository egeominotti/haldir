use haldir_core::{PassiveOnlySanitizer, SafeDeceptionPayload};
use tracing::warn;

pub(crate) const MAX_LINE_BYTES: usize = 4096;

pub(crate) struct ShellReply {
    pub(crate) stdout: SafeDeceptionPayload,
    pub(crate) stderr: SafeDeceptionPayload,
    pub(crate) exit_code: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChainSep {
    Start,
    And,
    Always,
}

pub(crate) struct PtyInputResult {
    pub(crate) echo: Vec<u8>,
    pub(crate) submitted_lines: Vec<(String, bool)>,
    pub(crate) exit_requested: bool,
}

pub(crate) struct PtyLineBuffer {
    line_buf: String,
    had_backspace: bool,
    last_was_cr: bool,
}

impl PtyLineBuffer {
    pub(crate) fn new() -> Self {
        Self {
            line_buf: String::new(),
            had_backspace: false,
            last_was_cr: false,
        }
    }

    pub(crate) fn feed(&mut self, bytes: &[u8]) -> PtyInputResult {
        let mut echo = Vec::new();
        let mut submitted_lines = Vec::new();
        let mut exit_requested = false;

        for &byte in bytes {
            if byte == b'\n' && self.last_was_cr {
                self.last_was_cr = false;
                continue;
            }
            self.last_was_cr = false;

            match byte {
                b'\r' | b'\n' => {
                    self.last_was_cr = byte == b'\r';
                    echo.extend_from_slice(b"\r\n");
                    let line = std::mem::take(&mut self.line_buf);
                    let had_typos = std::mem::take(&mut self.had_backspace);
                    submitted_lines.push((line, had_typos));
                }
                0x08 | 0x7f => {
                    if self.line_buf.pop().is_some() {
                        self.had_backspace = true;
                        echo.extend_from_slice(b"\x08 \x08");
                    }
                }
                0x03 => {
                    self.line_buf.clear();
                    self.had_backspace = false;
                    echo.extend_from_slice(b"^C\r\n");
                }
                0x04 if self.line_buf.is_empty() => {
                    exit_requested = true;
                    break;
                }
                0x20..=0x7e if self.line_buf.len() < MAX_LINE_BYTES => {
                    self.line_buf.push(char::from(byte));
                    echo.push(byte);
                }
                _ => {}
            }
        }

        PtyInputResult {
            echo,
            submitted_lines,
            exit_requested,
        }
    }
}

/// Sanitizes generated SSH output through `PassiveOnlySanitizer`, substituting a safe
/// passive fallback if any reverse-shell or disallowed outbound URL pattern is detected.
pub(crate) fn sanitize_ssh_text(
    raw: &str,
    allowed_origin: &str,
    fallback: &str,
) -> SafeDeceptionPayload {
    match PassiveOnlySanitizer::sanitize(raw, allowed_origin) {
        Ok(payload) => payload,
        Err(violation) => {
            metrics::counter!("haldir_ssh_sanitizer_blocked_total").increment(1);
            warn!(%violation, "blocked unsafe SSH output via PassiveOnlySanitizer");
            PassiveOnlySanitizer::sanitize(fallback, allowed_origin).unwrap_or_default()
        }
    }
}

pub(crate) fn format_pty_crlf(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut prev_cr = false;
    for ch in text.chars() {
        if ch == '\n' && !prev_cr {
            out.push('\r');
        }
        out.push(ch);
        prev_cr = ch == '\r';
    }
    out
}

const TIER0_BUILTINS: &[&str] = &[
    "pwd", "whoami", "id", "uname", "env", "ps", "cd", "ls", "cat", "echo", "mkdir", "touch",
    "rm", "cp", "mv", "grep", "find", "head", "tail", "wc",
];

fn split_unquoted_pipes(segment: &str) -> Vec<&str> {
    let mut stages = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, ch) in segment.char_indices() {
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
        if !in_double && ch == '\'' {
            in_single = true;
            continue;
        }
        if ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_double && ch == '|' {
            if let Some(stage) = segment.get(start..idx) {
                stages.push(stage);
            }
            start = idx.saturating_add(1);
        }
    }
    if let Some(tail) = segment.get(start..) {
        stages.push(tail);
    }
    stages
}

fn unknown_command_name(segment: &str) -> &str {
    let stages = split_unquoted_pipes(segment);
    if stages.len() > 1 {
        for stage in &stages {
            if let Some(cmd) = stage.split_whitespace().next()
                && !TIER0_BUILTINS.contains(&cmd)
            {
                return cmd;
            }
        }
        if let Some(last) = stages.last()
            && let Some(cmd) = last.split_whitespace().next()
        {
            return cmd;
        }
    }
    segment.split_whitespace().next().unwrap_or(segment)
}

pub(crate) fn deterministic_not_found(segment: &str, allowed_origin: &str) -> ShellReply {
    let cmd = unknown_command_name(segment);
    let stderr = sanitize_ssh_text(
        &format!("bash: {cmd}: command not found\n"),
        allowed_origin,
        "bash: command not found\n",
    );
    ShellReply {
        stdout: SafeDeceptionPayload::default(),
        stderr,
        exit_code: 127,
    }
}

pub(crate) fn command_too_long_reply(allowed_origin: &str) -> ShellReply {
    ShellReply {
        stdout: SafeDeceptionPayload::default(),
        stderr: sanitize_ssh_text(
            "bash: command line too long\n",
            allowed_origin,
            "bash: command line too long\n",
        ),
        exit_code: 126,
    }
}

pub(crate) fn is_mutating_command(segment: &str) -> bool {
    let cmd = segment.split_whitespace().next().unwrap_or("");
    matches!(cmd, "mkdir" | "touch" | "rm" | "cp" | "mv") || segment.contains('>')
}

pub(crate) fn split_command_chain(cmdline: &str) -> Vec<(ChainSep, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut next_sep = ChainSep::Start;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let chars: Vec<char> = cmdline.chars().collect();
    let mut idx = 0usize;

    while let Some(&ch) = chars.get(idx) {
        if escaped {
            current.push(ch);
            escaped = false;
            idx += 1;
            continue;
        }
        if !in_single && ch == '\\' {
            current.push(ch);
            escaped = true;
            idx += 1;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            current.push(ch);
            idx += 1;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            current.push(ch);
            idx += 1;
            continue;
        }
        if !in_single && !in_double {
            if ch == '&' && chars.get(idx + 1) == Some(&'&') {
                out.push((next_sep, std::mem::take(&mut current)));
                next_sep = ChainSep::And;
                idx += 2;
                continue;
            }
            if ch == ';' {
                out.push((next_sep, std::mem::take(&mut current)));
                next_sep = ChainSep::Always;
                idx += 1;
                continue;
            }
        }
        current.push(ch);
        idx += 1;
    }
    if !current.trim().is_empty() || out.is_empty() {
        out.push((next_sep, current));
    }
    out
}

pub(crate) fn push_capped(dst: &mut String, src: &str, max_bytes: usize) -> bool {
    let remaining = max_bytes.saturating_sub(dst.len());
    if remaining == 0 {
        return false;
    }
    if src.len() <= remaining {
        dst.push_str(src);
        return true;
    }
    let mut end = remaining;
    while end > 0 && !src.is_char_boundary(end) {
        end -= 1;
    }
    if let Some(slice) = src.get(..end) {
        dst.push_str(slice);
    }
    false
}
