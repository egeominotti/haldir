use haldir_core::ShellOutput;

const MAX_LINE_BYTES: usize = 4096;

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

pub(crate) fn deterministic_not_found(segment: &str) -> ShellOutput {
    let cmd = segment.split_whitespace().next().unwrap_or(segment);
    ShellOutput {
        stdout: String::new(),
        stderr: format!("bash: {cmd}: command not found\n"),
        exit_code: 127,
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
