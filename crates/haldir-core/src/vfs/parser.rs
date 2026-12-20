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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedCommand {
    pub(super) tokens: Vec<String>,
    pub(super) redirect: Option<Redirect>,
}

pub(super) fn tokenize_command(input: &str) -> Result<ParsedCommand, ()> {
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
