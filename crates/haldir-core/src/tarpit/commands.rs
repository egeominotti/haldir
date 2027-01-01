use super::SanitizerViolation;
use super::commands_prefilter::{self, HIT_CMD_SEG, HIT_DIRECT_REV, HIT_ENV, HIT_SECRET};

fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(super) fn has_word_boundary_before(haystack: &[u8], idx: usize) -> bool {
    idx == 0 || !haystack.get(idx - 1).copied().is_some_and(is_word_char)
}

pub(super) fn has_word_boundary_after(haystack: &[u8], end: usize) -> bool {
    end >= haystack.len() || !haystack.get(end).copied().is_some_and(is_word_char)
}

fn find_word_bounded(haystack: &str, needle: &str) -> Option<usize> {
    let bytes = haystack.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = haystack.get(offset..)?.find(needle) {
        let start = offset.saturating_add(rel);
        let end = start.saturating_add(needle.len());
        if has_word_boundary_before(bytes, start) && has_word_boundary_after(bytes, end) {
            return Some(start);
        }
        offset = start.saturating_add(1);
    }
    None
}

const fn is_token_wrapper(b: u8) -> bool {
    matches!(
        b,
        b'\'' | b'"' | b'`' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b',' | b':' | b'$'
    )
}

fn strip_token_wrappers(tok: &str) -> &str {
    let bytes = tok.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && bytes.get(start).copied().is_some_and(is_token_wrapper) {
        start = start.saturating_add(1);
    }
    while end > start
        && bytes
            .get(end.saturating_sub(1))
            .copied()
            .is_some_and(is_token_wrapper)
    {
        end = end.saturating_sub(1);
    }
    tok.get(start..end).unwrap_or(tok)
}

fn command_basename(tok: &str) -> &str {
    match tok.as_bytes().iter().rposition(|&b| b == b'/' || b == b'\\') {
        Some(idx) => tok.get(idx.saturating_add(1)..).unwrap_or(tok),
        None => tok,
    }
}

fn is_python_command(cmd: &str) -> bool {
    if cmd == "python" {
        return true;
    }
    let suffix = cmd
        .strip_prefix("python2")
        .or_else(|| cmd.strip_prefix("python3"));
    suffix.is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

fn is_powershell_encoded_flag(tok: &str) -> bool {
    let flag = tok.split_once(':').map_or(tok, |(f, _)| f);
    matches!(flag, "-e" | "-ec" | "-en") || flag.starts_with("-enc")
}

fn is_attached_short_flag_with(tok: &str, target: char) -> bool {
    let Some(rest) = tok.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    let alpha_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    if alpha_len == 0 || alpha_len > 8 {
        return false;
    }
    let prefix = rest.get(..alpha_len).unwrap_or("");
    if !prefix.contains(target) {
        return false;
    }
    alpha_len == rest.len() || matches!(rest.as_bytes().get(alpha_len), Some(b'\'' | b'"' | b'/'))
}

fn check_all_command_segments(haystack: &str) -> Result<(), SanitizerViolation> {
    let mut last_socket_pos: Option<Option<usize>> = None;
    let bytes = haystack.as_bytes();
    let mut start = 0usize;
    let mut idx = 0usize;

    while let Some(&b) = bytes.get(idx) {
        let sep_len = match b {
            b'\n' | b'\r' | b';' => Some(1),
            b'|' | b'&' => Some(if bytes.get(idx.saturating_add(1)) == Some(&b) { 2 } else { 1 }),
            _ => None,
        };
        if let Some(len) = sep_len {
            let next_start = idx.saturating_add(len);
            if let Some(seg) = haystack.get(start..idx) {
                check_segment_commands(seg, haystack, next_start, &mut last_socket_pos)?;
            }
            idx = next_start;
            start = next_start;
            continue;
        }
        idx = idx.saturating_add(1);
    }
    if let Some(seg) = haystack.get(start..) {
        check_segment_commands(seg, haystack, haystack.len(), &mut last_socket_pos)?;
    }
    Ok(())
}

fn check_segment_commands(
    seg: &str,
    haystack: &str,
    next_start: usize,
    last_socket_pos: &mut Option<Option<usize>>,
) -> Result<(), SanitizerViolation> {
    let mut saw_nc = false;
    let mut saw_shell: Option<&'static str> = None;
    let mut saw_python = false;
    let mut saw_python_c = false;
    let mut saw_powershell = false;
    // Looked for once per segment, however often it names `socat`.
    let mut runs_program: Option<bool> = None;

    for raw_tok in seg
        .split_ascii_whitespace()
        .map(strip_token_wrappers)
        .filter(|t| !t.is_empty())
    {
        if saw_nc
            && (raw_tok.starts_with("-e")
                || raw_tok.starts_with("-c")
                || raw_tok.starts_with("--exec")
                || raw_tok.starts_with("--sh-exec")
                || is_attached_short_flag_with(raw_tok, 'e')
                || is_attached_short_flag_with(raw_tok, 'c'))
        {
            return Err(SanitizerViolation::ReverseShell { pattern: "nc -e" });
        }
        if let Some(shell_pat) = saw_shell
            && (raw_tok == "-i"
                || is_attached_short_flag_with(raw_tok, 'i')
                || raw_tok.contains("/dev/tcp"))
        {
            return Err(SanitizerViolation::ReverseShell { pattern: shell_pat });
        }
        if saw_python {
            if !saw_python_c
                && (raw_tok.starts_with("-c") || is_attached_short_flag_with(raw_tok, 'c'))
            {
                saw_python_c = true;
                let has_socket_after = next_start < haystack.len()
                    && last_socket_pos
                        .get_or_insert_with(|| haystack.rfind("socket"))
                        .is_some_and(|pos| pos >= next_start);
                if raw_tok.contains("socket") || has_socket_after {
                    return Err(SanitizerViolation::ReverseShell {
                        pattern: "python -c.*socket",
                    });
                }
            } else if saw_python_c && raw_tok.contains("socket") {
                return Err(SanitizerViolation::ReverseShell {
                    pattern: "python -c.*socket",
                });
            }
        }
        if saw_powershell && is_powershell_encoded_flag(raw_tok) {
            return Err(SanitizerViolation::ReverseShell {
                pattern: "powershell -enc",
            });
        }

        match command_basename(raw_tok) {
            "nc" | "netcat" => saw_nc = true,
            "ncat" => return Err(SanitizerViolation::ReverseShell { pattern: "ncat" }),
            "bash" => saw_shell = Some("bash -i"),
            "sh" => saw_shell = Some("sh -i"),
            "zsh" => saw_shell = Some("zsh -i"),
            "dash" => saw_shell = Some("dash -i"),
            "ksh" => saw_shell = Some("ksh -i"),
            "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => saw_powershell = true,
            "socat"
                if *runs_program
                    .get_or_insert_with(|| seg.contains("exec:") || seg.contains("system:")) =>
            {
                return Err(SanitizerViolation::ReverseShell {
                    pattern: "socat exec",
                });
            }
            cmd if is_python_command(cmd) => saw_python = true,
            _ => {}
        }
    }
    Ok(())
}

fn contains_env_pipe(haystack: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = haystack.get(offset..).and_then(|s| s.find("env")) {
        let start = offset.saturating_add(rel);
        let mut cur = start.saturating_add(3);
        if has_word_boundary_before(bytes, start) && has_word_boundary_after(bytes, cur) {
            while bytes.get(cur).is_some_and(u8::is_ascii_whitespace) {
                cur = cur.saturating_add(1);
            }
            if bytes.get(cur) == Some(&b'|') {
                return true;
            }
        }
        offset = start.saturating_add(1);
    }
    false
}

#[cfg(test)]
pub(super) fn check_forbidden_patterns(lower: &str) -> Result<(), SanitizerViolation> {
    let mut scratch = (String::new(), String::new());
    check_forbidden_patterns_with_scratch(lower, &mut scratch)
}

pub(super) fn check_forbidden_patterns_with_scratch(
    lower: &str,
    scratch: &mut (String, String),
) -> Result<(), SanitizerViolation> {
    check_forbidden_direct(lower)?;
    if let Some(unquoted) = commands_prefilter::strip_token_quote_pairs_into(lower, &mut scratch.0, &mut scratch.1) {
        check_forbidden_direct(unquoted)?;
    }
    Ok(())
}

fn check_forbidden_direct(lower: &str) -> Result<(), SanitizerViolation> {
    let mask = commands_prefilter::scan_mask(lower);
    if mask == 0 {
        return Ok(());
    }
    check_forbidden_patterns_with_mask(lower, mask)
}

pub(super) fn check_forbidden_patterns_with_mask(
    lower: &str,
    mask: u8,
) -> Result<(), SanitizerViolation> {
    if mask & HIT_DIRECT_REV != 0 {
        if lower.contains("/dev/tcp/") {
            return Err(SanitizerViolation::ReverseShell { pattern: "/dev/tcp/" });
        }
        if lower.contains("/dev/udp/") {
            return Err(SanitizerViolation::ReverseShell { pattern: "/dev/udp/" });
        }
        if find_word_bounded(lower, "ncat").is_some() {
            return Err(SanitizerViolation::ReverseShell { pattern: "ncat" });
        }
        if lower.contains("mkfifo") {
            return Err(SanitizerViolation::ReverseShell { pattern: "mkfifo" });
        }
    }
    if mask & HIT_CMD_SEG != 0 {
        check_all_command_segments(lower)?;
    }
    if mask & HIT_SECRET != 0 {
        for (needle, label) in [
            ("~/.ssh", "~/.ssh"),
            ("~/.aws", "~/.aws"),
            ("/etc/shadow", "/etc/shadow"),
            ("id_rsa", "id_rsa"),
            ("id_ed25519", "id_ed25519"),
            ("openai_api_key", "OPENAI_API_KEY"),
            ("anthropic_api_key", "ANTHROPIC_API_KEY"),
        ] {
            if lower.contains(needle) {
                return Err(SanitizerViolation::AttackerHostSecretAccess { pattern: label });
            }
        }
        if find_word_bounded(lower, "printenv").is_some() {
            return Err(SanitizerViolation::AttackerHostSecretAccess { pattern: "printenv" });
        }
    }
    if mask & HIT_ENV != 0 && contains_env_pipe(lower) {
        return Err(SanitizerViolation::AttackerHostSecretAccess { pattern: "env |" });
    }
    Ok(())
}
