use super::SanitizerViolation;

fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_word_boundary_before(haystack: &[u8], idx: usize) -> bool {
    idx == 0 || !haystack.get(idx - 1).copied().is_some_and(is_word_char)
}

fn has_word_boundary_after(haystack: &[u8], end: usize) -> bool {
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

fn strip_token_wrappers(tok: &str) -> &str {
    tok.trim_matches(|c: char| {
        matches!(
            c,
            '\'' | '"' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ':'
        )
    })
}

fn command_basename(tok: &str) -> &str {
    match tok.rfind('/') {
        Some(idx) => tok.get(idx.saturating_add(1)..).unwrap_or(tok),
        None => tok,
    }
}

fn is_short_flag_with(tok: &str, target: char) -> bool {
    if let Some(rest) = tok.strip_prefix('-') {
        !rest.is_empty()
            && !rest.starts_with('-')
            && rest.len() <= 8
            && rest.bytes().all(|b| b.is_ascii_alphabetic())
            && rest.contains(target)
    } else {
        false
    }
}

fn split_command_segments(haystack: &str) -> Vec<(&str, &str)> {
    let mut segments = Vec::new();
    let mut start = 0usize;
    let bytes = haystack.as_bytes();
    let mut idx = 0usize;
    let mut quote: Option<u8> = None;

    while let Some(&b) = bytes.get(idx) {
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' && idx.saturating_add(1) < bytes.len() {
                idx = idx.saturating_add(2);
                continue;
            }
            if b == q {
                quote = None;
            }
            idx = idx.saturating_add(1);
            continue;
        }

        if b == b'\\' && idx.saturating_add(1) < bytes.len() {
            idx = idx.saturating_add(2);
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            idx = idx.saturating_add(1);
            continue;
        }

        let sep_len = if matches!(b, b'\n' | b'\r' | b';') {
            Some(1)
        } else if b == b'|' {
            if bytes.get(idx.saturating_add(1)) == Some(&b'|') {
                Some(2)
            } else {
                Some(1)
            }
        } else if b == b'&' && bytes.get(idx.saturating_add(1)) == Some(&b'&') {
            Some(2)
        } else {
            None
        };
        if let Some(len) = sep_len {
            let next_start = idx.saturating_add(len);
            if let (Some(seg), Some(after)) = (haystack.get(start..idx), haystack.get(next_start..))
            {
                segments.push((seg, after));
            }
            idx = next_start;
            start = next_start;
            continue;
        }
        idx = idx.saturating_add(1);
    }
    if let Some(seg) = haystack.get(start..) {
        segments.push((seg, ""));
    }
    segments
}

fn check_segment_commands(seg: &str, after_seg: &str) -> Result<(), SanitizerViolation> {
    let tokens: Vec<&str> = seg
        .split_ascii_whitespace()
        .map(strip_token_wrappers)
        .filter(|t| !t.is_empty())
        .collect();

    for (idx, &raw_tok) in tokens.iter().enumerate() {
        let cmd = command_basename(raw_tok);
        let tail = tokens.get(idx.saturating_add(1)..).unwrap_or(&[]);

        if cmd == "nc"
            && tail.iter().any(|&t| {
                t == "-e"
                    || t.starts_with("-e/")
                    || t.starts_with("--exec")
                    || is_short_flag_with(t, 'e')
            })
        {
            return Err(SanitizerViolation::ReverseShell { pattern: "nc -e" });
        }
        if cmd == "ncat" {
            return Err(SanitizerViolation::ReverseShell { pattern: "ncat" });
        }
        if cmd == "bash" && tail.iter().any(|&t| t == "-i" || is_short_flag_with(t, 'i')) {
            return Err(SanitizerViolation::ReverseShell { pattern: "bash -i" });
        }
        if cmd == "sh" && tail.iter().any(|&t| t == "-i" || is_short_flag_with(t, 'i')) {
            return Err(SanitizerViolation::ReverseShell { pattern: "sh -i" });
        }
        if matches!(cmd, "python" | "python2" | "python3")
            && let Some(c_pos) = tail
                .iter()
                .position(|&t| t == "-c" || is_short_flag_with(t, 'c'))
            && (tail
                .get(c_pos.saturating_add(1)..)
                .is_some_and(|rest| rest.iter().any(|t| t.contains("socket")))
                || after_seg.contains("socket"))
        {
            return Err(SanitizerViolation::ReverseShell {
                pattern: "python -c.*socket",
            });
        }
        if matches!(cmd, "powershell" | "powershell.exe")
            && tail.iter().any(|&t| t.starts_with("-enc"))
        {
            return Err(SanitizerViolation::ReverseShell {
                pattern: "powershell -enc",
            });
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

pub(super) fn check_forbidden_patterns(lower: &str) -> Result<(), SanitizerViolation> {
    // Reverse-shell patterns (direct and segment/flag-aware).
    if lower.contains("/dev/tcp/") {
        return Err(SanitizerViolation::ReverseShell {
            pattern: "/dev/tcp/",
        });
    }
    if lower.contains("/dev/udp/") {
        return Err(SanitizerViolation::ReverseShell {
            pattern: "/dev/udp/",
        });
    }
    if find_word_bounded(lower, "ncat").is_some() {
        return Err(SanitizerViolation::ReverseShell { pattern: "ncat" });
    }
    if lower.contains("mkfifo") {
        return Err(SanitizerViolation::ReverseShell { pattern: "mkfifo" });
    }
    for (seg, after_seg) in split_command_segments(lower) {
        check_segment_commands(seg, after_seg)?;
    }

    // Attacker-host secret reads.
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
        return Err(SanitizerViolation::AttackerHostSecretAccess {
            pattern: "printenv",
        });
    }
    if contains_env_pipe(lower) {
        return Err(SanitizerViolation::AttackerHostSecretAccess { pattern: "env |" });
    }

    Ok(())
}
