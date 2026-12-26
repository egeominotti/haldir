use serde::{Deserialize, Serialize};

use crate::policy::MAX_RESPONSE_DLP_MAX_BYTES;

/// High-precision exfiltration leak category detected in an upstream HTTP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseLeakKind {
    UnixPasswd,
    UnixShadow,
    PrivateKeyPem,
    AppConfigSecret,
    ProcEnviron,
    CommandOutput,
}

impl ResponseLeakKind {
    /// Returns the canonical snake_case metric/audit identifier for this leak kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnixPasswd => "unix_passwd",
            Self::UnixShadow => "unix_shadow",
            Self::PrivateKeyPem => "private_key_pem",
            Self::AppConfigSecret => "app_config_secret",
            Self::ProcEnviron => "proc_environ",
            Self::CommandOutput => "command_output",
        }
    }
}

/// Structured match returned by [`inspect_response_leak`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct ResponseLeakFinding {
    pub kind: ResponseLeakKind,
    pub fingerprint: &'static str,
}

type LeakDetector = fn(&[u8]) -> Option<&'static str>;

/// Pure Sans-IO, linear-time, panic-free scanner detecting backend-agnostic 0-day LFI,
/// RCE, XXE, or secret-dump exfiltration in an upstream HTTP response prefix.
pub fn inspect_response_leak(body: &[u8]) -> Option<ResponseLeakFinding> {
    if body.len() < 16 { return None; }
    let slice = body.get(..body.len().min(MAX_RESPONSE_DLP_MAX_BYTES)).unwrap_or(body);
    let checks: [(ResponseLeakKind, LeakDetector); 6] = [
        (ResponseLeakKind::PrivateKeyPem, detect_private_key_pem),
        (ResponseLeakKind::UnixShadow, detect_unix_shadow),
        (ResponseLeakKind::UnixPasswd, detect_unix_passwd),
        (ResponseLeakKind::ProcEnviron, detect_proc_environ),
        (ResponseLeakKind::AppConfigSecret, detect_app_config_secret),
        (ResponseLeakKind::CommandOutput, detect_command_output),
    ];
    for (kind, detector) in checks {
        if let Some(fingerprint) = detector(slice) {
            return Some(ResponseLeakFinding { kind, fingerprint });
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    (!needle.is_empty() && haystack.len() >= needle.len())
        .then(|| haystack.windows(needle.len()).position(|w| w == needle))
        .flatten()
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool { find_bytes(haystack, needle).is_some() }

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

fn detect_unix_passwd(body: &[u8]) -> Option<&'static str> {
    let has_root = contains_bytes(body, b"root:x:0:0:") || contains_bytes(body, b"root:*:0:0:");
    if !has_root {
        return None;
    }
    const SECONDARY: &[&[u8]] = &[
        b"\ndaemon:", b"\nnobody:", b"\nwww-data:", b"\nsshd:", b"\nsystemd-",
        b":/usr/sbin/nologin", b":/sbin/nologin", b":/bin/false",
        b":/bin/bash\n", b":/bin/sh\n", b":/bin/zsh\n", b":/bin/bash\r", b":/bin/sh\r",
    ];
    SECONDARY.iter().any(|m| contains_bytes(body, m)).then_some("etc_passwd_records")
}

fn detect_unix_shadow(body: &[u8]) -> Option<&'static str> {
    const HASH_PREFIXES: &[&[u8]] = &[
        b"root:$1$", b"root:$5$", b"root:$6$", b"root:$y$",
        b"root:$2a$", b"root:$2b$", b"root:$2y$", b"root:$argon2",
    ];
    for line in body.split(|&b| b == b'\n') {
        let trimmed = trim_ascii_start(line);
        for prefix in HASH_PREFIXES {
            if let Some(rest) = trimmed.strip_prefix(*prefix)
                && let Some(colon) = rest.iter().position(|&b| b == b':')
                && colon >= 12
            {
                return Some("etc_shadow_hash");
            }
        }
    }
    None
}

/// Unbroken base64 characters that make a PEM block a real key.
const MIN_KEY_CHARS: usize = 28;

fn detect_private_key_pem(body: &[u8]) -> Option<&'static str> {
    const HEADERS: &[&[u8]] = &[
        b"-----BEGIN RSA PRIVATE KEY-----",
        b"-----BEGIN OPENSSH PRIVATE KEY-----",
        b"-----BEGIN EC PRIVATE KEY-----",
        b"-----BEGIN DSA PRIVATE KEY-----",
        b"-----BEGIN PRIVATE KEY-----",
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
        b"-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ];
    for block in HEADERS.iter().flat_map(|header| after_each(body, header)) {
        if let Some(end) = find_bytes(block, b"-----END ") {
            // Forms and manuals show an empty or shortened block; a real line has 64 characters.
            if has_key_line(block.get(..end).unwrap_or(&[])) {
                return Some("pem_private_key_block");
            }
        } else if matches!(block.first(), Some(b'\r' | b'\n')) {
            // Catch truncated PEM key leaks: require newline followed by >= 28 base64 chars.
            let key = block.iter().filter(|b| !matches!(**b, b'\r' | b'\n' | b' ' | b'\t'));
            if key.take_while(|b| is_key_char(**b)).take(MIN_KEY_CHARS).count() == MIN_KEY_CHARS {
                return Some("pem_private_key_truncated");
            }
        }
    }
    None
}

/// The text after each occurrence of `needle`, up to the next one.
fn after_each<'a>(body: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut rest = find_bytes(body, needle).and_then(|pos| body.get(pos + needle.len()..));
    std::iter::from_fn(move || {
        let block = rest?;
        let next = find_bytes(block, needle);
        rest = next.and_then(|pos| block.get(pos + needle.len()..));
        block.get(..next.unwrap_or(block.len()))
    })
}

const fn is_key_char(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') }

fn has_key_line(block: &[u8]) -> bool {
    let mut run = 0usize;
    block.iter().enumerate().any(|(i, &b)| {
        if is_key_char(b) {
            run += 1;
        } else if b != b'\\' || block.get(i + 1) != Some(&b'/') {
            run = 0; // PHP's `json_encode` writes `/` as `\/`; anything else ends the run.
        }
        run >= MIN_KEY_CHARS
    })
}

fn detect_proc_environ(body: &[u8]) -> Option<&'static str> {
    if !body.contains(&0) {
        return None;
    }
    const ENV_PREFIXES: &[&[u8]] = &[
        b"PATH=/", b"HOME=/", b"USER=", b"PWD=/", b"SHELL=/",
        b"HOSTNAME=", b"LOGNAME=", b"LANG=", b"TERM=", b"AWS_ACCESS_KEY_ID=", b"DB_PASSWORD=",
    ];
    let mut hits = 0usize;
    for entry in body.split(|&b| b == 0) {
        if ENV_PREFIXES.iter().any(|p| entry.starts_with(p)) {
            hits += 1;
            if hits >= 2 {
                return Some("proc_self_environ");
            }
        }
    }
    None
}

fn detect_app_config_secret(body: &[u8]) -> Option<&'static str> {
    // 1. Raw WordPress wp-config.php source leak.
    if contains_ascii_ci(body, b"define(")
        && contains_bytes(body, b"DB_PASSWORD")
        && (contains_bytes(body, b"DB_USER")
            || contains_bytes(body, b"DB_HOST")
            || contains_bytes(body, b"AUTH_KEY"))
    {
        return Some("wp_config_php_source");
    }

    // 2. Line-oriented .env / credential dump signatures.
    let (mut has_db_pass, mut has_db_ctx) = (false, false);
    for raw_line in body.split(|&b| b == b'\n') {
        let line = trim_ascii_end(trim_ascii_start(raw_line));
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        if let Some(val) = strip_env_val(line, b"AWS_SECRET_ACCESS_KEY=")
            && count_secret_chars(val) >= 20
        {
            return Some("aws_secret_access_key");
        }
        if let Some(val) = strip_env_val(line, b"APP_KEY=base64:")
            && count_secret_chars(val) >= 16
        {
            return Some("laravel_app_key");
        }
        if let Some(val) = strip_env_val(line, b"DB_PASSWORD=")
            && val.len() >= 4
            && !matches!(val, b"changeme" | b"password" | b"example")
        {
            has_db_pass = true;
        }
        if line.starts_with(b"DB_HOST=")
            || line.starts_with(b"DB_USER=")
            || line.starts_with(b"DB_USERNAME=")
            || line.starts_with(b"DB_DATABASE=")
            || line.starts_with(b"DATABASE_URL=")
        {
            has_db_ctx = true;
        }
        if let Some(val) = strip_env_val(line, b"DATABASE_URL=")
            .or_else(|| strip_env_val(line, b"REDIS_URL="))
            && has_dsn_credentials(val)
        {
            return Some("env_dsn_credentials");
        }
    }
    if has_db_pass && has_db_ctx {
        return Some("dotenv_db_credentials");
    }
    None
}

fn detect_command_output(body: &[u8]) -> Option<&'static str> {
    let mut offset = 0usize;
    while let Some(rel) = find_bytes(body.get(offset..).unwrap_or(&[]), b"uid=") {
        let start = offset.saturating_add(rel).saturating_add(4);
        if matches_id_command_output(body.get(start..).unwrap_or(&[])) {
            return Some("unix_id_rce_output");
        }
        offset = start;
    }
    None
}

fn matches_id_command_output(rest: &[u8]) -> bool {
    let Some(after_uid) = consume_digits_and_paren_ident(rest) else { return false };
    let Some(after_gid_kw) = after_uid.strip_prefix(b" gid=") else { return false };
    consume_digits_and_paren_ident(after_gid_kw).is_some()
}

fn consume_digits_and_paren_ident(s: &[u8]) -> Option<&[u8]> {
    let mut i = 0usize;
    while i < s.len() && i < 10 && s[i].is_ascii_digit() { i += 1; }
    if i == 0 || s.get(i) != Some(&b'(') { return None; }
    i += 1;
    let ident_start = i;
    while i < s.len() && i.saturating_sub(ident_start) < 32
        && (s[i].is_ascii_alphanumeric() || matches!(s[i], b'_' | b'-' | b'.'))
    {
        i += 1;
    }
    if i == ident_start || s.get(i) != Some(&b')') { return None; }
    s.get(i + 1..)
}

fn strip_env_val<'a>(line: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let rest = line.strip_prefix(key)?;
    let trimmed = trim_ascii_end(trim_ascii_start(rest));
    let unquoted = trimmed
        .strip_prefix(b"\"").and_then(|s| s.strip_suffix(b"\""))
        .or_else(|| trimmed.strip_prefix(b"'").and_then(|s| s.strip_suffix(b"'")))
        .unwrap_or(trimmed);
    (!unquoted.is_empty()).then_some(unquoted)
}

fn count_secret_chars(val: &[u8]) -> usize {
    val.iter().take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'=' | b'_' | b'-')).count()
}

fn has_dsn_credentials(val: &[u8]) -> bool {
    let Some(scheme_end) = find_bytes(val, b"://") else { return false };
    let after = val.get(scheme_end + 3..).unwrap_or(&[]);
    let Some(at) = after.iter().position(|&b| b == b'@') else { return false };
    let userinfo = after.get(..at).unwrap_or(&[]);
    let Some(colon) = userinfo.iter().position(|&b| b == b':') else { return false };
    userinfo.get(colon + 1..).is_some_and(|pw| pw.len() >= 4 && !pw.iter().any(u8::is_ascii_whitespace))
}

fn trim_ascii_start(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() { if matches!(b, b' ' | b'\t' | b'\r') { s = rest; } else { break; } }
    s
}

fn trim_ascii_end(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_last() { if matches!(b, b' ' | b'\t' | b'\r') { s = rest; } else { break; } }
    s
}
