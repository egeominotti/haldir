//! PEM and PGP private-key leak detection for response DLP, including truncated and JSON-escaped blocks.

/// Unbroken base64 characters that make a PEM block a real key.
const MIN_KEY_CHARS: usize = 28;
/// Maximum bytes of armor headers (`Proc-Type:`, `DEK-Info:`, `Version:`, etc.) skipped after a BEGIN line.
const MAX_ARMOR_HEADER_BYTES: usize = 256;

pub(super) fn detect_private_key_pem(body: &[u8]) -> Option<&'static str> {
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
        } else if is_truncated_pem_body(block) {
            return Some("pem_private_key_truncated");
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    (!needle.is_empty() && haystack.len() >= needle.len())
        .then(|| haystack.windows(needle.len()).position(|w| w == needle))
        .flatten()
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

const fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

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

/// Strips a raw (`\r\n`, `\n`, `\r`) or JSON-escaped (`\r\n`, `\n`, `\\r\\n`, `\\n`) line break.
fn strip_line_break(s: &[u8]) -> Option<&[u8]> {
    for br in [
        b"\r\n".as_slice(),
        b"\n",
        b"\\r\\n",
        b"\\n",
        b"\\\\r\\\\n",
        b"\\\\n",
        b"\r",
    ] {
        if let Some(rest) = s.strip_prefix(br) {
            return Some(rest);
        }
    }
    None
}

/// Finds the start of the next raw or JSON-escaped line break within `s`.
fn find_line_break(s: &[u8]) -> Option<usize> {
    (0..s.len()).find(|&i| s.get(i..).and_then(strip_line_break).is_some())
}

/// Skips up to `MAX_ARMOR_HEADER_BYTES` of OpenSSL/PGP armor header lines (`Name: Value`) and blank lines.
fn skip_armor_headers(mut rest: &[u8]) -> &[u8] {
    let mut skipped = 0usize;
    while skipped < MAX_ARMOR_HEADER_BYTES {
        if let Some(after) = strip_line_break(rest) {
            skipped = skipped.saturating_add(rest.len().saturating_sub(after.len()));
            rest = after;
            continue;
        }
        let budget = MAX_ARMOR_HEADER_BYTES.saturating_sub(skipped);
        let window = rest.get(..rest.len().min(budget)).unwrap_or(rest);
        let Some(br_pos) = find_line_break(window) else { break };
        let line = window.get(..br_pos).unwrap_or(&[]).trim_ascii_start();
        let Some(colon) = line.iter().position(|&b| b == b':') else { break };
        let header_name = line.get(..colon).unwrap_or(&[]);
        if header_name.is_empty()
            || !header_name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            break;
        }
        let Some(after) = rest.get(br_pos..).and_then(strip_line_break) else { break };
        skipped = skipped.saturating_add(rest.len().saturating_sub(after.len()));
        rest = after;
    }
    rest
}

/// Detects a truncated PEM key body (missing `-----END `) after raw or JSON-escaped newlines,
/// optional OpenSSL/PGP armor headers, and `>= MIN_KEY_CHARS` base64 characters (supporting `\/`).
fn is_truncated_pem_body(block: &[u8]) -> bool {
    let Some(after_begin) = strip_line_break(block) else { return false };
    let mut rest = skip_armor_headers(after_begin);
    while matches!(rest.first(), Some(b' ' | b'\t')) {
        rest = rest.get(1..).unwrap_or(&[]);
    }
    let mut count = 0usize;
    while count < MIN_KEY_CHARS {
        if let Some(after_br) = strip_line_break(rest) {
            rest = after_br;
            while matches!(rest.first(), Some(b' ' | b'\t')) {
                rest = rest.get(1..).unwrap_or(&[]);
            }
            continue;
        }
        if let Some(after_esc) = rest.strip_prefix(b"\\/").or_else(|| rest.strip_prefix(b"\\\\/")) {
            count += 1;
            rest = after_esc;
            continue;
        }
        match rest.split_first() {
            Some((&b, tail)) if is_key_char(b) => {
                count += 1;
                rest = tail;
            }
            _ => break,
        }
    }
    count >= MIN_KEY_CHARS
}
