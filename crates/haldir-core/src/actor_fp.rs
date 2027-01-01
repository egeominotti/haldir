//! Deterministic 128-bit HTTP client fingerprinting for NAT-safe session tracking.
//!
//! Provides both general case-insensitive header iteration and a zero-case-fold fast path
//! ([`compute_http_fingerprint_lower_iter`]) for callers backed by `http::HeaderMap` whose
//! header names are already guaranteed lowercase ASCII.

const FINGERPRINT_DOMAIN: &[u8] = b"haldir-http-fp-v3\0";
const FP_STACK_BUF_LEN: usize = 512;
const FP_STACK_HEADERS: usize = 64;

#[inline]
fn cmp_ascii_lower(a: &str, b: &str) -> std::cmp::Ordering {
    a.bytes()
        .map(|c| c.to_ascii_lowercase())
        .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn update_len_prefixed_ascii_lower(hasher: &mut blake3::Hasher, s: &str) {
    let bytes = s.as_bytes();
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    if !bytes.iter().any(u8::is_ascii_uppercase) {
        hasher.update(bytes);
        return;
    }
    let mut buf = [0u8; 64];
    for chunk in bytes.chunks(buf.len()) {
        for (dst, &src) in buf.iter_mut().zip(chunk) {
            *dst = src.to_ascii_lowercase();
        }
        if let Some(filled) = buf.get(..chunk.len()) {
            hasher.update(filled);
        }
    }
}

fn is_ignored_fingerprint_header(name: &str) -> bool {
    let eq = |s: &str| name.eq_ignore_ascii_case(s);
    match name.len() {
        2 => eq("te"),
        3 => eq("dnt"),
        5 => eq("range"),
        6 => eq("cookie") || eq("origin") || eq("pragma") || eq("expect"),
        7 => eq("referer") || eq("purpose") || eq("trailer") || eq("upgrade"),
        8 => eq("priority"),
        9 => eq("x-real-ip") || eq("forwarded") || eq("x-api-key"),
        10 => eq("connection") || eq("keep-alive"),
        12 => eq("content-type"),
        13 => eq("authorization") || eq("cache-control") || eq("if-none-match") || eq("x-api-version"),
        14 => {
            eq("sec-fetch-site") || eq("sec-fetch-mode") || eq("sec-fetch-dest")
                || eq("sec-fetch-user") || eq("content-length")
                || eq("x-original-uri") || eq("x-original-url")
        }
        15 => eq("x-forwarded-for") || eq("x-forwarded-uri"),
        16 => eq("content-encoding") || eq("x-forwarded-host") || eq("x-requested-with") || eq("proxy-connection"),
        17 => eq("transfer-encoding") || eq("x-forwarded-proto") || eq("x-original-method") || eq("if-modified-since"),
        18 => eq("x-forwarded-method") || eq("x-forwarded-prefix") || eq("x-haldir-client-ip"),
        25 => eq("upgrade-insecure-requests"),
        _ => false,
    }
}

#[inline]
fn is_ignored_fingerprint_header_lower(name: &str) -> bool {
    match name.len() {
        2 => name == "te",
        3 => name == "dnt",
        5 => name == "range",
        6 => matches!(name, "cookie" | "origin" | "pragma" | "expect"),
        7 => matches!(name, "referer" | "purpose" | "trailer" | "upgrade"),
        8 => name == "priority",
        9 => matches!(name, "x-real-ip" | "forwarded" | "x-api-key"),
        10 => matches!(name, "connection" | "keep-alive"),
        12 => name == "content-type",
        13 => matches!(name, "authorization" | "cache-control" | "if-none-match" | "x-api-version"),
        14 => matches!(
            name,
            "sec-fetch-site" | "sec-fetch-mode" | "sec-fetch-dest" | "sec-fetch-user"
                | "content-length" | "x-original-uri" | "x-original-url"
        ),
        15 => matches!(name, "x-forwarded-for" | "x-forwarded-uri"),
        16 => matches!(name, "content-encoding" | "x-forwarded-host" | "x-requested-with" | "proxy-connection"),
        17 => matches!(name, "transfer-encoding" | "x-forwarded-proto" | "x-original-method" | "if-modified-since"),
        18 => matches!(name, "x-forwarded-method" | "x-forwarded-prefix" | "x-haldir-client-ip"),
        25 => name == "upgrade-insecure-requests",
        _ => false,
    }
}

fn push_opt_len_prefixed(buf: &mut [u8], pos: &mut usize, value: Option<&str>) -> bool {
    let Some(s) = value else {
        let Some(slot) = buf.get_mut(*pos) else { return false };
        *slot = 0;
        *pos = pos.saturating_add(1);
        return true;
    };
    let bytes = s.as_bytes();
    let Some(next) = pos.checked_add(9).and_then(|p| p.checked_add(bytes.len())).filter(|&n| n <= buf.len()) else {
        return false;
    };
    let Some(out) = buf.get_mut(*pos..next) else { return false };
    if let Some(tag) = out.first_mut() { *tag = 1; }
    if let Some(len_slot) = out.get_mut(1..9) { len_slot.copy_from_slice(&(bytes.len() as u64).to_le_bytes()); }
    if let Some(dst) = out.get_mut(9..) { dst.copy_from_slice(bytes); }
    *pos = next;
    true
}

fn push_len_prefixed_ascii_lower(buf: &mut [u8], pos: &mut usize, s: &str, already_lower: bool) -> bool {
    let bytes = s.as_bytes();
    let Some(next) = pos.checked_add(8).and_then(|p| p.checked_add(bytes.len())).filter(|&n| n <= buf.len()) else {
        return false;
    };
    let Some(out) = buf.get_mut(*pos..next) else { return false };
    if let Some(len_slot) = out.get_mut(..8) { len_slot.copy_from_slice(&(bytes.len() as u64).to_le_bytes()); }
    if let Some(dst) = out.get_mut(8..) {
        if !already_lower && bytes.iter().any(u8::is_ascii_uppercase) {
            for (d, &b) in dst.iter_mut().zip(bytes) { *d = b.to_ascii_lowercase(); }
        } else {
            dst.copy_from_slice(bytes);
        }
    }
    *pos = next;
    true
}

fn hash_sorted_slice(
    sorted: &[&str], ua: Option<&str>, ja4: Option<&str>, already_lower: bool,
) -> [u8; 16] {
    let mut buf = [0u8; FP_STACK_BUF_LEN];
    let count_pos = FINGERPRINT_DOMAIN.len();
    let mut pos = count_pos + 8;
    let kept_count = sorted.len() as u64;
    let mut stack_ok = buf
        .get_mut(..count_pos)
        .is_some_and(|slot| { slot.copy_from_slice(FINGERPRINT_DOMAIN); true })
        && buf
            .get_mut(count_pos..count_pos + 8)
            .is_some_and(|slot| { slot.copy_from_slice(&kept_count.to_le_bytes()); true });
    for &name in sorted {
        if stack_ok && !push_len_prefixed_ascii_lower(&mut buf, &mut pos, name, already_lower) {
            stack_ok = false;
            break;
        }
    }
    if stack_ok {
        stack_ok = push_opt_len_prefixed(&mut buf, &mut pos, ua)
            && push_opt_len_prefixed(&mut buf, &mut pos, ja4);
    }
    if stack_ok && let Some(filled) = buf.get(..pos) {
        let digest = blake3::hash(filled);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_bytes()[..16]);
        return out;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(&kept_count.to_le_bytes());
    for &name in sorted {
        if already_lower {
            update_len_prefixed(&mut hasher, name.as_bytes());
        } else {
            update_len_prefixed_ascii_lower(&mut hasher, name);
        }
    }
    for opt in [ua, ja4] {
        match opt {
            Some(value) => { hasher.update(&[1]); update_len_prefixed(&mut hasher, value.as_bytes()); }
            None => { hasher.update(&[0]); }
        }
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

fn sort_header_names(names: &mut [&str], already_lower: bool) {
    if already_lower {
        names.sort_unstable();
    } else {
        names.sort_unstable_by(|a, b| cmp_ascii_lower(a, b));
    }
}

fn compute_fp_impl<'a, I: IntoIterator<Item = &'a str> + Clone>(
    header_names: I, ua: Option<&str>, ja4: Option<&str>, already_lower: bool,
) -> [u8; 16] {
    let mut stack = [""; FP_STACK_HEADERS];
    let mut count = 0usize;
    let mut overflow: Option<Vec<&'a str>> = None;
    for name in header_names {
        let ignored = if already_lower {
            is_ignored_fingerprint_header_lower(name)
        } else {
            is_ignored_fingerprint_header(name)
        };
        if ignored { continue; }
        if let Some(vec) = overflow.as_mut() {
            vec.push(name);
        } else if let Some(slot) = stack.get_mut(count) {
            *slot = name;
            count += 1;
        } else {
            let mut vec = Vec::with_capacity(FP_STACK_HEADERS * 2);
            vec.extend_from_slice(&stack);
            vec.push(name);
            overflow = Some(vec);
        }
    }
    if let Some(mut vec) = overflow {
        sort_header_names(&mut vec, already_lower);
        return hash_sorted_slice(&vec, ua, ja4, already_lower);
    }
    let kept = stack.get_mut(..count).unwrap_or(&mut []);
    sort_header_names(kept, already_lower);
    hash_sorted_slice(kept, ua, ja4, already_lower)
}

/// Zero-allocation iterator variant of [`compute_http_fingerprint`].
pub fn compute_http_fingerprint_iter<'a, I: IntoIterator<Item = &'a str> + Clone>(
    header_names: I, ua: Option<&str>, ja4: Option<&str>,
) -> [u8; 16] {
    compute_fp_impl(header_names, ua, ja4, false)
}

/// Zero-case-fold variant for callers whose header names are guaranteed lowercase ASCII
/// (e.g. `http::HeaderMap::keys()`). Produces bit-for-bit identical digests.
pub fn compute_http_fingerprint_lower_iter<'a, I: IntoIterator<Item = &'a str> + Clone>(
    header_names: I, ua: Option<&str>, ja4: Option<&str>,
) -> [u8; 16] {
    compute_fp_impl(header_names, ua, ja4, true)
}

/// Computes a deterministic 128-bit HTTP client fingerprint invariant to header name ordering
/// (eliminating Nginx/Chromium header-order drift), while remaining sensitive to the kept
/// header set (case-insensitive), User-Agent, and optional JA4 value.
pub fn compute_http_fingerprint(
    _method: &str,
    header_names: &[&str],
    ua: Option<&str>,
    ja4: Option<&str>,
) -> [u8; 16] {
    compute_http_fingerprint_iter(header_names.iter().copied(), ua, ja4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_iter_matches_general_iter_bit_for_bit() {
        let mixed = [
            "Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding",
            "X-Forwarded-For", "X-Real-IP", "X-Haldir-Client-IP", "Cookie", "Referer",
            "Sec-Fetch-Site", "Upgrade-Insecure-Requests", "X-Custom-Header",
        ];
        let lower: Vec<String> = mixed.iter().map(|s| s.to_ascii_lowercase()).collect();
        let lower_refs: Vec<&str> = lower.iter().map(String::as_str).collect();
        assert_eq!(
            compute_http_fingerprint_iter(mixed.iter().copied(), Some("Mozilla/5.0"), Some("t13d1516h2_abc_def")),
            compute_http_fingerprint_lower_iter(lower_refs.iter().copied(), Some("Mozilla/5.0"), Some("t13d1516h2_abc_def"))
        );
        let reversed: Vec<&str> = mixed.iter().copied().rev().collect();
        assert_eq!(
            compute_http_fingerprint("GET", &mixed, Some("Mozilla/5.0"), Some("t13d1516h2_abc_def")),
            compute_http_fingerprint("GET", &reversed, Some("Mozilla/5.0"), Some("t13d1516h2_abc_def"))
        );
    }
}
