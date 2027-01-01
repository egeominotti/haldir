//! Single-pass SIMD prefilter for [`super::response_dlp::inspect_response_leak`].
//!
//! Every non-NUL leak detector in Response DLP requires at least one case-sensitive mandatory
//! anchor (`-----BEGIN `, `root:$`, `root:x:0:0:`, `root:*:0:0:`, `DB_PASSWORD`,
//! `AWS_SECRET_ACCESS_KEY=`, `APP_KEY=base64:`, `DATABASE_URL=`, `REDIS_URL=`, or `uid=`).
//! Running a single SlimAVX2/NEON Teddy pass + `memchr(0)` rejects >99.99% of clean responses
//! without executing 14+ scalar byte-window and line-splitting passes.

pub(super) const HIT_PEM: u8 = 1 << 0;
pub(super) const HIT_SHADOW: u8 = 1 << 1;
pub(super) const HIT_PASSWD: u8 = 1 << 2;
pub(super) const HIT_PROC_ENV: u8 = 1 << 3;
pub(super) const HIT_APP_CONFIG: u8 = 1 << 4;
pub(super) const HIT_CMD: u8 = 1 << 5;
pub(super) const ALL_HITS: u8 =
    HIT_PEM | HIT_SHADOW | HIT_PASSWD | HIT_PROC_ENV | HIT_APP_CONFIG | HIT_CMD;

#[cfg(not(kani))]
use std::sync::LazyLock;

#[cfg(not(kani))]
use aho_corasick::{AhoCorasick, MatchKind};

#[cfg(not(kani))]
const ANCHORS: [&[u8]; 10] = [
    b"-----BEGIN ",
    b"root:$",
    b"root:x:0:0:",
    b"root:*:0:0:",
    b"DB_PASSWORD",
    b"AWS_SECRET_ACCESS_KEY=",
    b"APP_KEY=base64:",
    b"DATABASE_URL=",
    b"REDIS_URL=",
    b"uid=",
];

#[cfg(not(kani))]
const ANCHOR_BITS: [u8; 10] = [
    HIT_PEM,
    HIT_SHADOW,
    HIT_PASSWD,
    HIT_PASSWD,
    HIT_APP_CONFIG,
    HIT_APP_CONFIG,
    HIT_APP_CONFIG,
    HIT_APP_CONFIG,
    HIT_APP_CONFIG,
    HIT_CMD,
];

#[cfg(not(kani))]
static PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostFirst)
        .build(ANCHORS)
        .ok()
});

#[cfg(not(kani))]
pub(super) fn scan_dlp_mask(slice: &[u8]) -> u8 {
    let Some(ac) = PREFILTER.as_ref() else {
        return ALL_HITS;
    };
    let mut mask = if memchr::memchr(0, slice).is_some() {
        HIT_PROC_ENV
    } else {
        0
    };
    // None of the 10 anchors can start strictly inside another anchor, so `find_iter`
    // with `LeftmostFirst` visits every distinct leak category while keeping Teddy SIMD active.
    for m in ac.find_iter(slice) {
        if let Some(&bit) = ANCHOR_BITS.get(m.pattern().as_usize()) {
            mask |= bit;
            if mask == ALL_HITS {
                break;
            }
        }
    }
    mask
}

#[cfg(kani)]
pub(super) fn scan_dlp_mask(_slice: &[u8]) -> u8 {
    ALL_HITS
}

#[cfg(not(kani))]
#[inline]
pub(super) fn find_bytes_fast(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    (!needle.is_empty()).then(|| memchr::memmem::find(haystack, needle)).flatten()
}

#[cfg(kani)]
#[inline]
pub(super) fn find_bytes_fast(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    (!needle.is_empty() && haystack.len() >= needle.len())
        .then(|| haystack.windows(needle.len()).position(|w| w == needle))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::super::response_dlp::{inspect_response_leak, inspect_response_leak_unfiltered};
    use super::*;

    #[test]
    fn prefilter_matches_unfiltered_parity_and_priority() {
        let samples: &[&[u8]] = &[
            b"<!doctype html><html><body><h1>Welcome to Shop</h1><p>Clean 16KiB page</p></body></html>",
            b"{\"ok\":true,\"items\":[{\"id\":1,\"uid\":\"abc\",\"name\":\"Shoes\"}]}",
            b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
            b"root:*:0:0:System Administrator:/var/root:/bin/sh\n",
            b"root:$6$saltsalt$0123456789abcdef0123456789abcdef:19000:0:99999:7:::\n",
            b"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnFakeKeyMaterial0123456789abcdef\n-----END RSA PRIVATE KEY-----\n",
            b"{\"k\":\"-----BEGIN OPENSSH PRIVATE KEY-----\\nAAAAb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\"}",
            b"PATH=/usr/bin\0HOME=/root\0USER=root\0",
            b"<?php DEFINE('DB_NAME','wp'); define('DB_USER','root'); define('DB_PASSWORD','s3cr3t!'); ?>",
            b"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
            b"APP_KEY=base64:0123456789abcdef0123456789abcdef\n",
            b"DB_HOST=127.0.0.1\nDB_PASSWORD=supersecret\n",
            b"DATABASE_URL=postgres://admin:supersecret@db.internal:5432/prod\n",
            b"REDIS_URL=redis://default:supersecret@10.0.0.5:6379/0\n",
            b"uid=33(www-data) gid=33(www-data) groups=33(www-data)\n",
            // Priority check: command output first in buffer, PEM later -> PEM MUST win!
            b"uid=0(root) gid=0(root)\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----\n",
            // Priority check: passwd + shadow -> shadow MUST win!
            b"root:x:0:0:root:/root:/bin/bash\nroot:$y$j9T$abcdefghijklmno123456:19000:0:99999:7:::\n",
            // Benign mention of uid= without gid=
            b"<div data-uid=12345>product listing</div>",
        ];

        for sample in samples {
            assert_eq!(
                inspect_response_leak(sample),
                inspect_response_leak_unfiltered(sample),
                "DLP prefilter parity mismatch for {:?}",
                String::from_utf8_lossy(sample)
            );
        }
        assert_eq!(scan_dlp_mask(samples[0]), 0);
        assert_eq!(scan_dlp_mask(samples[1]), 0);
    }
}
