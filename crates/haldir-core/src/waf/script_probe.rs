use std::collections::HashMap;
use std::net::IpAddr;

use crate::actor::canonical_ip;
use crate::canonical::normalize_path_cow;
use crate::policy::MAX_WAF_SCRIPT_PROBE_THRESHOLD;

use super::anomaly::is_window_over;

/// Hard cap on simultaneously tracked canonical IPs in [`ScriptProbeGuard`].
pub const MAX_SCRIPT_PROBE_IPS: usize = 8192;

pub(super) const SCRIPT_PROBE_WINDOW_MS: u64 = 120_000;
pub(super) const MAX_SCRIPT_PROBE_HASHES: usize = MAX_WAF_SCRIPT_PROBE_THRESHOLD as usize;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

pub(super) const SCRIPT_EXTENSIONS: &[&str] = &[
    ".php", ".phtml", ".phar", ".php3", ".php4", ".php5", ".php7", ".php8", ".phps", ".asp",
    ".aspx", ".jsp", ".jspx", ".cgi",
];

const INLINE_404_EXTRA_EXTENSIONS: &[&str] = &[
    ".env", ".bak", ".old", ".orig", ".save", ".swp", ".swo", ".sql", ".gz", ".zip", ".tar",
    ".tgz", ".yaml", ".yml", ".toml", ".ini", ".conf", ".log", ".pem", ".key", ".p12", ".pfx",
    ".htpasswd", ".htaccess",
];

const CORE_ROOT_SCRIPTS: &[&str] = &[
    "/index.php", "/wp-login.php", "/wp-cron.php", "/wp-signup.php", "/wp-activate.php",
    "/wp-comments-post.php", "/wp-trackback.php", "/wp-links-opml.php", "/wp-mail.php",
    "/wp-includes/js/tinymce/wp-tinymce.php",
];

const CORE_WP_ADMIN_SCRIPTS: &[&str] = &[
    "admin-ajax.php", "admin-post.php", "async-upload.php", "load-styles.php", "load-scripts.php",
    "index.php", "edit.php", "post.php", "post-new.php", "admin.php", "options.php",
    "options-general.php", "options-writing.php", "options-reading.php", "options-discussion.php",
    "options-media.php", "options-permalink.php", "options-privacy.php", "plugins.php",
    "plugin-install.php", "plugin-editor.php", "themes.php", "theme-install.php",
    "theme-editor.php", "users.php", "user-new.php", "user-edit.php", "profile.php",
    "nav-menus.php", "customize.php", "widgets.php", "upload.php", "media-new.php", "update.php",
    "update-core.php", "tools.php", "import.php", "export.php", "site-health.php", "edit-tags.php",
    "edit-comments.php", "term.php", "revision.php", "install.php", "upgrade.php", "about.php",
];

/// Returns `true` iff `raw_path` targets a non-core server-side script (`.php`, `.jsp`, `.aspx`,
/// `.cgi`, etc.) outside authenticated WordPress admin sessions, suitable for distinct-path
/// scanner enumeration tracking in both `forward_auth` and `inline` deployments.
pub fn is_probeable_script_path(raw_path: &str, cookie_header: Option<&str>) -> bool {
    script_probe_slot(raw_path, cookie_header).is_some()
}

/// What a request for such a script counts as in [`ScriptProbeGuard`], and `None` if it does not count.
///
/// A WordPress below a directory (`/blog/wp-admin/edit.php`) counts once, whichever of its own scripts
/// are asked for: an editor opens many of them in one place, a scanner looks in many places. Exempt, as
/// at the root, it would be a way in, because `/shell.php/wp-admin/edit.php` runs `shell.php`.
pub fn script_probe_slot(raw_path: &str, cookie_header: Option<&str>) -> Option<u64> {
    let base = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
    if !base.as_bytes().contains(&b'.') && !base.as_bytes().contains(&b'%') {
        return None;
    }
    let norm = normalize_path_cow(base);
    let path = norm.as_deref().unwrap_or(base);
    let filename = path.rsplit('/').next().unwrap_or(path);
    if !has_any_ext_ci(filename, SCRIPT_EXTENSIONS) {
        return None;
    }
    let directory = match wordpress_directory(path, cookie_header) {
        Some("") => return None,
        directory => directory.unwrap_or(path),
    };
    Some(script_probe_path_hash(directory))
}

/// The directory of the WordPress whose own script `path` is, empty at the root. With the cookie of a
/// signed-in user every script below `/wp-admin/` is one, because plugins add their own.
fn wordpress_directory<'a>(path: &'a str, cookie_header: Option<&str>) -> Option<&'a str> {
    if let Some((directory, script)) = split_once_ci(path, "/wp-admin/") {
        let is_core = !script.contains('/') && CORE_WP_ADMIN_SCRIPTS.iter().any(|s| script.eq_ignore_ascii_case(s));
        if is_core || cookie_header.is_some_and(has_wp_logged_in_cookie) { return Some(directory); }
    }
    CORE_ROOT_SCRIPTS.iter().find_map(|script| {
        let (directory, tail) = path.split_at_checked(path.len().checked_sub(script.len())?)?;
        tail.eq_ignore_ascii_case(script).then_some(directory)
    })
}

/// Returns `true` iff an inline upstream `404 Not Found` on `raw_path` represents a high-signal
/// script, backup, config, VCS, or secret probe (never matching broken product slugs or media).
pub fn is_inline_404_probe_path(raw_path: &str) -> bool {
    let base = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
    let norm = normalize_path_cow(base);
    let path = norm.as_deref().unwrap_or(base);
    if contains_ci(path, "/.git/") || contains_ci(path, "/.svn/") || contains_ci(path, "/.hg/") {
        return true;
    }
    let filename = path.rsplit('/').next().unwrap_or(path);
    if filename.is_empty() {
        return false;
    }
    filename.eq_ignore_ascii_case(".env")
        || filename.eq_ignore_ascii_case(".htaccess")
        || filename.eq_ignore_ascii_case(".htpasswd")
        || has_any_ext_ci(filename, SCRIPT_EXTENSIONS)
        || has_any_ext_ci(filename, INLINE_404_EXTRA_EXTENSIONS)
}

/// Computes a deterministic canonical FNV-1a 64-bit hash of `raw_path` (lowercased, stripped of
/// query/fragment, collapsed slashes) so repeated hits to the same script deduplicate to one slot.
pub fn script_probe_path_hash(raw_path: &str) -> u64 {
    let base = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
    let norm = normalize_path_cow(base);
    let path = norm.as_deref().unwrap_or(base);
    let mut hash = FNV_OFFSET_BASIS;
    let mut prev_slash = false;
    for &b in path.as_bytes() {
        if b == b'/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

pub(super) fn has_any_ext_ci(filename: &str, exts: &[&str]) -> bool {
    let Some(dot) = filename.rfind('.') else { return false };
    if dot == 0 { return false; }
    let tail = filename.get(dot..).unwrap_or("");
    exts.iter().any(|ext| tail.eq_ignore_ascii_case(ext))
}

fn split_once_ci<'a>(s: &'a str, lower_needle: &str) -> Option<(&'a str, &'a str)> {
    let at = s.as_bytes().windows(lower_needle.len()).position(|w| w.eq_ignore_ascii_case(lower_needle.as_bytes()))?;
    Some((s.get(..at)?, s.get(at + lower_needle.len()..)?))
}

fn has_wp_logged_in_cookie(cookie: &str) -> bool {
    contains_ci(cookie, "wordpress_logged_in_")
}

fn contains_ci(haystack: &str, lower_needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), lower_needle.as_bytes());
    !n.is_empty()
        && h.len() >= n.len()
        && (0..=h.len() - n.len()).any(|i| {
            h.get(i..i + n.len())
                .is_some_and(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b))
        })
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ScriptProbeBucket {
    pub(super) window_start_ms: u64,
    pub(super) count: u8,
    pub(super) hashes: [u64; MAX_SCRIPT_PROBE_HASHES],
}

impl ScriptProbeBucket {
    pub(super) const fn new(window_start_ms: u64) -> Self {
        Self { window_start_ms, count: 0, hashes: [0u64; MAX_SCRIPT_PROBE_HASHES] }
    }
}

/// Returns `true` when inserting an untracked canonical IP must evict an existing bucket first.
pub(super) const fn needs_script_probe_eviction(
    tracked_ips: usize,
    max_tracked_ips: usize,
    key_present: bool,
) -> bool {
    !key_present && tracked_ips >= max_tracked_ips
}

/// Pure Sans-IO distinct-hash probe step invoked directly by [`ScriptProbeGuard::check_and_record`].
///
/// Immediately returns `false` without mutating `bucket` when `threshold == 0`.
pub(super) fn record_script_probe_hit(
    bucket: &mut ScriptProbeBucket,
    path_hash: u64,
    now_ms: u64,
    threshold: u32,
) -> bool {
    if threshold == 0 {
        return false;
    }
    let eff_threshold = (threshold as usize).clamp(1, MAX_SCRIPT_PROBE_HASHES);
    if is_window_over(bucket.window_start_ms, now_ms, SCRIPT_PROBE_WINDOW_MS) {
        bucket.window_start_ms = now_ms;
        bucket.count = 0;
    }
    let used = usize::from(bucket.count).min(MAX_SCRIPT_PROBE_HASHES);
    let mut i = 0usize;
    while i < used {
        if bucket.hashes.get(i) == Some(&path_hash) {
            return used >= eff_threshold;
        }
        i += 1;
    }
    if let Some(slot) = bucket.hashes.get_mut(used) {
        *slot = path_hash;
        bucket.count = bucket.count.saturating_add(1);
    }
    usize::from(bucket.count) >= eff_threshold
}

/// Pure Sans-IO, O(1)-memory-bounded per-IP distinct script/404 probe enumeration guard.
#[derive(Debug)]
pub struct ScriptProbeGuard {
    buckets: HashMap<IpAddr, ScriptProbeBucket>,
    max_tracked_ips: usize,
}

impl Default for ScriptProbeGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ScriptProbeGuard {
    /// Creates an empty guard bounded strictly at [`MAX_SCRIPT_PROBE_IPS`] canonical IPs.
    pub fn new() -> Self {
        Self { buckets: HashMap::new(), max_tracked_ips: MAX_SCRIPT_PROBE_IPS }
    }

    /// Creates an empty guard with an explicit per-instance cap (`1..=MAX_SCRIPT_PROBE_IPS`) so
    /// sharded callers enforce the exact global bound.
    pub fn with_max_tracked_ips(max_tracked_ips: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            max_tracked_ips: max_tracked_ips.clamp(1, MAX_SCRIPT_PROBE_IPS),
        }
    }

    /// Returns the number of currently tracked canonical client IPs / prefixes.
    pub fn tracked_ips(&self) -> usize {
        self.buckets.len()
    }

    /// Records one probe hash for `ip` at `now_ms`, returning `true` iff distinct probes within
    /// the 120-second window reach `threshold`. Strict no-op when `threshold == 0`.
    pub fn check_and_record(
        &mut self,
        ip: IpAddr,
        path_hash: u64,
        now_ms: u64,
        threshold: u32,
    ) -> bool {
        if threshold == 0 {
            return false;
        }
        let key = canonical_ip(ip);
        if needs_script_probe_eviction(
            self.buckets.len(),
            self.max_tracked_ips,
            self.buckets.contains_key(&key),
        ) {
            self.evict_for_capacity(now_ms);
        }
        let bucket = self
            .buckets
            .entry(key)
            .or_insert_with(|| ScriptProbeBucket::new(now_ms));
        record_script_probe_hit(bucket, path_hash, now_ms, threshold)
    }

    fn evict_for_capacity(&mut self, now_ms: u64) {
        self.buckets
            .retain(|_, b| !is_window_over(b.window_start_ms, now_ms, SCRIPT_PROBE_WINDOW_MS));
        if self.buckets.len() >= self.max_tracked_ips
            && let Some(oldest_ip) = self
                .buckets
                .iter()
                .min_by_key(|(ip, b)| (b.window_start_ms, *ip))
                .map(|(ip, _)| *ip)
        {
            self.buckets.remove(&oldest_ip);
        }
    }
}
