use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::actor::canonical_ip;
use crate::canonical::normalize_path_cow;
use crate::policy::WafConfig;

use super::decode::{STACK_DECODE_BYTES, decode_percent_3pass};
use super::script_probe::{SCRIPT_EXTENSIONS, has_any_ext_ci};

/// Hard cap on simultaneously tracked clients per [`LoginPathClass`] in [`LoginAttemptGuard`].
pub const MAX_LOGIN_TRACKED_IPS: usize = 8192;

/// The rolling 24-hour window is kept as one counter per hour. A two-bucket estimate (as in
/// `AdaptiveRateGuard`) would be wrong here: it spreads yesterday's count evenly over the day, so
/// an office that signs in at 9:00 would look twice as busy on its second morning.
const LOGIN_SLOTS: usize = 24;
const LOGIN_SLOT_MS: u64 = 3_600_000;

/// What the guard may do about a credential submission on a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginPathClass {
    /// Interactive sign-in (`waf.login_paths`, `waf.login_extra_paths`): over the limit is a finding.
    Enforced,
    /// Shared by people, apps and attackers (`waf.login_observe_paths`): only ever reported.
    ObserveOnly,
}

/// Classifies a request as a credential submission, from its method and path alone.
///
/// Returns `None` unless the method is `POST`, `waf.login_attempt_limit > 0` and the path matches a
/// configured entry. A path in both lists is [`LoginPathClass::Enforced`].
pub fn classify_login_submission(
    cfg: &WafConfig, method: &str, raw_path: &str,
) -> Option<LoginPathClass> {
    if cfg.login_attempt_limit == 0 || !method.eq_ignore_ascii_case("POST") {
        return None;
    }
    let base = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
    let norm = normalize_path_cow(base).unwrap_or_else(|_| Cow::Owned(decode_rejected_path(base)));
    let path = norm.as_ref();
    let listed = |entries: &[String]| entries.iter().any(|e| login_entry_matches(e.trim(), path));
    if listed(&cfg.login_paths) || listed(&cfg.login_extra_paths) {
        Some(LoginPathClass::Enforced)
    } else if listed(&cfg.login_observe_paths) {
        Some(LoginPathClass::ObserveOnly)
    } else {
        None
    }
}

/// Best-effort form of a path that `normalize_path_cow` rejects: a server may still route it, with
/// the invalid part in `PATH_INFO`, or because it is too long. Valid escapes are decoded and dot
/// segments resolved; the caller ignores the missing leading `/`.
fn decode_rejected_path(base: &str) -> String {
    let (mut stack, mut scratch) = ([0u8; STACK_DECODE_BYTES], Vec::new());
    let bytes = decode_percent_3pass(base.as_bytes(), false, base.len(), &mut stack, &mut scratch);
    let text = String::from_utf8_lossy(bytes);
    let mut segments = Vec::new();
    for segment in text.split('/') {
        match segment {
            "" | "." => {}
            ".." => drop(segments.pop()),
            name => segments.push(name),
        }
    }
    segments.join("/")
}

/// `/a/b` matches that whole path; a bare name matches the last segment in any directory, with or
/// without an extension. Both also match a script followed by `PATH_INFO` (`/wp-login.php/x`),
/// which PHP servers route to the script itself.
fn login_entry_matches(entry: &str, path: &str) -> bool {
    let mut segments = path_segments(path);
    if entry.starts_with('/') {
        let mut last = "";
        for want in path_segments(entry) {
            if !segments.next().is_some_and(|seg| seg.eq_ignore_ascii_case(want)) {
                return false;
            }
            last = want;
        }
        return segments.next().is_none() || has_any_ext_ci(last, SCRIPT_EXTENSIONS);
    }
    while let Some(seg) = segments.next() {
        let is_last = segments.clone().next().is_none();
        if (is_last || has_any_ext_ci(seg, SCRIPT_EXTENSIONS))
            && (seg.eq_ignore_ascii_case(entry)
                || seg.split('.').next().is_some_and(|stem| stem.eq_ignore_ascii_case(entry)))
        {
            return true;
        }
    }
    false
}

/// Non-empty path segments without `;matrix` parameters (`/login;jsessionid=1` is `/login`).
fn path_segments(path: &str) -> impl Iterator<Item = &str> + Clone {
    path.split('/')
        .map(|seg| seg.split(';').next().unwrap_or(seg))
        .filter(|seg| !seg.is_empty())
}

#[derive(Debug, Clone, Copy)]
struct LoginBucket {
    newest_slot: u64,
    total: u32,
    counts: [u16; LOGIN_SLOTS],
}

impl LoginBucket {
    const fn new(slot: u64) -> Self {
        Self { newest_slot: slot, total: 0, counts: [0; LOGIN_SLOTS] }
    }

    /// Also true for a bucket stamped a day or more ahead, left behind by a corrected clock.
    const fn is_expired(&self, slot: u64) -> bool {
        self.newest_slot.abs_diff(slot) >= LOGIN_SLOTS as u64
    }

    /// Drops the hours that left the window, counts one attempt and returns the new total.
    fn record(&mut self, slot: u64) -> u32 {
        if self.is_expired(slot) {
            *self = Self::new(slot);
        }
        while self.newest_slot < slot {
            self.newest_slot += 1;
            if let Some(count) = self.counts.get_mut(slot_index(self.newest_slot)) {
                self.total = self.total.saturating_sub(u32::from(*count));
                *count = 0;
            }
        }
        if let Some(count) = self.counts.get_mut(slot_index(self.newest_slot))
            && *count < u16::MAX
        {
            *count += 1;
            self.total = self.total.saturating_add(1);
        }
        self.total
    }
}

const fn slot_index(slot: u64) -> usize {
    (slot % LOGIN_SLOTS as u64) as usize
}

/// Pure Sans-IO, memory-bounded count of credential submissions per client over a rolling 24 hours.
///
/// It counts attempts, not failures: in `forward_auth` the answer of the backend is never seen.
/// The two path classes are counted apart, so an app syncing over an observed path never uses up
/// the sign-in allowance of the people behind the same address.
#[derive(Debug)]
pub struct LoginAttemptGuard {
    enforced: HashMap<IpAddr, LoginBucket>,
    observed: HashMap<IpAddr, LoginBucket>,
    max_tracked_ips: usize,
}

impl Default for LoginAttemptGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginAttemptGuard {
    /// Creates an empty guard bounded at [`MAX_LOGIN_TRACKED_IPS`] clients per path class.
    pub fn new() -> Self {
        Self {
            enforced: HashMap::new(),
            observed: HashMap::new(),
            max_tracked_ips: MAX_LOGIN_TRACKED_IPS,
        }
    }

    /// Creates an empty guard with an explicit per-instance cap (`1..=MAX_LOGIN_TRACKED_IPS`) per
    /// path class so sharded callers enforce the exact global bound.
    pub fn with_max_tracked_ips(max_tracked_ips: usize) -> Self {
        Self {
            enforced: HashMap::new(),
            observed: HashMap::new(),
            max_tracked_ips: max_tracked_ips.clamp(1, MAX_LOGIN_TRACKED_IPS),
        }
    }

    /// Returns the number of clients currently tracked for `class`.
    pub fn tracked_ips(&self, class: LoginPathClass) -> usize {
        match class {
            LoginPathClass::Enforced => self.enforced.len(),
            LoginPathClass::ObserveOnly => self.observed.len(),
        }
    }

    /// Records one submission and returns how many `ip` made in the window, this one included.
    pub fn record(&mut self, class: LoginPathClass, ip: IpAddr, now_ms: u64) -> u32 {
        let max_tracked_ips = self.max_tracked_ips;
        let buckets = match class {
            LoginPathClass::Enforced => &mut self.enforced,
            LoginPathClass::ObserveOnly => &mut self.observed,
        };
        let key = canonical_ip(ip);
        let slot = now_ms / LOGIN_SLOT_MS;
        if buckets.len() >= max_tracked_ips && !buckets.contains_key(&key) {
            make_room(buckets, slot, max_tracked_ips);
        }
        buckets.entry(key).or_insert_with(|| LoginBucket::new(slot)).record(slot)
    }

    /// Forgets every client inside `network`, for an operator who lifts a ban.
    pub fn forget(&mut self, network: IpNet) {
        self.enforced.retain(|ip, _| !network.contains(ip));
        self.observed.retain(|ip, _| !network.contains(ip));
    }
}

/// Evicts expired clients, else the one with the fewest attempts (oldest first), so a flood of
/// one-attempt addresses cannot flush the counter of a persistent attacker.
fn make_room(buckets: &mut HashMap<IpAddr, LoginBucket>, slot: u64, max_tracked_ips: usize) {
    buckets.retain(|_, b| !b.is_expired(slot));
    if buckets.len() >= max_tracked_ips
        && let Some(quietest) = buckets
            .iter()
            .min_by_key(|(ip, b)| (b.total, b.newest_slot, **ip))
            .map(|(ip, _)| *ip)
    {
        buckets.remove(&quietest);
    }
}
