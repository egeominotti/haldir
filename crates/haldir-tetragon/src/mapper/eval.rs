use std::borrow::Cow;
use std::net::IpAddr;

use haldir_core::{ActorKey, Observation, canonical_ip};

use crate::pb;

use super::{MappedTetragonEvent, ProcessForensics, TetragonFilterConfig};

pub(super) struct NormalizedPod<'a> {
    pub(super) namespace: &'a str,
    pub(super) name: &'a str,
}

pub(super) enum NormalizedArg<'a> {
    Path(&'a str),
    Sock { daddr: &'a str },
    /// File about to be executed: forensic detail only, never compared to canary paths.
    Exec(&'a str),
}

#[derive(Default)]
pub(super) struct BorrowedForensics<'a> {
    pub(super) binary: &'a str,
    pub(super) pid: Option<u32>,
    pub(super) uid: Option<u32>,
}

impl BorrowedForensics<'_> {
    fn into_owned(self, hook: &str, target: Option<&str>) -> ProcessForensics {
        ProcessForensics {
            binary: (!self.binary.is_empty()).then(|| self.binary.to_owned()),
            pid: self.pid,
            uid: self.uid,
            hook: (!hook.is_empty()).then(|| hook.to_owned()),
            target: target.filter(|t| !t.is_empty()).map(str::to_owned),
        }
    }
}

pub(super) struct ProbeContext<'a> {
    pub(super) cluster_name: &'a str,
    pub(super) node_name: &'a str,
    pub(super) pod: Option<NormalizedPod<'a>>,
    pub(super) forensics: BorrowedForensics<'a>,
    pub(super) function_name: &'a str,
    pub(super) policy_name: &'a str,
    pub(super) default_rule: &'static str,
    pub(super) has_enforcing_action: bool,
}

pub(super) fn is_enforcing_action_code(code: i32) -> bool {
    code == pb::KprobeAction::Sigkill as i32 || code == pb::KprobeAction::Override as i32
}

pub(super) fn evaluate_probe<'a, I>(
    ctx: ProbeContext<'a>,
    args: I,
    return_arg: Option<NormalizedArg<'a>>,
    cfg: &TetragonFilterConfig,
) -> Option<MappedTetragonEvent>
where
    I: Iterator<Item = NormalizedArg<'a>> + Clone,
{
    let sigkill_match = ctx.has_enforcing_action
        && !ctx.policy_name.is_empty()
        && cfg
            .sigkill_policies
            .iter()
            .any(|policy| policy == ctx.policy_name);

    let detect_match = !ctx.policy_name.is_empty()
        && cfg
            .detect_policies
            .iter()
            .any(|policy| policy == ctx.policy_name);

    let path_match = !cfg.canary_path_prefixes.is_empty()
        && args.clone().any(|arg| match arg {
            NormalizedArg::Path(path) => matches_any_prefix(path, &cfg.canary_path_prefixes),
            NormalizedArg::Sock { .. } | NormalizedArg::Exec(_) => false,
        });

    if !path_match && !sigkill_match && !detect_match {
        return None;
    }

    // Never turn a canary file-prefix match or passive `detect_policies` match into `DropIp`
    // even if the event carries a `sock_arg`; only enforcing `sigkill_policies` extract `remote_ip`.
    let peer = if path_match || !sigkill_match {
        None
    } else {
        args.clone().chain(return_arg).find_map(|arg| match arg {
            NormalizedArg::Sock { daddr } => {
                extract_remote_peer_ip(ctx.function_name, daddr).map(|ip| (ip, daddr))
            }
            NormalizedArg::Path(_) | NormalizedArg::Exec(_) => None,
        })
    };
    // Whoever controls the killed process chose where it connects to: a payment provider, a
    // customer, the front proxy. The kernel has stopped it, so it is only recorded.
    let is_named_by_process = contains_ascii_ignore_case(ctx.function_name, b"connect")
        || (peer.is_some() && !contains_ascii_ignore_case(ctx.function_name, b"accept"));
    let sigkill_match = sigkill_match && !is_named_by_process;

    let first = args.map(|arg| match arg {
        NormalizedArg::Path(path) | NormalizedArg::Exec(path) => path,
        NormalizedArg::Sock { daddr } => daddr,
    });
    let target = match peer {
        Some((_, daddr)) if is_named_by_process => Some(daddr),
        _ => first.into_iter().next(),
    };

    let workload = build_workload(ctx.cluster_name, ctx.node_name, ctx.pod);
    let rule = if !ctx.policy_name.is_empty() {
        ctx.policy_name.to_owned()
    } else if !ctx.function_name.is_empty() {
        ctx.function_name.to_owned()
    } else {
        ctx.default_rule.to_owned()
    };

    let observation = if path_match || sigkill_match {
        let remote_ip = peer.map(|(ip, _)| ip);
        Observation::KernelCanaryTripped { workload, remote_ip, rule }
    } else {
        Observation::KernelPolicyReported { workload, rule }
    };
    Some(MappedTetragonEvent {
        observation,
        forensics: ctx.forensics.into_owned(ctx.function_name, target),
    })
}

fn build_workload(cluster_name: &str, node_name: &str, pod: Option<NormalizedPod<'_>>) -> ActorKey {
    let cluster = non_empty_or(cluster_name, "unknown");
    let (namespace, pod_name) = match pod {
        Some(p) if !p.namespace.is_empty() || !p.name.is_empty() => (
            non_empty_or(p.namespace, "unknown"),
            non_empty_or(p.name, "unknown"),
        ),
        _ => ("host".to_owned(), non_empty_or(node_name, "unknown")),
    };

    ActorKey::Workload {
        cluster,
        namespace,
        pod: pod_name,
        pod_ip: None,
    }
}

fn non_empty_or(value: &str, fallback: &str) -> String {
    if value.is_empty() {
        fallback.to_owned()
    } else {
        value.to_owned()
    }
}

fn normalize_lexical_path(raw: &str) -> String {
    let is_abs = raw.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if is_abs || stack.last().is_some_and(|&top| top != "..") {
                    stack.pop();
                } else {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if is_abs {
        if stack.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", stack.join("/"))
        }
    } else {
        stack.join("/")
    }
}

fn is_lexically_normalized(raw: &str) -> bool {
    raw.is_empty()
        || raw == "/"
        || raw
            .strip_prefix('/')
            .unwrap_or(raw)
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn normalize_lexical_path_cow(raw: &str) -> Cow<'_, str> {
    if is_lexically_normalized(raw) {
        Cow::Borrowed(raw)
    } else {
        Cow::Owned(normalize_lexical_path(raw))
    }
}

fn matches_any_prefix(path: &str, prefixes: &[String]) -> bool {
    let norm_path = normalize_lexical_path_cow(path);
    prefixes.iter().any(|prefix| {
        if prefix.is_empty() || !prefix.starts_with('/') {
            return false;
        }
        let norm_prefix = normalize_lexical_path_cow(prefix);
        if norm_prefix.is_empty() {
            return false;
        }
        let require_dir_child = prefix.ends_with('/') && norm_prefix != "/";
        if require_dir_child {
            return norm_path
                .strip_prefix(norm_prefix.as_ref())
                .is_some_and(|rest| rest.starts_with('/'));
        }
        if norm_prefix == "/" {
            return norm_path.starts_with('/');
        }
        norm_path
            .strip_prefix(norm_prefix.as_ref())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

fn contains_ascii_ignore_case(haystack: &str, needle: &[u8]) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn extract_remote_peer_ip(function_name: &str, daddr: &str) -> Option<IpAddr> {
    // Never treat local bind/listen socket addresses as external peer IPs.
    if contains_ascii_ignore_case(function_name, b"bind")
        || contains_ascii_ignore_case(function_name, b"listen")
    {
        return None;
    }

    // In Linux `struct sock` / Tetragon `KprobeSock`, `daddr` (`skc_daddr`) is the remote
    // peer IP and `saddr` (`skc_rcv_saddr`) is the local bound IP. Never fall back to `saddr`.
    parse_non_unspecified_ip(daddr)
}

fn parse_non_unspecified_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: IpAddr = trimmed.parse().ok()?;
    let canonical = canonical_ip(parsed);
    if canonical.is_unspecified() {
        None
    } else {
        Some(canonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_cow_matches_owned_and_prefix_rules() {
        for raw in [
            "", "/", "//", "///", "/etc/passwd", "/etc/passwd/", "/etc//canary",
            "/etc/./canary", "/etc/a/../canary", "/..", ".", "..", "../a", "a/b", "a/./b", "...",
        ] {
            let cow = normalize_lexical_path_cow(raw);
            let owned = normalize_lexical_path(raw);
            assert_eq!(cow.as_ref(), owned.as_str(), "mismatch for {raw:?}");
            let expected_borrowed = matches!(raw, "" | "/" | "/etc/passwd" | "a/b" | "...");
            assert_eq!(matches!(cow, Cow::Borrowed(_)), expected_borrowed, "borrow for {raw:?}");
        }
        let prefixes = vec!["/etc/canary/".to_owned(), "/opt/secret".to_owned()];
        assert!(matches_any_prefix("/etc/canary/key", &prefixes));
        assert!(!matches_any_prefix("/etc/canary", &prefixes));
        assert!(!matches_any_prefix("/etc/canary2/key", &prefixes));
        assert!(matches_any_prefix("/opt/secret", &prefixes));
        assert!(matches_any_prefix("/opt/secret/sub", &prefixes));
        assert!(!matches_any_prefix("/opt/secret2", &prefixes));
        let rel_dir = vec!["./".to_owned()];
        assert!(!matches_any_prefix("/any", &rel_dir));
        assert!(!matches_any_prefix("/etc/passwd", &rel_dir));
        assert!(!matches_any_prefix("rel", &rel_dir));
        assert!(!matches_any_prefix("/etc/passwd", &[".".to_owned()]));
        assert!(!matches_any_prefix("/etc/passwd", &["etc/passwd".to_owned()]));
    }
}
