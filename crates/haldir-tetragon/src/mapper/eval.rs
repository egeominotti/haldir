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
}

pub(super) struct NormalizedProbe<'a> {
    pub(super) cluster_name: &'a str,
    pub(super) node_name: &'a str,
    pub(super) pod: Option<NormalizedPod<'a>>,
    pub(super) forensics: ProcessForensics,
    pub(super) function_name: &'a str,
    pub(super) policy_name: &'a str,
    pub(super) default_rule: &'static str,
    pub(super) has_enforcing_action: bool,
    pub(super) args: Vec<NormalizedArg<'a>>,
    pub(super) return_arg: Option<NormalizedArg<'a>>,
}

pub(super) fn is_enforcing_action_code(code: i32) -> bool {
    code == pb::KprobeAction::Sigkill as i32 || code == pb::KprobeAction::Override as i32
}

pub(super) fn evaluate_probe(
    probe: NormalizedProbe<'_>,
    cfg: &TetragonFilterConfig,
) -> Option<MappedTetragonEvent> {
    let policy_match = !probe.policy_name.is_empty()
        && cfg
            .sigkill_policies
            .iter()
            .any(|policy| policy == probe.policy_name);

    let path_match = probe.args.iter().any(|arg| match arg {
        NormalizedArg::Path(path) => matches_any_prefix(path, &cfg.canary_path_prefixes),
        NormalizedArg::Sock { .. } => false,
    });

    if !path_match && !(policy_match && probe.has_enforcing_action) {
        return None;
    }

    // Never turn a canary file-prefix match into DropIp even if the event also carries a sock_arg.
    let remote_ip = if path_match {
        None
    } else {
        probe
            .args
            .iter()
            .chain(probe.return_arg.iter())
            .find_map(|arg| match arg {
                NormalizedArg::Sock { daddr } => {
                    extract_remote_peer_ip(probe.function_name, daddr)
                }
                NormalizedArg::Path(_) => None,
            })
    };

    let workload = build_workload(probe.cluster_name, probe.node_name, probe.pod);
    let rule = if !probe.policy_name.is_empty() {
        probe.policy_name.to_owned()
    } else if !probe.function_name.is_empty() {
        probe.function_name.to_owned()
    } else {
        probe.default_rule.to_owned()
    };

    Some(MappedTetragonEvent {
        observation: Observation::KernelCanaryTripped {
            workload,
            remote_ip,
            rule,
        },
        forensics: probe.forensics,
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

fn matches_any_prefix(path: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|prefix| {
        if prefix.is_empty() {
            return false;
        }
        if prefix.ends_with('/') {
            return path.starts_with(prefix);
        }
        path == prefix
            || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
    })
}

fn extract_remote_peer_ip(function_name: &str, daddr: &str) -> Option<IpAddr> {
    let lower = function_name.to_ascii_lowercase();
    // Never treat local bind/listen socket addresses as external peer IPs.
    if lower.contains("bind") || lower.contains("listen") {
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
