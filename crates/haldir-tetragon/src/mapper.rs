use std::net::IpAddr;

use haldir_core::{ActorKey, Observation, TetragonConfig, canonical_ip};
use serde::Deserialize;

use crate::{TetragonError, pb};

/// Filter matching rules for correlating Tetragon `process_kprobe` events into
/// [`Observation::KernelCanaryTripped`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TetragonFilterConfig {
    pub canary_path_prefixes: Vec<String>,
    pub sigkill_policies: Vec<String>,
}

impl Default for TetragonFilterConfig {
    fn default() -> Self {
        Self::from(&TetragonConfig::default())
    }
}

impl From<&TetragonConfig> for TetragonFilterConfig {
    fn from(cfg: &TetragonConfig) -> Self {
        Self {
            canary_path_prefixes: cfg.canary_path_prefixes.clone(),
            sigkill_policies: cfg.sigkill_policies.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonEventEnvelope {
    #[serde(default)]
    process_kprobe: Option<JsonProcessKprobe>,
    #[serde(default)]
    node_name: String,
    #[serde(default)]
    cluster_name: String,
}

#[derive(Debug, Deserialize)]
struct JsonProcessKprobe {
    #[serde(default)]
    process: Option<JsonProcess>,
    #[serde(default)]
    function_name: String,
    #[serde(default)]
    args: Vec<JsonKprobeArgument>,
    #[serde(default, rename = "return")]
    return_arg: Option<JsonKprobeArgument>,
    #[serde(default)]
    action: Option<JsonKprobeAction>,
    #[serde(default)]
    return_action: Option<JsonKprobeAction>,
    #[serde(default)]
    policy_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum JsonKprobeAction {
    Name(String),
    Code(i32),
}

impl JsonKprobeAction {
    fn is_enforcing(&self) -> bool {
        match self {
            Self::Name(name) => {
                name == "KPROBE_ACTION_SIGKILL" || name == "KPROBE_ACTION_OVERRIDE"
            }
            Self::Code(code) => is_enforcing_action_code(*code),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonProcess {
    #[serde(default)]
    pod: Option<JsonPod>,
}

#[derive(Debug, Deserialize)]
struct JsonPod {
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct JsonKprobeArgument {
    #[serde(default)]
    string_arg: Option<String>,
    #[serde(default)]
    file_arg: Option<JsonKprobeFileLike>,
    #[serde(default)]
    path_arg: Option<JsonKprobeFileLike>,
    #[serde(default)]
    sock_arg: Option<JsonKprobeSock>,
}

#[derive(Debug, Deserialize)]
struct JsonKprobeFileLike {
    #[serde(default)]
    path: String,
}

#[derive(Debug, Deserialize)]
struct JsonKprobeSock {
    #[serde(default)]
    daddr: String,
}

struct NormalizedPod<'a> {
    namespace: &'a str,
    name: &'a str,
}

enum NormalizedArg<'a> {
    Path(&'a str),
    Sock { daddr: &'a str },
}

struct NormalizedKprobe<'a> {
    cluster_name: &'a str,
    node_name: &'a str,
    pod: Option<NormalizedPod<'a>>,
    function_name: &'a str,
    policy_name: &'a str,
    has_enforcing_action: bool,
    args: Vec<NormalizedArg<'a>>,
    return_arg: Option<NormalizedArg<'a>>,
}

fn is_enforcing_action_code(code: i32) -> bool {
    code == pb::KprobeAction::Sigkill as i32 || code == pb::KprobeAction::Override as i32
}

fn normalize_json_arg(arg: &JsonKprobeArgument) -> Option<NormalizedArg<'_>> {
    if let Some(file) = arg.file_arg.as_ref() {
        Some(NormalizedArg::Path(&file.path))
    } else if let Some(path) = arg.path_arg.as_ref() {
        Some(NormalizedArg::Path(&path.path))
    } else if let Some(sock) = arg.sock_arg.as_ref() {
        Some(NormalizedArg::Sock { daddr: &sock.daddr })
    } else {
        arg.string_arg.as_deref().map(NormalizedArg::Path)
    }
}

fn normalize_proto_arg(arg: &pb::KprobeArgument) -> Option<NormalizedArg<'_>> {
    match arg.arg.as_ref() {
        Some(pb::kprobe_argument::Arg::FileArg(file)) => Some(NormalizedArg::Path(&file.path)),
        Some(pb::kprobe_argument::Arg::PathArg(path)) => Some(NormalizedArg::Path(&path.path)),
        Some(pb::kprobe_argument::Arg::SockArg(sock)) => {
            Some(NormalizedArg::Sock { daddr: &sock.daddr })
        }
        Some(pb::kprobe_argument::Arg::StringArg(raw)) => Some(NormalizedArg::Path(raw)),
        _ => None,
    }
}

/// Maps a single Tetragon JSONL event line into an optional [`Observation`].
///
/// Non-matching or benign events (such as normal `process_exec` or unrelated file opens)
/// return `Ok(None)`. File/path/`Sigkill` events emit `remote_ip: None` so `haldir-core`
/// targets `IsolateWorkload` instead of guessing an external HTTP IP. Only socket kprobe
/// events carrying an authentic remote peer IP in `sock_arg` emit `remote_ip: Some(peer_ip)`.
pub fn map_json_event(
    line: &str,
    cfg: &TetragonFilterConfig,
) -> Result<Option<Observation>, TetragonError> {
    let envelope: JsonEventEnvelope = serde_json::from_str(line)?;
    let Some(kprobe) = envelope.process_kprobe.as_ref() else {
        return Ok(None);
    };

    let mut args = Vec::with_capacity(kprobe.args.len());
    for arg in &kprobe.args {
        if let Some(norm) = normalize_json_arg(arg) {
            args.push(norm);
        }
    }
    let return_arg = kprobe.return_arg.as_ref().and_then(normalize_json_arg);
    let has_enforcing_action = kprobe.action.as_ref().is_some_and(JsonKprobeAction::is_enforcing)
        || kprobe
            .return_action
            .as_ref()
            .is_some_and(JsonKprobeAction::is_enforcing);

    let pod = kprobe
        .process
        .as_ref()
        .and_then(|p| p.pod.as_ref())
        .map(|p| NormalizedPod {
            namespace: &p.namespace,
            name: &p.name,
        });

    Ok(evaluate_kprobe(
        NormalizedKprobe {
            cluster_name: &envelope.cluster_name,
            node_name: &envelope.node_name,
            pod,
            function_name: &kprobe.function_name,
            policy_name: &kprobe.policy_name,
            has_enforcing_action,
            args,
            return_arg,
        },
        cfg,
    ))
}

/// Maps a protobuf [`pb::GetEventsResponse`] from Tetragon's gRPC `GetEvents` stream
/// into an optional [`Observation`], sharing exact matching semantics with [`map_json_event`].
pub fn map_proto_event(
    event: &pb::GetEventsResponse,
    cfg: &TetragonFilterConfig,
) -> Result<Option<Observation>, TetragonError> {
    let Some(pb::get_events_response::Event::ProcessKprobe(kprobe)) = event.event.as_ref() else {
        return Ok(None);
    };

    let mut args = Vec::with_capacity(kprobe.args.len());
    for arg in &kprobe.args {
        if let Some(norm) = normalize_proto_arg(arg) {
            args.push(norm);
        }
    }
    let return_arg = kprobe.r#return.as_ref().and_then(normalize_proto_arg);
    let has_enforcing_action =
        is_enforcing_action_code(kprobe.action) || is_enforcing_action_code(kprobe.return_action);

    let pod = kprobe
        .process
        .as_ref()
        .and_then(|p| p.pod.as_ref())
        .map(|p| NormalizedPod {
            namespace: &p.namespace,
            name: &p.name,
        });

    Ok(evaluate_kprobe(
        NormalizedKprobe {
            cluster_name: &event.cluster_name,
            node_name: &event.node_name,
            pod,
            function_name: &kprobe.function_name,
            policy_name: &kprobe.policy_name,
            has_enforcing_action,
            args,
            return_arg,
        },
        cfg,
    ))
}

fn evaluate_kprobe(
    kprobe: NormalizedKprobe<'_>,
    cfg: &TetragonFilterConfig,
) -> Option<Observation> {
    let policy_match = !kprobe.policy_name.is_empty()
        && cfg
            .sigkill_policies
            .iter()
            .any(|policy| policy == kprobe.policy_name);

    let path_match = kprobe.args.iter().any(|arg| match arg {
        NormalizedArg::Path(path) => matches_any_prefix(path, &cfg.canary_path_prefixes),
        NormalizedArg::Sock { .. } => false,
    });

    if !path_match && !(policy_match && kprobe.has_enforcing_action) {
        return None;
    }

    // Never turn a canary file-prefix match into DropIp even if the event also carries a sock_arg.
    let remote_ip = if path_match {
        None
    } else {
        kprobe
            .args
            .iter()
            .chain(kprobe.return_arg.iter())
            .find_map(|arg| match arg {
                NormalizedArg::Sock { daddr } => {
                    extract_remote_peer_ip(kprobe.function_name, daddr)
                }
                NormalizedArg::Path(_) => None,
            })
    };

    let workload = build_workload(kprobe.cluster_name, kprobe.node_name, kprobe.pod);
    let rule = if !kprobe.policy_name.is_empty() {
        kprobe.policy_name.to_owned()
    } else if !kprobe.function_name.is_empty() {
        kprobe.function_name.to_owned()
    } else {
        "tetragon_kprobe".to_owned()
    };

    Some(Observation::KernelCanaryTripped {
        workload,
        remote_ip,
        rule,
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
