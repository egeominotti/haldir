use haldir_core::{Observation, TetragonConfig};

use crate::{TetragonError, pb};

mod eval;
mod json_schema;
mod json_types;

use eval::{
    BorrowedForensics, NormalizedArg, NormalizedPod, ProbeContext, evaluate_probe,
    is_enforcing_action_code,
};
use json_schema::{
    JsonEventEnvelope, JsonKprobeAction, extract_json_forensics, normalize_json_arg,
};

/// Filter matching rules for correlating Tetragon `process_kprobe` and `process_lsm` events
/// into [`Observation::KernelCanaryTripped`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TetragonFilterConfig {
    pub canary_path_prefixes: Vec<String>,
    pub sigkill_policies: Vec<String>,
    pub detect_policies: Vec<String>,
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
            detect_policies: cfg.detect_policies.clone(),
        }
    }
}

/// Forensic process metadata captured from a Tetragon `process_kprobe` or `process_lsm` event.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessForensics {
    pub binary: Option<String>,
    pub pid: Option<u32>,
    pub uid: Option<u32>,
}

impl ProcessForensics {
    /// Formats populated forensic fields as a concise space-separated tag for audit records.
    pub fn format_summary(&self) -> Option<String> {
        let mut parts = Vec::with_capacity(3);
        if let Some(binary) = &self.binary
            && !binary.is_empty()
        {
            parts.push(format!("binary={binary}"));
        }
        if let Some(pid) = self.pid {
            parts.push(format!("pid={pid}"));
        }
        if let Some(uid) = self.uid {
            parts.push(format!("uid={uid}"));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    }
}

/// Mapped Tetragon [`Observation`] paired with captured [`ProcessForensics`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedTetragonEvent {
    pub observation: Observation,
    pub forensics: ProcessForensics,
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

fn extract_proto_forensics(process: Option<&pb::Process>) -> BorrowedForensics<'_> {
    let Some(proc) = process else {
        return BorrowedForensics::default();
    };
    BorrowedForensics {
        binary: &proc.binary,
        pid: proc.pid,
        uid: proc.uid,
    }
}

fn extract_proto_pod(process: Option<&pb::Process>) -> Option<NormalizedPod<'_>> {
    process
        .and_then(|p| p.pod.as_ref())
        .map(|p| NormalizedPod {
            namespace: &p.namespace,
            name: &p.name,
        })
}

/// Maps a single Tetragon JSONL event line (`process_kprobe` or `process_lsm`) into an
/// optional [`Observation`].
pub fn map_json_event(
    line: &str,
    cfg: &TetragonFilterConfig,
) -> Result<Option<Observation>, TetragonError> {
    Ok(map_json_event_with_forensics(line, cfg)?.map(|mapped| mapped.observation))
}

/// Maps a single Tetragon JSONL event line (`process_kprobe` or `process_lsm`) into an
/// optional [`MappedTetragonEvent`] preserving process forensic metadata (`binary`, `pid`, `uid`).
pub fn map_json_event_with_forensics(
    line: &str,
    cfg: &TetragonFilterConfig,
) -> Result<Option<MappedTetragonEvent>, TetragonError> {
    let envelope: JsonEventEnvelope<'_> = serde_json::from_str(line)?;
    let (probe, default_rule) = if let Some(kprobe) = envelope.process_kprobe.as_ref() {
        (kprobe, "tetragon_kprobe")
    } else if let Some(lsm) = envelope.process_lsm.as_ref() {
        (lsm, "tetragon_lsm")
    } else {
        return Ok(None);
    };

    let return_arg = probe.return_arg.as_ref().and_then(normalize_json_arg);
    let has_enforcing_action = probe.action.is_some_and(JsonKprobeAction::is_enforcing)
        || probe
            .return_action
            .is_some_and(JsonKprobeAction::is_enforcing);

    let pod = probe
        .process
        .as_ref()
        .and_then(|p| p.pod.as_ref())
        .map(|p| NormalizedPod {
            namespace: p.namespace.as_str(),
            name: p.name.as_str(),
        });

    Ok(evaluate_probe(
        ProbeContext {
            cluster_name: envelope.cluster_name.as_str(),
            node_name: envelope.node_name.as_str(),
            pod,
            forensics: extract_json_forensics(probe.process.as_ref()),
            function_name: probe.function_name.as_str(),
            policy_name: probe.policy_name.as_str(),
            default_rule,
            has_enforcing_action,
        },
        probe.args.iter().filter_map(normalize_json_arg),
        return_arg,
        cfg,
    ))
}

/// Maps a protobuf [`pb::GetEventsResponse`] (`ProcessKprobe` or `ProcessLsm`) from Tetragon's
/// gRPC `GetEvents` stream into an optional [`Observation`].
pub fn map_proto_event(
    event: &pb::GetEventsResponse,
    cfg: &TetragonFilterConfig,
) -> Result<Option<Observation>, TetragonError> {
    Ok(map_proto_event_with_forensics(event, cfg)?.map(|mapped| mapped.observation))
}

/// Maps a protobuf [`pb::GetEventsResponse`] (`ProcessKprobe` or `ProcessLsm`) into an optional
/// [`MappedTetragonEvent`] preserving process forensic metadata (`binary`, `pid`, `uid`).
pub fn map_proto_event_with_forensics(
    event: &pb::GetEventsResponse,
    cfg: &TetragonFilterConfig,
) -> Result<Option<MappedTetragonEvent>, TetragonError> {
    match event.event.as_ref() {
        Some(pb::get_events_response::Event::ProcessKprobe(kprobe)) => {
            let return_arg = kprobe.r#return.as_ref().and_then(normalize_proto_arg);
            let has_enforcing_action = is_enforcing_action_code(kprobe.action)
                || is_enforcing_action_code(kprobe.return_action);
            Ok(evaluate_probe(
                ProbeContext {
                    cluster_name: &event.cluster_name,
                    node_name: &event.node_name,
                    pod: extract_proto_pod(kprobe.process.as_ref()),
                    forensics: extract_proto_forensics(kprobe.process.as_ref()),
                    function_name: &kprobe.function_name,
                    policy_name: &kprobe.policy_name,
                    default_rule: "tetragon_kprobe",
                    has_enforcing_action,
                },
                kprobe.args.iter().filter_map(normalize_proto_arg),
                return_arg,
                cfg,
            ))
        }
        Some(pb::get_events_response::Event::ProcessLsm(lsm)) => Ok(evaluate_probe(
            ProbeContext {
                cluster_name: &event.cluster_name,
                node_name: &event.node_name,
                pod: extract_proto_pod(lsm.process.as_ref()),
                forensics: extract_proto_forensics(lsm.process.as_ref()),
                function_name: &lsm.function_name,
                policy_name: &lsm.policy_name,
                default_rule: "tetragon_lsm",
                has_enforcing_action: is_enforcing_action_code(lsm.action),
            },
            lsm.args.iter().filter_map(normalize_proto_arg),
            None,
            cfg,
        )),
        _ => Ok(None),
    }
}
