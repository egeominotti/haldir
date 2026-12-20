use serde::Deserialize;

use super::{NormalizedArg, is_enforcing_action_code};

#[derive(Debug, Deserialize)]
pub(super) struct JsonEventEnvelope {
    #[serde(default)]
    pub(super) process_kprobe: Option<JsonProcessKprobe>,
    #[serde(default)]
    pub(super) node_name: String,
    #[serde(default)]
    pub(super) cluster_name: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonProcessKprobe {
    #[serde(default)]
    pub(super) process: Option<JsonProcess>,
    #[serde(default)]
    pub(super) function_name: String,
    #[serde(default)]
    pub(super) args: Vec<JsonKprobeArgument>,
    #[serde(default, rename = "return")]
    pub(super) return_arg: Option<JsonKprobeArgument>,
    #[serde(default)]
    pub(super) action: Option<JsonKprobeAction>,
    #[serde(default)]
    pub(super) return_action: Option<JsonKprobeAction>,
    #[serde(default)]
    pub(super) policy_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum JsonKprobeAction {
    Name(String),
    Code(i32),
}

impl JsonKprobeAction {
    pub(super) fn is_enforcing(&self) -> bool {
        match self {
            Self::Name(name) => {
                name == "KPROBE_ACTION_SIGKILL" || name == "KPROBE_ACTION_OVERRIDE"
            }
            Self::Code(code) => is_enforcing_action_code(*code),
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonProcess {
    #[serde(default)]
    pub(super) pod: Option<JsonPod>,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonPod {
    #[serde(default)]
    pub(super) namespace: String,
    #[serde(default)]
    pub(super) name: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonKprobeArgument {
    #[serde(default)]
    pub(super) string_arg: Option<String>,
    #[serde(default)]
    pub(super) file_arg: Option<JsonKprobeFileLike>,
    #[serde(default)]
    pub(super) path_arg: Option<JsonKprobeFileLike>,
    #[serde(default)]
    pub(super) sock_arg: Option<JsonKprobeSock>,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonKprobeFileLike {
    #[serde(default)]
    pub(super) path: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonKprobeSock {
    #[serde(default)]
    pub(super) daddr: String,
}

pub(super) fn normalize_json_arg(arg: &JsonKprobeArgument) -> Option<NormalizedArg<'_>> {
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
