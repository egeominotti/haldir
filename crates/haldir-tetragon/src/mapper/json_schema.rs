use std::fmt;

use serde::de::{Unexpected, Visitor};
use serde::{Deserialize, Deserializer};

use super::eval::{BorrowedForensics, NormalizedArg, is_enforcing_action_code};
use super::json_types::{BorrowedStr, JsonArgs};

#[derive(Debug, Deserialize)]
pub(super) struct JsonEventEnvelope<'a> {
    #[serde(default, borrow)]
    pub(super) process_kprobe: Option<JsonProcessKprobe<'a>>,
    #[serde(default, borrow)]
    pub(super) process_lsm: Option<JsonProcessKprobe<'a>>,
    #[serde(default, borrow)]
    pub(super) node_name: BorrowedStr<'a>,
    #[serde(default, borrow)]
    pub(super) cluster_name: BorrowedStr<'a>,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonProcessKprobe<'a> {
    #[serde(default, borrow)]
    pub(super) process: Option<JsonProcess<'a>>,
    #[serde(default, borrow)]
    pub(super) function_name: BorrowedStr<'a>,
    #[serde(default, borrow)]
    pub(super) args: JsonArgs<'a>,
    #[serde(default, borrow, rename = "return")]
    pub(super) return_arg: Option<JsonKprobeArgument<'a>>,
    #[serde(default)]
    pub(super) action: Option<JsonKprobeAction>,
    #[serde(default)]
    pub(super) return_action: Option<JsonKprobeAction>,
    #[serde(default, borrow)]
    pub(super) policy_name: BorrowedStr<'a>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct JsonKprobeAction {
    enforcing: bool,
}

impl JsonKprobeAction {
    pub(super) const fn is_enforcing(self) -> bool {
        self.enforcing
    }
}

impl<'de> Deserialize<'de> for JsonKprobeAction {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ActionVisitor;

        impl Visitor<'_> for ActionVisitor {
            type Value = JsonKprobeAction;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a kprobe action name or integer code")
            }

            fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<Self::Value, E> {
                let enforcing =
                    name == "KPROBE_ACTION_SIGKILL" || name == "KPROBE_ACTION_OVERRIDE";
                Ok(JsonKprobeAction { enforcing })
            }

            fn visit_i64<E: serde::de::Error>(self, code: i64) -> Result<Self::Value, E> {
                let code = i32::try_from(code)
                    .map_err(|_| E::invalid_value(Unexpected::Signed(code), &self))?;
                Ok(JsonKprobeAction {
                    enforcing: is_enforcing_action_code(code),
                })
            }

            fn visit_u64<E: serde::de::Error>(self, code: u64) -> Result<Self::Value, E> {
                let code = i32::try_from(code)
                    .map_err(|_| E::invalid_value(Unexpected::Unsigned(code), &self))?;
                Ok(JsonKprobeAction {
                    enforcing: is_enforcing_action_code(code),
                })
            }
        }

        deserializer.deserialize_any(ActionVisitor)
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonProcess<'a> {
    #[serde(default, borrow)]
    pub(super) pod: Option<JsonPod<'a>>,
    #[serde(default, borrow)]
    pub(super) binary: BorrowedStr<'a>,
    #[serde(default)]
    pub(super) pid: Option<u32>,
    #[serde(default)]
    pub(super) uid: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonPod<'a> {
    #[serde(default, borrow)]
    pub(super) namespace: BorrowedStr<'a>,
    #[serde(default, borrow)]
    pub(super) name: BorrowedStr<'a>,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonKprobeArgument<'a> {
    #[serde(default, borrow)]
    pub(super) string_arg: Option<BorrowedStr<'a>>,
    #[serde(default, borrow)]
    pub(super) file_arg: Option<JsonKprobeFileLike<'a>>,
    #[serde(default, borrow)]
    pub(super) path_arg: Option<JsonKprobeFileLike<'a>>,
    #[serde(default, borrow)]
    pub(super) sock_arg: Option<JsonKprobeSock<'a>>,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonKprobeFileLike<'a> {
    #[serde(default, borrow)]
    pub(super) path: BorrowedStr<'a>,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonKprobeSock<'a> {
    #[serde(default, borrow)]
    pub(super) daddr: BorrowedStr<'a>,
}

pub(super) fn normalize_json_arg<'s>(
    arg: &'s JsonKprobeArgument<'_>,
) -> Option<NormalizedArg<'s>> {
    if let Some(file) = arg.file_arg.as_ref() {
        Some(NormalizedArg::Path(file.path.as_str()))
    } else if let Some(path) = arg.path_arg.as_ref() {
        Some(NormalizedArg::Path(path.path.as_str()))
    } else if let Some(sock) = arg.sock_arg.as_ref() {
        Some(NormalizedArg::Sock {
            daddr: sock.daddr.as_str(),
        })
    } else {
        arg.string_arg
            .as_ref()
            .map(|s| NormalizedArg::Path(s.as_str()))
    }
}

pub(super) fn extract_json_forensics<'s>(
    process: Option<&'s JsonProcess<'_>>,
) -> BorrowedForensics<'s> {
    let Some(proc) = process else {
        return BorrowedForensics::default();
    };
    BorrowedForensics {
        binary: proc.binary.as_str(),
        pid: proc.pid,
        uid: proc.uid,
    }
}
