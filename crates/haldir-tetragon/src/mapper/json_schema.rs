use std::fmt;

use serde::de::{self, Error as _, IgnoredAny, MapAccess, Unexpected, Visitor};
use serde::{Deserialize, Deserializer};

use super::eval::{BorrowedForensics, is_enforcing_action_code};
use super::json_types::{BorrowedStr, JsonArgs, JsonKprobeArgument};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JsonProbeKind {
    Kprobe,
    Lsm,
}

impl JsonProbeKind {
    pub(super) const fn default_rule(self) -> &'static str {
        match self {
            Self::Kprobe => "tetragon_kprobe",
            Self::Lsm => "tetragon_lsm",
        }
    }
}

#[derive(Debug)]
pub(super) struct JsonEventEnvelope<'a> {
    pub(super) probe: Option<(JsonProbeKind, JsonProcessKprobe<'a>)>,
    pub(super) node_name: BorrowedStr<'a>,
    pub(super) cluster_name: BorrowedStr<'a>,
}

enum EnvelopeField { ProcessKprobe, ProcessLsm, NodeName, ClusterName, Ignore }

impl<'de> Deserialize<'de> for EnvelopeField {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = EnvelopeField;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("event envelope field identifier") }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "process_kprobe" => EnvelopeField::ProcessKprobe,
                    "process_lsm" => EnvelopeField::ProcessLsm,
                    "node_name" => EnvelopeField::NodeName,
                    "cluster_name" => EnvelopeField::ClusterName,
                    _ => EnvelopeField::Ignore,
                })
            }
        }
        d.deserialize_identifier(V)
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for JsonEventEnvelope<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EnvelopeVisitor<'a>(std::marker::PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for EnvelopeVisitor<'a> {
            type Value = JsonEventEnvelope<'a>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a Tetragon JSON event envelope") }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut probe: Option<(JsonProbeKind, JsonProcessKprobe<'a>)> = None;
                let (mut seen_kprobe, mut seen_lsm) = (false, false);
                let (mut node_name, mut cluster_name) = (None, None);
                while let Some(field) = map.next_key::<EnvelopeField>()? {
                    match field {
                        EnvelopeField::ProcessKprobe => {
                            if seen_kprobe { return Err(A::Error::duplicate_field("process_kprobe")); }
                            seen_kprobe = true;
                            if let Some(kp) = map.next_value::<Option<JsonProcessKprobe<'a>>>()? {
                                probe = Some((JsonProbeKind::Kprobe, kp));
                            }
                        }
                        EnvelopeField::ProcessLsm => {
                            if seen_lsm { return Err(A::Error::duplicate_field("process_lsm")); }
                            seen_lsm = true;
                            let lsm = map.next_value::<Option<JsonProcessKprobe<'a>>>()?;
                            if probe.is_none() { probe = lsm.map(|p| (JsonProbeKind::Lsm, p)); }
                        }
                        EnvelopeField::NodeName => {
                            if node_name.is_some() { return Err(A::Error::duplicate_field("node_name")); }
                            node_name = Some(map.next_value()?);
                        }
                        EnvelopeField::ClusterName => {
                            if cluster_name.is_some() { return Err(A::Error::duplicate_field("cluster_name")); }
                            cluster_name = Some(map.next_value()?);
                        }
                        EnvelopeField::Ignore => { let _ = map.next_value::<IgnoredAny>()?; }
                    }
                }
                Ok(JsonEventEnvelope {
                    probe,
                    node_name: node_name.unwrap_or_default(),
                    cluster_name: cluster_name.unwrap_or_default(),
                })
            }
        }
        deserializer.deserialize_map(EnvelopeVisitor(std::marker::PhantomData))
    }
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
pub(super) struct JsonKprobeAction { enforcing: bool }

impl JsonKprobeAction {
    pub(super) const fn is_enforcing(self) -> bool { self.enforcing }
}

impl<'de> Deserialize<'de> for JsonKprobeAction {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ActionVisitor;
        impl Visitor<'_> for ActionVisitor {
            type Value = JsonKprobeAction;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a kprobe action name or integer code") }
            fn visit_str<E: de::Error>(self, name: &str) -> Result<Self::Value, E> {
                Ok(JsonKprobeAction { enforcing: name == "KPROBE_ACTION_SIGKILL" || name == "KPROBE_ACTION_OVERRIDE" })
            }
            fn visit_i64<E: de::Error>(self, code: i64) -> Result<Self::Value, E> {
                let code = i32::try_from(code).map_err(|_| E::invalid_value(Unexpected::Signed(code), &self))?;
                Ok(JsonKprobeAction { enforcing: is_enforcing_action_code(code) })
            }
            fn visit_u64<E: de::Error>(self, code: u64) -> Result<Self::Value, E> {
                let code = i32::try_from(code).map_err(|_| E::invalid_value(Unexpected::Unsigned(code), &self))?;
                Ok(JsonKprobeAction { enforcing: is_enforcing_action_code(code) })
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

pub(super) fn extract_json_forensics<'s>(process: Option<&'s JsonProcess<'_>>) -> BorrowedForensics<'s> {
    let Some(proc) = process else { return BorrowedForensics::default(); };
    BorrowedForensics { binary: proc.binary.as_str(), pid: proc.pid, uid: proc.uid }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapper::eval::NormalizedArg;

    #[test]
    fn envelope_and_arg_precedence_preserved() {
        let both = r#"{"process_lsm":{"policy_name":"lsm"},"process_kprobe":{"policy_name":"kp"}}"#;
        let env: JsonEventEnvelope<'_> = serde_json::from_str(both).expect("parse both");
        assert_eq!(env.probe.as_ref().map(|(k, p)| (*k, p.policy_name.as_str())), Some((JsonProbeKind::Kprobe, "kp")));

        let kp_null = r#"{"process_kprobe":null,"process_lsm":{"policy_name":"lsm"}}"#;
        let env: JsonEventEnvelope<'_> = serde_json::from_str(kp_null).expect("parse null kp");
        assert_eq!(env.probe.as_ref().map(|(k, p)| (*k, p.policy_name.as_str())), Some((JsonProbeKind::Lsm, "lsm")));

        let arg_all = r#"{"string_arg":"s","sock_arg":{"daddr":"1.2.3.4"},"path_arg":{"path":"/p"},"file_arg":{"path":"/f"}}"#;
        let a: JsonKprobeArgument<'_> = serde_json::from_str(arg_all).expect("all");
        assert!(matches!(a.as_normalized(), Some(NormalizedArg::Path("/f"))));
        let arg_no_file = r#"{"string_arg":"s","sock_arg":{"daddr":"1.2.3.4"},"path_arg":{"path":"/p"},"file_arg":null}"#;
        let a: JsonKprobeArgument<'_> = serde_json::from_str(arg_no_file).expect("no file");
        assert!(matches!(a.as_normalized(), Some(NormalizedArg::Path("/p"))));
        let arg_sock = r#"{"string_arg":"s","sock_arg":{"daddr":"1.2.3.4"}}"#;
        let a: JsonKprobeArgument<'_> = serde_json::from_str(arg_sock).expect("sock");
        assert!(matches!(a.as_normalized(), Some(NormalizedArg::Sock { daddr: "1.2.3.4" })));
        let arg_str = r#"{"string_arg":"s","sock_arg":null}"#;
        let a: JsonKprobeArgument<'_> = serde_json::from_str(arg_str).expect("str");
        assert!(matches!(a.as_normalized(), Some(NormalizedArg::Path("s"))));
        assert!(serde_json::from_str::<JsonKprobeArgument<'_>>(r#"{"file_arg":{"path":"/a"},"file_arg":{"path":"/b"}}"#).is_err());
        assert!(serde_json::from_str::<JsonEventEnvelope<'_>>(r#"{"process_lsm":{},"process_lsm":{}}"#).is_err());
    }
}
