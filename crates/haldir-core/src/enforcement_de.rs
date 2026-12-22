use std::fmt;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::de::value::MapDeserializer;
use serde::de::{self, Error as _, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::actor::ActorKey;
use crate::canary::CanaryId;
use crate::enforcement::EnforcementAction;

const VARIANTS: &[&str] = &[
    "drop_ip", "drop_cidr", "tarpit_ip", "tarpit_cidr",
    "revoke_credential", "isolate_workload", "audit_only",
];

#[derive(Clone, Copy)]
enum VariantTag { DropIp, DropCidr, TarpitIp, TarpitCidr, RevokeCredential, IsolateWorkload, AuditOnly }

impl<'de> Deserialize<'de> for VariantTag {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct TagVisitor;
        impl Visitor<'_> for TagVisitor {
            type Value = VariantTag;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("an enforcement action type") }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v {
                    "drop_ip" => Ok(VariantTag::DropIp), "drop_cidr" => Ok(VariantTag::DropCidr),
                    "tarpit_ip" => Ok(VariantTag::TarpitIp), "tarpit_cidr" => Ok(VariantTag::TarpitCidr),
                    "revoke_credential" => Ok(VariantTag::RevokeCredential),
                    "isolate_workload" => Ok(VariantTag::IsolateWorkload),
                    "audit_only" => Ok(VariantTag::AuditOnly),
                    _ => Err(E::unknown_variant(v, VARIANTS)),
                }
            }
        }
        d.deserialize_str(TagVisitor)
    }
}

enum FirstKey { Type, Other(String) }

impl<'de> Deserialize<'de> for FirstKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = FirstKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("field identifier") }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(if v == "type" { FirstKey::Type } else { FirstKey::Other(v.to_owned()) })
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(if v == "type" { FirstKey::Type } else { FirstKey::Other(v) })
            }
        }
        d.deserialize_str(V)
    }
}

enum Field {
    Type, Ip, Cidr, TtlSecs, Actor, CanaryId, TokenHash, Cluster, Namespace, Pod, PodIp, Reason, Ignore,
}

impl<'de> Deserialize<'de> for Field {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Field;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("field identifier") }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "type" => Field::Type, "ip" => Field::Ip, "cidr" => Field::Cidr,
                    "ttl_secs" => Field::TtlSecs, "actor" => Field::Actor,
                    "canary_id" => Field::CanaryId, "token_hash" => Field::TokenHash,
                    "cluster" => Field::Cluster, "namespace" => Field::Namespace,
                    "pod" => Field::Pod, "pod_ip" => Field::PodIp, "reason" => Field::Reason,
                    _ => Field::Ignore,
                })
            }
        }
        d.deserialize_identifier(V)
    }
}

fn set_once<T, E: de::Error>(slot: &mut Option<T>, val: T, name: &'static str) -> Result<(), E> {
    if slot.is_some() { return Err(E::duplicate_field(name)); }
    *slot = Some(val);
    Ok(())
}

fn req<T, E: de::Error>(slot: Option<T>, name: &'static str) -> Result<T, E> {
    slot.ok_or_else(|| E::missing_field(name))
}

fn deserialize_variant<'de, A: MapAccess<'de>>(tag: VariantTag, mut map: A) -> Result<EnforcementAction, A::Error> {
    let (mut ip, mut cidr, mut ttl): (Option<IpAddr>, Option<IpNet>, Option<u64>) = (None, None, None);
    let (mut actor, mut cid, mut th): (Option<ActorKey>, Option<CanaryId>, Option<[u8; 32]>) = (None, None, None);
    let (mut cluster, mut ns, mut pod): (Option<String>, Option<String>, Option<String>) = (None, None, None);
    let (mut pod_ip, mut reason): (Option<Option<IpAddr>>, Option<String>) = (None, None);
    while let Some(field) = map.next_key::<Field>()? {
        match (tag, field) {
            (_, Field::Type) => return Err(A::Error::duplicate_field("type")),
            (VariantTag::DropIp, Field::Ip) => set_once(&mut ip, map.next_value()?, "ip")?,
            (VariantTag::DropCidr | VariantTag::TarpitCidr, Field::Cidr) => set_once(&mut cidr, map.next_value()?, "cidr")?,
            (VariantTag::DropIp | VariantTag::DropCidr | VariantTag::TarpitIp | VariantTag::TarpitCidr, Field::TtlSecs) => {
                set_once(&mut ttl, map.next_value()?, "ttl_secs")?;
            }
            (VariantTag::TarpitIp, Field::Actor) => set_once(&mut actor, map.next_value()?, "actor")?,
            (VariantTag::RevokeCredential, Field::CanaryId) => set_once(&mut cid, map.next_value()?, "canary_id")?,
            (VariantTag::RevokeCredential, Field::TokenHash) => set_once(&mut th, map.next_value()?, "token_hash")?,
            (VariantTag::IsolateWorkload, Field::Cluster) => set_once(&mut cluster, map.next_value()?, "cluster")?,
            (VariantTag::IsolateWorkload, Field::Namespace) => set_once(&mut ns, map.next_value()?, "namespace")?,
            (VariantTag::IsolateWorkload, Field::Pod) => set_once(&mut pod, map.next_value()?, "pod")?,
            (VariantTag::IsolateWorkload, Field::PodIp) => set_once(&mut pod_ip, map.next_value()?, "pod_ip")?,
            (VariantTag::AuditOnly, Field::Reason) => set_once(&mut reason, map.next_value()?, "reason")?,
            _ => { let _ = map.next_value::<IgnoredAny>()?; }
        }
    }
    Ok(match tag {
        VariantTag::DropIp => EnforcementAction::DropIp { ip: req(ip, "ip")?, ttl_secs: req(ttl, "ttl_secs")? },
        VariantTag::DropCidr => EnforcementAction::DropCidr { cidr: req(cidr, "cidr")?, ttl_secs: req(ttl, "ttl_secs")? },
        VariantTag::TarpitIp => EnforcementAction::TarpitIp { actor: req(actor, "actor")?, ttl_secs: req(ttl, "ttl_secs")? },
        VariantTag::TarpitCidr => EnforcementAction::TarpitCidr { cidr: req(cidr, "cidr")?, ttl_secs: req(ttl, "ttl_secs")? },
        VariantTag::RevokeCredential => EnforcementAction::RevokeCredential { canary_id: req(cid, "canary_id")?, token_hash: req(th, "token_hash")? },
        VariantTag::IsolateWorkload => EnforcementAction::IsolateWorkload {
            cluster: req(cluster, "cluster")?, namespace: req(ns, "namespace")?,
            pod: req(pod, "pod")?, pod_ip: pod_ip.flatten(),
        },
        VariantTag::AuditOnly => EnforcementAction::AuditOnly { reason: req(reason, "reason")? },
    })
}

impl<'de> Deserialize<'de> for EnforcementAction {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ActionVisitor;
        impl<'de> Visitor<'de> for ActionVisitor {
            type Value = EnforcementAction;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("an enforcement action object") }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                match map.next_key::<FirstKey>()? {
                    None => Err(A::Error::missing_field("type")),
                    Some(FirstKey::Type) => deserialize_variant(map.next_value::<VariantTag>()?, map),
                    Some(FirstKey::Other(first_key)) => {
                        let mut tag: Option<VariantTag> = None;
                        let mut entries = vec![(first_key, map.next_value::<Value>()?)];
                        while let Some(key) = map.next_key::<String>()? {
                            if key == "type" {
                                set_once(&mut tag, map.next_value::<VariantTag>()?, "type")?;
                            } else {
                                entries.push((key, map.next_value::<Value>()?));
                            }
                        }
                        let tag = req(tag, "type")?;
                        let fallback = MapDeserializer::<_, serde_json::Error>::new(entries.into_iter());
                        deserialize_variant(tag, fallback).map_err(A::Error::custom)
                    }
                }
            }
        }
        deserializer.deserialize_map(ActionVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn roundtrip_all_variants_and_edge_cases() {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let cidr: IpNet = "203.0.113.0/24".parse().expect("cidr");
        let actions = [
            EnforcementAction::DropIp { ip, ttl_secs: 60 },
            EnforcementAction::DropCidr { cidr, ttl_secs: 120 },
            EnforcementAction::TarpitIp { actor: ActorKey::Session { ip, fingerprint: [7; 16] }, ttl_secs: 90 },
            EnforcementAction::TarpitCidr { cidr, ttl_secs: 300 },
            EnforcementAction::RevokeCredential { canary_id: CanaryId([1; 8]), token_hash: [9; 32] },
            EnforcementAction::IsolateWorkload { cluster: "c".into(), namespace: "ns".into(), pod: "p".into(), pod_ip: Some(ip) },
            EnforcementAction::IsolateWorkload { cluster: "c".into(), namespace: "ns".into(), pod: "p".into(), pod_ip: None },
            EnforcementAction::AuditOnly { reason: "shadow".into() },
        ];
        for action in actions {
            let json = serde_json::to_string(&action).expect("ser");
            assert_eq!(serde_json::from_str::<EnforcementAction>(&json).expect("de"), action);
        }
        let reordered = r#"{"ttl_secs":45,"extra":1,"ip":"198.51.100.42","type":"drop_ip"}"#;
        assert_eq!(serde_json::from_str::<EnforcementAction>(reordered).expect("de"), EnforcementAction::DropIp { ip, ttl_secs: 45 });
        let null_pod_ip = r#"{"type":"isolate_workload","cluster":"c","namespace":"n","pod":"p","pod_ip":null}"#;
        assert_eq!(
            serde_json::from_str::<EnforcementAction>(null_pod_ip).expect("de"),
            EnforcementAction::IsolateWorkload { cluster: "c".into(), namespace: "n".into(), pod: "p".into(), pod_ip: None }
        );
        for bad in [
            r#"{}"#, r#"{"ip":"198.51.100.42"}"#, r#"{"type":"bogus"}"#,
            r#"{"type":"drop_ip","ip":"198.51.100.42"}"#,
            r#"{"type":"drop_ip","type":"drop_ip","ip":"198.51.100.42","ttl_secs":1}"#,
            r#"{"type":"drop_ip","ip":"198.51.100.42","ip":"198.51.100.43","ttl_secs":1}"#,
            r#"{"ip":"198.51.100.42","ip":"198.51.100.43","type":"drop_ip","ttl_secs":1}"#,
            r#"{"ip":"198.51.100.42","type":"drop_ip","type":"audit_only","ttl_secs":1}"#,
        ] {
            assert!(serde_json::from_str::<EnforcementAction>(bad).is_err(), "expected err for {bad}");
        }
    }
}
