//! What Elasticsearch says about itself, an index and a single document.

use haldir_core::Moment;
use serde_json::{Value, json};

use crate::elastic_data::{Cluster, Index, WINDOW};
use crate::elastic_reply::{Answer, missing_index};
use crate::words::{object, random_id, uuid};

pub(crate) fn root(cluster: &Cluster<'_>) -> String {
    let version = cluster.version;
    let (wire, index) = version.oldest();
    let kind = cluster.company.choose("elastic package", ["deb", "docker", "deb", "rpm"]);
    let text = |value: &str| Value::from(value).to_string();
    format!(
        "{{\"name\":{},\"cluster_name\":{},\"cluster_uuid\":\"{}\",\"version\":{{\"number\":\"{}\",\"build_flavor\":\"default\",\"build_type\":\"{kind}\",\"build_hash\":\"{}\",\"build_date\":\"{}\",\"build_snapshot\":false,\"lucene_version\":\"{}\",\"minimum_wire_compatibility_version\":\"{wire}\",\"minimum_index_compatibility_version\":\"{index}\"}},\"tagline\":\"You Know, for Search\"}}",
        text(cluster.nodes.first().map_or("", |(name, _)| name)), text(&cluster.name), random_id(cluster.company, "elastic cluster"), version.number, version.hash, version.date, version.lucene,
    )
}

/// The types of the fields, as Elasticsearch guesses them.
pub(crate) fn mapping(cluster: &Cluster<'_>, index: &Index) -> String {
    let mut fields: Vec<(&str, Value)> = (0..index.docs.min(8)).flat_map(|number| cluster.document(index, number).1).collect();
    fields.sort_by_key(|(name, _)| *name);
    fields.dedup_by_key(|(name, _)| *name);
    let types: Vec<(&str, Value)> = fields.into_iter().map(|(name, value)| (name, match value {
        Value::Number(_) => json!({"type": "long"}),
        Value::String(text) if text.ends_with('Z') && text.get(10..11) == Some("T") => json!({"type": "date"}),
        _ => json!({"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}),
    })).collect();
    let types: Vec<String> = types.into_iter().map(|(name, kind)| {
        let kind = if kind.get("fields").is_some() { r#"{"type":"text","fields":{"keyword":{"type":"keyword","ignore_above":256}}}"#.to_owned() } else { kind.to_string() };
        format!("\"{name}\":{kind}")
    }).collect();
    format!("{{\"properties\":{{{}}}}}", types.join(","))
}

pub(crate) fn settings(cluster: &Cluster<'_>, index: &Index) -> String {
    format!(
        "{{\"index\":{{\"routing\":{{\"allocation\":{{\"include\":{{\"_tier_preference\":\"data_content\"}}}}}},\"number_of_shards\":\"1\",\"provided_name\":\"{}\",\"max_result_window\":\"{WINDOW}\",\"creation_date\":\"{}\",\"number_of_replicas\":\"{}\",\"uuid\":\"{}\",\"version\":{{\"created\":\"{}\"}}}}}}",
        index.name, index.created * 1_000 + cluster.company.number(&index.uuid, 0, 1_000), index.replicas, index.uuid, cluster.version.index,
    )
}

pub(crate) fn document(cluster: &Cluster<'_>, name: &str, id: &str) -> Result<Answer, Answer> {
    let index = cluster.indices.iter().find(|index| index.name == name)
        .ok_or_else(|| missing_index(name, if cluster.version.is_7() { "index_expression" } else { "index_or_alias" }))?;
    let kind = if cluster.version.is_7() { "\"_type\":\"_doc\"," } else { "" };
    let found = (0..index.docs.min(WINDOW)).map(|number| (number, cluster.document(index, number))).find(|(_, (known, _))| known == id);
    let head = format!("{{\"_index\":\"{name}\",{kind}\"_id\":{}", Value::from(id));
    match found {
        Some((number, (_, fields))) => Ok(Answer::json(format!("{head},\"_version\":1,\"_seq_no\":{number},\"_primary_term\":1,\"found\":true,\"_source\":{}}}", object(&fields)))),
        None => Err(Answer { status: "404 Not Found", ..Answer::json(format!("{head},\"found\":false}}")) }),
    }
}

pub(crate) fn license(cluster: &Cluster<'_>) -> String {
    let company = cluster.company;
    let issued = Moment::at(1_741_000_000 + company.number("elastic license", 0, 30_000_000));
    let units = if cluster.version.is_7() { "" } else { "\"max_resource_units\":null," };
    format!(
        "{{\"license\":{{\"status\":\"active\",\"uid\":\"{}\",\"type\":\"basic\",\"issue_date\":\"{}\",\"issue_date_in_millis\":{},\"max_nodes\":1000,{units}\"issued_to\":{},\"issuer\":\"elasticsearch\",\"start_date_in_millis\":-1}}}}",
        uuid(company, "elastic license"), issued.iso().replace('Z', ".000Z"), issued.secs() * 1_000, Value::from(cluster.name.as_str()),
    )
}
