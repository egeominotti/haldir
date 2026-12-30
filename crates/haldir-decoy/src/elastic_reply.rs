//! Which question gets which answer.

use serde_json::Value;

use crate::elastic_about::{document, license, mapping, root, settings};
use crate::elastic_cat::{cat, human};
use crate::elastic_data::{Cluster, Index};
use crate::elastic_facts::cat_list;
use crate::elastic_http::{Request, decoded};
use crate::elastic_search::search;
use crate::words::{Pattern, object};

const READ_ONLY: &str = "blocked by: [FORBIDDEN/6/cluster read-only (api)];";

pub(crate) struct Answer {
    pub(crate) status: &'static str,
    /// Methods that this address knows.
    pub(crate) allow: Vec<&'static str>,
    pub(crate) is_json: bool,
    /// Versions since 8 send long answers in pieces.
    pub(crate) chunked: bool,
    /// Written for people even if nobody asked for it.
    pub(crate) pretty: bool,
    pub(crate) body: String,
}

impl Answer {
    pub(crate) fn json(body: String) -> Self {
        Self { status: "200 OK", allow: Vec::new(), is_json: true, chunked: false, pretty: false, body }
    }

    pub(crate) fn text(body: String) -> Self {
        Self { is_json: false, ..Self::json(body) }
    }

    /// `more` are further fields of the error, with a comma in front.
    pub(crate) fn error(status: &'static str, kind: &str, reason: &str, more: &str) -> Self {
        let error = format!("\"type\":\"{kind}\",\"reason\":{}{more}", Value::from(reason));
        let number = status.get(..3).unwrap_or("400");
        Self { status, ..Self::json(format!("{{\"error\":{{\"root_cause\":[{{{error}}}],{error}}},\"status\":{number}}}")) }
    }

    pub(crate) fn illegal(reason: &str) -> Self {
        Self::error("400 Bad Request", "illegal_argument_exception", reason, "")
    }

    /// For a request whose first line or whose headers are too long.
    pub(crate) fn too_long(cluster: &Cluster<'_>, is_line: bool) -> Self {
        let kind = if cluster.version.number == "7.17.9" { "too_long_frame_exception" } else if is_line { "too_long_http_line_exception" } else { "too_long_http_header_exception" };
        let reason = if is_line { "An HTTP line is larger than 4096 bytes.".to_owned() } else { format!("HTTP header is larger than {} bytes.", cluster.version.max_headers()) };
        Self::error("400 Bad Request", kind, &reason, "")
    }

    /// What a small cluster says about a question that would take too much memory.
    pub(crate) fn too_hard(cluster: &Cluster<'_>) -> Self {
        let limit = cluster.company.choose("elastic heap", [1_020_054_732u64, 2_040_109_465, 4_080_218_931]);
        let used = limit + (cluster.company.number("elastic too much", 0, 7_919) + cluster.now) % 7_919 * 1_021;
        let reason = format!(
            "[parent] Data too large, data for [<http_request>] would be [{used}/{}], which is larger than the limit of [{limit}/{}], real usage: [{used}/{}], new bytes reserved: [0/0b], usages [eql_sequence=0/0b, fielddata=0/0b, request=0/0b, inflight_requests=0/0b, model_inference=0/0b]",
            human(used), human(limit), human(used)
        );
        Self::error("429 Too Many Requests", "circuit_breaking_exception", &reason, &format!(",\"bytes_wanted\":{used},\"bytes_limit\":{limit},\"durability\":\"PERMANENT\""))
    }
}

/// What stands after the `?`.
pub(crate) struct Params(Vec<(String, String)>);

impl Params {
    fn of(query: &str) -> Self {
        Self(query.split('&').filter(|part| !part.is_empty()).take(24).map(|part| {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            (decoded(name), decoded(value))
        }).collect())
    }

    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(known, _)| known == name).map(|(_, value)| value.as_str())
    }

    /// Named, and not switched off.
    pub(crate) fn has(&self, name: &str) -> bool {
        self.get(name).is_some_and(|value| value != "false")
    }
}

pub(crate) fn missing_index(name: &str, kind: &str) -> Answer {
    let quoted = Value::from(name);
    let more = format!(",\"resource.type\":\"{kind}\",\"resource.id\":{quoted},\"index_uuid\":\"_na_\",\"index\":{quoted}");
    Answer::error("404 Not Found", "index_not_found_exception", &format!("no such index [{name}]"), &more)
}

/// The indices that a list of names and patterns means.
fn chosen<'c>(cluster: &'c Cluster<'_>, wanted: &str) -> Result<Vec<&'c Index>, Answer> {
    if matches!(wanted, "" | "_all" | "*") { return Ok(cluster.indices.iter().collect()); }
    for name in wanted.split(',').take(20) {
        if name.starts_with('_') {
            let more = format!(",\"index_uuid\":\"_na_\",\"index\":{}", Value::from(name));
            return Err(Answer::error("400 Bad Request", "invalid_index_name_exception", &format!("Invalid index name [{name}], must not start with '_'."), &more));
        }
        if !name.contains('*') && !cluster.indices.iter().any(|index| index.name == name) { return Err(missing_index(name, "index_or_alias")); }
    }
    let wanted: Vec<Pattern> = wanted.split(',').take(20).map(Pattern::of).collect();
    Ok(cluster.indices.iter().filter(|index| wanted.iter().any(|name| name.fits(&index.name))).collect())
}

fn wrong_method(cluster: &Cluster<'_>, request: &Request, allowed: &[&'static str]) -> Answer {
    let mut allow = allowed.to_vec();
    // Java shuffles this list anew for each start of the program.
    allow.rotate_left(cluster.company.number("elastic salt", 0, 6) as usize % allowed.len().max(1));
    let text = format!("Incorrect HTTP method for uri [{}] and method [{}], allowed: [{}]", request.target, request.method, allow.join(", "));
    Answer { status: "405 Method Not Allowed", allow, ..Answer::json(object(&[("error", text.into()), ("status", 405.into())])) }
}

fn blocked(names: &[&str]) -> Answer {
    let reason = if names.is_empty() { READ_ONLY.to_owned() } else { names.iter().map(|name| format!("index [{name}] {READ_ONLY}")).collect() };
    Answer::error("403 Forbidden", "cluster_block_exception", &reason, "")
}

pub(crate) fn answer(cluster: &Cluster<'_>, request: &Request) -> (Answer, Params) {
    let (path, query) = request.target.split_once('?').unwrap_or((&request.target, ""));
    let params = Params::of(query);
    let path: Vec<String> = path.split('/').filter(|part| !part.is_empty()).map(decoded).collect();
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    if !request.body.is_empty() && !request.json {
        let text = format!("Content-Type header [{}] is not supported", request.content_type);
        let answer = Answer { status: "406 Not Acceptable", ..Answer::json(object(&[("error", text.into()), ("status", 406.into())])) };
        return (answer, params);
    }
    let answer = match request.method.as_str() {
        "GET" | "HEAD" => read(cluster, request, &path, &params),
        "POST" if path.last().is_some_and(|last| ["_search", "_count", "_refresh", "_msearch", "_sql", "_validate", "scroll"].contains(last)) => read(cluster, request, &path, &params),
        "OPTIONS" => Ok(Answer { allow: wrong_method(cluster, request, &["GET", "DELETE", "HEAD"]).allow, ..Answer::text(String::new()) }),
        _ => write(cluster, request, &path),
    };
    (answer.unwrap_or_else(|answer| answer), params)
}

fn read(cluster: &Cluster<'_>, request: &Request, path: &[&str], params: &Params) -> Result<Answer, Answer> {
    let chunked = !cluster.version.is_7();
    let long = |body: String| Answer { chunked, ..Answer::json(body) };
    let each = |indices: &[&Index], inner: &dyn Fn(&Index) -> String| {
        let parts: Vec<String> = indices.iter().map(|index| format!("{}:{}", Value::from(index.name.as_str()), inner(index))).collect();
        format!("{{{}}}", parts.join(","))
    };
    Ok(match path {
        [] if request.method == "GET" || request.method == "HEAD" => Answer { pretty: true, ..Answer::json(root(cluster)) },
        ["_cat"] => Answer::text(cat_list(cluster.version)),
        ["_cat", name, rest @ ..] if rest.len() < 2 => {
            let indices = chosen(cluster, rest.first().copied().unwrap_or_default())?;
            if let Some(answer) = cat(cluster, name, &indices, params) { return Ok(answer); }
            if ["allocation", "tasks", "segments", "recovery", "thread_pool", "fielddata", "nodeattrs", "templates", "component_templates", "transforms", "snapshots"].contains(name) {
                return Err(Answer::too_hard(cluster));
            }
            return Err(wrong_method(cluster, request, &["POST"]));
        }
        ["_cluster", "health", rest @ ..] => Answer::json(cluster.shards(&chosen(cluster, rest.first().copied().unwrap_or_default())?).health(cluster)),
        ["_cluster", "settings"] => Answer::json(r#"{"persistent":{"cluster":{"blocks":{"read_only":"true"}}},"transient":{}}"#.to_owned()),
        ["_cluster" | "_nodes" | "_stats" | "_xpack" | "_template" | "_index_template" | "_component_template" | "_tasks" | "_ingest" | "_ilm" | "_validate" | "_segments", ..] => {
            return Err(Answer::too_hard(cluster));
        }
        ["_snapshot"] => Answer::json("{}".to_owned()),
        ["_search", "scroll"] => {
            const REASON: &str = "No search context found for id [";
            let number = cluster.company.number("elastic scroll", 0, 9_973) + cluster.now % 9_973;
            return Err(Answer::error("404 Not Found", "search_context_missing_exception", &format!("{REASON}{number}]"), ""));
        }
        ["_msearch"] if !request.body.ends_with('\n') => return Err(Answer::illegal("The msearch request must be terminated by a newline [\n]")),
        ["_sql" | "_msearch", ..] if request.body.is_empty() => return Err(Answer::error("400 Bad Request", "parse_exception", "request body or source parameter is required", "")),
        ["_sql" | "_msearch", ..] => return Err(Answer::too_hard(cluster)),
        ["_search"] => search(cluster, &chosen(cluster, "")?, request, params)?,
        [names, "_search"] => search(cluster, &chosen(cluster, names)?, request, params)?,
        ["_count"] | [_, "_count"] => {
            let indices = chosen(cluster, if path.len() == 2 { path[0] } else { "" })?;
            let docs: u64 = indices.iter().map(|index| index.docs).sum();
            Answer::json(format!("{{\"count\":{docs},\"_shards\":{}}}", shards_of(indices.len(), true)))
        }
        ["_refresh"] | [_, "_refresh"] => {
            let count = chosen(cluster, if path.len() == 2 { path[0] } else { "" })?.len();
            Answer::json(format!("{{\"_shards\":{}}}", shards_of(count, false)))
        }
        ["_mapping" | "_mappings"] | [_, "_mapping" | "_mappings"] => long(each(&chosen(cluster, if path.len() == 2 { path[0] } else { "" })?, &|index| format!("{{\"mappings\":{}}}", mapping(cluster, index)))),
        ["_settings"] | [_, "_settings"] => long(each(&chosen(cluster, if path.len() == 2 { path[0] } else { "" })?, &|index| format!("{{\"settings\":{}}}", settings(cluster, index)))),
        ["_alias" | "_aliases"] | [_, "_alias" | "_aliases"] => Answer::json(each(&chosen(cluster, if path.len() == 2 { path[0] } else { "" })?, &|_| "{\"aliases\":{}}".to_owned())),
        ["_license"] => Answer { pretty: true, ..Answer::json(license(cluster)) },
        [names] => long(each(&chosen(cluster, names)?, &|index| format!("{{\"aliases\":{{}},\"mappings\":{},\"settings\":{}}}", mapping(cluster, index), settings(cluster, index)))),
        [name, "_doc", id] => return document(cluster, name, id),
        [names, "_stats" | "_segments" | "_recovery", ..] if chosen(cluster, names).is_ok() => return Err(Answer::too_hard(cluster)),
        [_, _] => return Err(wrong_method(cluster, request, &["POST"])),
        _ => return Err(no_handler(request)),
    })
}

fn no_handler(request: &Request) -> Answer {
    let path = request.target.split('?').next().unwrap_or_default();
    let text = format!("no handler found for uri [{path}] and method [{}]", request.method);
    Answer { status: "400 Bad Request", ..Answer::json(object(&[("error", text.into())])) }
}

/// A cluster that takes no writes answers each of them at once, and nothing has to be kept for the visitor.
fn write(cluster: &Cluster<'_>, request: &Request, path: &[&str]) -> Result<Answer, Answer> {
    let method = request.method.as_str();
    Err(match (method, path) {
        ("DELETE", []) => Answer::error("400 Bad Request", "action_request_validation_exception", "Validation Failed: 1: index / indices is missing;", ""),
        (_, []) => wrong_method(cluster, request, &["GET", "DELETE", "HEAD"]),
        (_, ["_search"] | [_, "_search"]) => wrong_method(cluster, request, &["GET", "POST"]),
        ("DELETE", [names]) | ("POST", [names, "_close" | "_open"]) if !names.starts_with('_') || *names == "_all" => {
            let indices = chosen(cluster, names)?;
            if !cluster.version.is_7() && (names.contains('*') || *names == "_all") {
                return Err(Answer::illegal("Wildcard expressions or all indices are not allowed"));
            }
            blocked(&indices.iter().map(|index| index.name.as_str()).collect::<Vec<_>>())
        }
        ("PUT", [name]) if !name.starts_with('_') => blocked(&[name]),
        ("PUT" | "POST" | "DELETE", [_] | [_, _] | [_, _, _]) => blocked(&[]),
        (_, [_]) => wrong_method(cluster, request, &["GET", "PUT", "DELETE", "HEAD"]),
        _ => no_handler(request),
    })
}

pub(crate) fn shards_of(count: usize, skipped: bool) -> String {
    let skipped = if skipped { "\"skipped\":0," } else { "" };
    format!("{{\"total\":{count},\"successful\":{count},{skipped}\"failed\":0}}")
}

pub(crate) struct Shards {
    pub(crate) primaries: u64,
    pub(crate) active: u64,
    pub(crate) unassigned: u64,
    pub(crate) status: &'static str,
}

impl Shards {
    pub(crate) fn percent(&self) -> f64 {
        self.active as f64 * 100.0 / (self.active + self.unassigned).max(1) as f64
    }

    fn health(&self, cluster: &Cluster<'_>) -> String {
        let nodes = cluster.nodes.len();
        let primaries = if cluster.version.counts_primaries { "\"unassigned_primary_shards\":0," } else { "" };
        format!(
            "{{\"cluster_name\":{},\"status\":\"{}\",\"timed_out\":false,\"number_of_nodes\":{nodes},\"number_of_data_nodes\":{nodes},\"active_primary_shards\":{},\"active_shards\":{},\"relocating_shards\":0,\"initializing_shards\":0,\"unassigned_shards\":{},{primaries}\"delayed_unassigned_shards\":0,\"number_of_pending_tasks\":0,\"number_of_in_flight_fetch\":0,\"task_max_waiting_in_queue_millis\":0,\"active_shards_percent_as_number\":{}}}",
            Value::from(cluster.name.as_str()), self.status, self.primaries, self.active, self.unassigned, Value::from(self.percent()),
        )
    }
}

impl Cluster<'_> {
    pub(crate) fn shards(&self, indices: &[&Index]) -> Shards {
        let (mut active, mut unassigned) = (0, 0);
        for index in indices {
            active += 1;
            if self.health(index) == "green" { active += index.replicas } else { unassigned += index.replicas }
        }
        Shards { primaries: indices.len() as u64, active, unassigned, status: if unassigned > 0 { "yellow" } else { "green" } }
    }
}
