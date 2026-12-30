//! The tables under `/_cat`, for people and as JSON.

use haldir_core::Moment;

use crate::elastic_data::{Cluster, Index};
use crate::elastic_reply::{Answer, Params};
use crate::words::{object, random_id};

struct Table {
    /// Names, and whether the column leans to the right.
    columns: Vec<(&'static str, bool)>,
    rows: Vec<Vec<String>>,
}

/// As Elasticsearch writes sizes for people: one digit after the point, unless it is a zero.
pub(crate) fn human(bytes: u64) -> String {
    for (unit, size) in [("tb", 1u64 << 40), ("gb", 1 << 30), ("mb", 1 << 20), ("kb", 1 << 10)] {
        if bytes >= size {
            let text = format!("{:.1}", (bytes as f64 / size as f64 * 10.0).floor() / 10.0);
            return format!("{}{unit}", text.trim_end_matches(".0"));
        }
    }
    format!("{bytes}b")
}

const LEFT: bool = false;
const RIGHT: bool = true;

/// `None` for a table that does not exist.
pub(crate) fn cat(cluster: &Cluster<'_>, name: &str, chosen: &[&Index], params: &Params) -> Option<Answer> {
    let table = match name {
        "indices" => indices(cluster, chosen),
        "health" => health(cluster),
        "nodes" => nodes(cluster),
        "shards" => shards(cluster, chosen),
        "count" => count(cluster, chosen),
        "master" => {
            let (node, address) = cluster.nodes.first()?;
            Table { columns: vec![("id", LEFT), ("host", LEFT), ("ip", LEFT), ("node", LEFT)], rows: vec![vec![random_id(cluster.company, node), address.clone(), address.clone(), node.clone()]] }
        }
        "aliases" => Table { columns: vec![("alias", LEFT), ("index", LEFT), ("filter", LEFT), ("routing.index", LEFT), ("routing.search", LEFT), ("is_write_index", LEFT)], rows: Vec::new() },
        "plugins" => Table { columns: vec![("name", LEFT), ("component", LEFT), ("version", LEFT)], rows: Vec::new() },
        "pending_tasks" => Table { columns: vec![("insertOrder", RIGHT), ("timeInQueue", RIGHT), ("priority", LEFT), ("source", LEFT)], rows: Vec::new() },
        "repositories" => Table { columns: vec![("id", LEFT), ("type", LEFT)], rows: Vec::new() },
        _ => return None,
    };
    let chunked = !cluster.version.is_7();
    Some(table.chosen(params).answer(params, chunked))
}

impl Table {
    /// Only the columns of `h`, sorted by those of `s`.
    fn chosen(mut self, params: &Params) -> Self {
        let place = |columns: &[(&str, bool)], wanted: &str| columns.iter().position(|(name, _)| *name == wanted);
        for sort in params.get("s").unwrap_or_default().split(',').rev() {
            let (name, down) = match sort.split_once(':') {
                Some((name, order)) => (name, order == "desc"),
                None => (sort, false),
            };
            let Some(at) = place(&self.columns, name) else { continue };
            self.rows.sort_by(|a, b| {
                let (a, b) = (a.get(at), b.get(at));
                let number = |cell: Option<&String>| cell.and_then(|cell| cell.parse::<f64>().ok());
                let order = match (number(a), number(b)) {
                    (Some(a), Some(b)) => a.total_cmp(&b),
                    _ => a.cmp(&b),
                };
                if down { order.reverse() } else { order }
            });
        }
        let Some(wanted) = params.get("h").filter(|wanted| !wanted.is_empty()) else { return self };
        let places: Vec<usize> = wanted.split(',').take(20).filter_map(|name| place(&self.columns, name)).collect();
        let pick = |row: &Vec<String>| places.iter().filter_map(|at| row.get(*at).cloned()).collect();
        Self { rows: self.rows.iter().map(pick).collect(), columns: places.iter().filter_map(|at| self.columns.get(*at).copied()).collect() }
    }

    fn answer(self, params: &Params, chunked: bool) -> Answer {
        if params.get("format") == Some("json") {
            let rows: Vec<String> = self.rows.into_iter().map(|row| {
                let fields: Vec<_> = self.columns.iter().zip(row).map(|((name, _), cell)| (*name, if cell.is_empty() { serde_json::Value::Null } else { cell.into() })).collect();
                object(&fields)
            }).collect();
            return Answer { chunked, ..Answer::json(format!("[{}]", rows.join(","))) };
        }
        let titles = params.has("v").then(|| self.columns.iter().map(|(name, _)| (*name).to_owned()).collect::<Vec<_>>());
        let rows: Vec<Vec<String>> = titles.into_iter().chain(self.rows).collect();
        let widths: Vec<usize> = (0..self.columns.len()).map(|at| rows.iter().filter_map(|row| row.get(at)).map(String::len).max().unwrap_or(0)).collect();
        let mut text = String::new();
        for row in &rows {
            for (at, ((cell, width), (_, right))) in row.iter().zip(&widths).zip(&self.columns).enumerate() {
                if at > 0 { text.push(' '); }
                match (right, at + 1 == self.columns.len()) {
                    (true, _) => text.push_str(&format!("{cell:>width$}")),
                    (false, true) => text.push_str(cell),
                    (false, false) => text.push_str(&format!("{cell:<width$}")),
                }
            }
            text.push('\n');
        }
        Answer { chunked, ..Answer::text(text) }
    }
}

fn indices(cluster: &Cluster<'_>, chosen: &[&Index]) -> Table {
    let mut columns = vec![
        ("health", LEFT), ("status", LEFT), ("index", LEFT), ("uuid", LEFT), ("pri", RIGHT), ("rep", RIGHT), ("docs.count", RIGHT),
        ("docs.deleted", RIGHT), ("store.size", RIGHT), ("pri.store.size", RIGHT),
    ];
    let has_dataset = !cluster.version.is_7();
    if has_dataset { columns.push(("dataset.size", RIGHT)); }
    let rows = chosen.iter().map(|index| {
        let copies = if cluster.health(index) == "green" { index.replicas + 1 } else { 1 };
        let mut row = vec![
            cluster.health(index).to_owned(), "open".to_owned(), index.name.clone(), index.uuid.clone(), "1".to_owned(), index.replicas.to_string(),
            index.docs.to_string(), index.deleted.to_string(), human(index.bytes * copies), human(index.bytes),
        ];
        if has_dataset { row.push(human(index.bytes)); }
        row
    }).collect();
    Table { columns, rows }
}

fn health(cluster: &Cluster<'_>) -> Table {
    let shards = cluster.shards(&cluster.indices.iter().collect::<Vec<_>>());
    let now = Moment::at(cluster.now);
    let mut fields = vec![
        ("epoch", LEFT, cluster.now.to_string()), ("timestamp", LEFT, now.time()), ("cluster", LEFT, cluster.name.clone()),
        ("status", LEFT, shards.status.to_owned()), ("node.total", RIGHT, cluster.nodes.len().to_string()), ("node.data", RIGHT, cluster.nodes.len().to_string()),
        ("shards", RIGHT, shards.active.to_string()), ("pri", RIGHT, shards.primaries.to_string()), ("relo", RIGHT, "0".to_owned()), ("init", RIGHT, "0".to_owned()),
        ("unassign", RIGHT, shards.unassigned.to_string()),
    ];
    if cluster.version.counts_primaries { fields.push(("unassign.pri", RIGHT, "0".to_owned())); }
    fields.extend([
        ("pending_tasks", RIGHT, "0".to_owned()), ("max_task_wait_time", RIGHT, "-".to_owned()),
        ("active_shards_percent", RIGHT, format!("{:.1}%", shards.percent())),
    ]);
    Table { columns: fields.iter().map(|(name, right, _)| (*name, *right)).collect(), rows: vec![fields.into_iter().map(|(_, _, cell)| cell).collect()] }
}

fn nodes(cluster: &Cluster<'_>) -> Table {
    let columns = vec![
        ("ip", LEFT), ("heap.percent", RIGHT), ("ram.percent", RIGHT), ("cpu", RIGHT), ("load_1m", RIGHT), ("load_5m", RIGHT), ("load_15m", RIGHT),
        ("node.role", LEFT), ("master", LEFT), ("name", LEFT),
    ];
    let minute = cluster.now / 60;
    let rows = cluster.nodes.iter().enumerate().map(|(at, (name, address))| {
        let number = |what: &str, low: u64, high: u64| cluster.company.number(&format!("{name} {what} {minute}"), low, high);
        let load = |what: &str| format!("0.{:02}", number(what, 4, 99));
        vec![
            address.clone(), number("heap", 22, 71).to_string(), number("ram", 88, 100).to_string(), number("cpu", 0, 14).to_string(), load("1m"), load("5m"), load("15m"),
            cluster.version.roles().to_owned(), if at == 0 { "*" } else { "-" }.to_owned(), name.clone(),
        ]
    }).collect();
    Table { columns, rows }
}

fn shards(cluster: &Cluster<'_>, chosen: &[&Index]) -> Table {
    let mut columns = vec![("index", LEFT), ("shard", LEFT), ("prirep", LEFT), ("state", LEFT), ("docs", RIGHT), ("store", RIGHT)];
    let has_dataset = !cluster.version.is_7();
    if has_dataset { columns.push(("dataset", RIGHT)); }
    columns.extend([("ip", LEFT), ("node", LEFT)]);
    let mut rows = Vec::new();
    for (at, index) in chosen.iter().enumerate() {
        for copy in 0..=index.replicas as usize {
            let is_there = copy == 0 || cluster.health(index) == "green";
            let place = cluster.nodes.get((at + copy) % cluster.nodes.len().max(1)).filter(|_| is_there);
            let when = |text: String| if is_there { text } else { String::new() };
            let mut row = vec![index.name.clone(), "0".to_owned(), if copy == 0 { "p" } else { "r" }.to_owned(), if is_there { "STARTED" } else { "UNASSIGNED" }.to_owned(),
                when(index.docs.to_string()), when(human(index.bytes))];
            if has_dataset { row.push(when(human(index.bytes))); }
            row.extend([place.map(|(_, address)| address.clone()).unwrap_or_default(), place.map(|(name, _)| name.clone()).unwrap_or_default()]);
            rows.push(row);
        }
    }
    Table { columns, rows }
}

fn count(cluster: &Cluster<'_>, chosen: &[&Index]) -> Table {
    let docs: u64 = chosen.iter().map(|index| index.docs).sum();
    Table {
        columns: vec![("epoch", LEFT), ("timestamp", LEFT), ("count", LEFT)],
        rows: vec![vec![cluster.now.to_string(), Moment::at(cluster.now).time(), docs.to_string()]],
    }
}
