//! `_search`: what is asked for, and the documents that fit.

use serde_json::Value;

use crate::elastic_data::{Cluster, Document, Index, WINDOW};
use crate::elastic_http::Request;
use crate::elastic_reply::{Answer, Params, shards_of};
use crate::words::{object, random};

/// A word in small letters that a document must hold, in one field or anywhere.
type Word = (Option<String>, String);

/// Each of them is looked for in every document.
const MAX_WORDS: usize = 64;

struct Wanted {
    size: u64,
    from: u64,
    /// Each of these groups needs one word that fits.
    words: Vec<Vec<Word>>,
    sort: Option<(String, bool)>,
}

pub(crate) fn search(cluster: &Cluster<'_>, indices: &[&Index], request: &Request, params: &Params) -> Result<Answer, Answer> {
    let wanted = wanted(cluster, request, params)?;
    if wanted.from + wanted.size > WINDOW { return Err(too_large(cluster, indices, wanted.from + wanted.size)); }

    // Without a question all fit, and there is no need to look at them.
    let last_first = wanted.sort.as_ref().is_some_and(|(_, down)| *down);
    let candidates = indices.iter().flat_map(|index| {
        (0..index.docs.min(WINDOW)).map(move |at| (*index, if last_first { index.docs - 1 - at } else { at }))
    });
    let read = |(index, number): (_, _)| (index, cluster.document(index, number));
    let (total, mut hits): (u64, Vec<(&Index, Document)>) = if wanted.words.is_empty() && wanted.sort.is_none() {
        (indices.iter().map(|index| index.docs).sum(), candidates.skip(wanted.from as usize).take(wanted.size as usize).map(read).collect())
    } else {
        let mut found: Vec<_> = candidates.map(read).filter(|(_, (_, fields))| {
            let texts = texts(fields);
            wanted.words.iter().all(|group| group.iter().any(|word| holds(&texts, word)))
        }).collect();
        let total = if wanted.words.is_empty() { indices.iter().map(|index| index.docs).sum() } else { found.len() as u64 };
        if let Some((field, down)) = &wanted.sort {
            found.sort_by(|(_, (_, a)), (_, (_, b))| {
                let order = compare(value(a, field), value(b, field));
                if *down { order.reverse() } else { order }
            });
        }
        (total, found.into_iter().skip(wanted.from as usize).take(wanted.size as usize).collect())
    };
    if wanted.size == 0 { hits.clear(); }

    let score = if wanted.words.is_empty() { "1.0".to_owned() } else { format!("{}.{}", 1 + total % 6, 1_000_000 + total * 7_919 % 8_999_999) };
    let kind = if cluster.version.is_7() { "\"_type\":\"_doc\"," } else { "" };
    let shown = if wanted.sort.is_some() { "null" } else { score.as_str() };
    let found: Vec<String> = hits.iter().map(|(index, (id, fields))| {
        let sort = wanted.sort.as_ref().map(|(field, _)| format!(",\"sort\":[{}]", value(fields, field).unwrap_or(&Value::Null))).unwrap_or_default();
        format!("{{\"_index\":\"{}\",{kind}\"_id\":\"{id}\",\"_score\":{shown},\"_source\":{}{sort}}}", index.name, object(fields))
    }).collect();
    let (count, relation) = if total > 10_000 { (10_000, "gte") } else { (total, "eq") };
    let scroll = if params.has("scroll") {
        // The beginning of real ones says `include_context_uuid` and `queryThenFetch`.
        format!("\"_scroll_id\":\"FGluY2x1ZGVfY29udGV4dF91dWlkDnF1ZXJ5VGhlbkZldGNo{}\",", random(cluster.company, &format!("scroll {}", cluster.now), 72, crate::words::BASE64_URL))
    } else {
        String::new()
    };
    let max = if hits.is_empty() || wanted.sort.is_some() { "null" } else { score.as_str() };
    let took = 1 + (cluster.now * 31 + total) % 23;
    Ok(Answer { chunked: !cluster.version.is_7(), ..Answer::json(format!(
        "{{{scroll}\"took\":{took},\"timed_out\":false,\"_shards\":{},\"hits\":{{\"total\":{{\"value\":{count},\"relation\":\"{relation}\"}},\"max_score\":{max},\"hits\":[{}]}}}}",
        shards_of(indices.len(), true), found.join(",")
    )) })
}

fn value<'f>(fields: &'f [(&'static str, Value)], name: &str) -> Option<&'f Value> {
    let name = name.trim_end_matches(".keyword");
    fields.iter().find(|(known, _)| *known == name).map(|(_, value)| value)
}

fn compare(a: Option<&Value>, b: Option<&Value>) -> std::cmp::Ordering {
    match (a.and_then(Value::as_f64), b.and_then(Value::as_f64)) {
        (Some(a), Some(b)) => a.total_cmp(&b),
        _ => a.and_then(Value::as_str).cmp(&b.and_then(Value::as_str)),
    }
}

/// The fields of a document in small letters. Only texts are searched for a part of them.
fn texts(fields: &[(&'static str, Value)]) -> Vec<(&'static str, bool, String)> {
    fields.iter().map(|(name, value)| match value {
        Value::String(text) => (*name, true, text.to_lowercase()),
        other => (*name, false, other.to_string()),
    }).collect()
}

fn holds(texts: &[(&'static str, bool, String)], (field, word): &Word) -> bool {
    texts.iter().filter(|(name, ..)| field.as_deref().is_none_or(|field| field == *name)).any(|(_, is_text, text)| if *is_text { text.contains(word) } else { text == word })
}

fn word(field: Option<&str>, word: &str) -> Word {
    (field.map(|field| field.trim_end_matches(".keyword").to_owned()), word.trim_matches('*').to_lowercase())
}

fn wanted(cluster: &Cluster<'_>, request: &Request, params: &Params) -> Result<Wanted, Answer> {
    let mut wanted = Wanted { size: 10, from: 0, words: Vec::new(), sort: None };
    let number = |name: &str| match params.get(name) {
        None => Ok(None),
        Some(text) => match text.parse::<i32>() {
            Ok(number) => u64::try_from(number).map(Some).map_err(|_| negative(name, i64::from(number))),
            Err(_) => {
                let more = format!(",\"caused_by\":{{\"type\":\"number_format_exception\",\"reason\":{}}}", Value::from(format!("For input string: \"{text}\"")));
                let reason = format!("Failed to parse int parameter [{name}] with value [{text}]");
                let mut answer = Answer::illegal(&reason);
                // The cause stands only in the outer error.
                answer.body = answer.body.replacen("},\"status\"", &format!("{more}}},\"status\""), 1);
                Err(answer)
            }
        },
    };
    if request.is_cut { return Err(Answer::too_hard(cluster)); }
    if !request.body.trim().is_empty() {
        let body: Value = serde_json::from_str(&request.body).map_err(|err| no_json(cluster, &request.body, err.column()))?;
        for (name, place) in [("size", &mut wanted.size), ("from", &mut wanted.from)] {
            let Some(number) = body.get(name).and_then(Value::as_i64) else { continue };
            *place = u64::try_from(number).map_err(|_| negative(name, number))?;
        }
        if ["aggs", "aggregations", "script_fields", "suggest", "knn", "collapse"].iter().any(|name| body.get(name).is_some()) {
            return Err(Answer::too_hard(cluster));
        }
        if let Some(query) = body.get("query") { read_query(query, 0, &mut wanted.words).ok_or_else(|| Answer::too_hard(cluster))?; }
        let sort = body.get("sort").map(|sort| sort.get(0).unwrap_or(sort));
        wanted.sort = sort.and_then(|sort| match sort {
            Value::String(field) => Some((field.clone(), false)),
            Value::Object(fields) => fields.iter().next().map(|(field, order)| (field.clone(), order.get("order").unwrap_or(order) == "desc")),
            _ => None,
        });
    }
    if let Some(size) = number("size")? { wanted.size = size; }
    if let Some(from) = number("from")? { wanted.from = from; }
    if let Some(query) = params.get("q") { read_words(query, &mut wanted.words); }
    // The same word again finds nothing new.
    for group in &mut wanted.words {
        let mut seen = std::collections::HashSet::new();
        group.retain(|word| seen.insert(word.clone()));
    }
    if wanted.words.iter().map(Vec::len).sum::<usize>() > MAX_WORDS { return Err(Answer::too_hard(cluster)); }
    if let Some(sort) = params.get("sort") {
        let first = sort.split(',').next().unwrap_or_default();
        let (field, order) = first.split_once(':').unwrap_or((first, "asc"));
        wanted.sort = Some((field.to_owned(), order == "desc"));
    }
    wanted.sort = wanted.sort.filter(|(field, _)| !field.starts_with('_'));
    Ok(wanted)
}

fn negative(name: &str, number: i64) -> Answer {
    Answer::illegal(&format!("[{name}] parameter cannot be negative, found [{number}]"))
}

/// Words with `field:` in front or without. One that fits is enough, as with the real one.
fn read_words(text: &str, groups: &mut Vec<Vec<Word>>) {
    let words: Vec<Word> = text.split_whitespace().filter(|word| !matches!(*word, "AND" | "OR" | "NOT" | "*" | "*:*")).map(|text| {
        let text = text.trim_matches(['(', ')', '+']);
        let (field, text) = text.split_once(':').map_or((None, text), |(field, text)| (Some(field), text));
        word(field, text.trim_matches('"'))
    }).collect();
    if !words.is_empty() { groups.push(words); }
}

/// `None` for a question that is not understood.
fn read_query(query: &Value, depth: u8, groups: &mut Vec<Vec<Word>>) -> Option<()> {
    if depth > 4 { return None; }
    let text = |value: &Value| value.as_str().map(str::to_owned).or_else(|| value.is_number().then(|| value.to_string()));
    for (kind, inner) in query.as_object()?.iter() {
        match kind.as_str() {
            "match_all" => {}
            "match" | "match_phrase" | "term" | "wildcard" | "prefix" => {
                let (field, value) = inner.as_object()?.iter().next()?;
                let value = value.get("query").or_else(|| value.get("value")).unwrap_or(value);
                groups.push(vec![word(Some(field), &text(value)?)]);
            }
            "query_string" | "simple_query_string" | "multi_match" => read_words(inner.get("query")?.as_str()?, groups),
            "bool" => for (clause, parts) in inner.as_object()? {
                let parts = parts.as_array().map_or(std::slice::from_ref(parts), Vec::as_slice);
                match clause.as_str() {
                    "must" | "filter" => parts.iter().try_for_each(|part| read_query(part, depth + 1, groups))?,
                    "should" => {
                        let mut any = Vec::new();
                        parts.iter().try_for_each(|part| read_query(part, depth + 1, &mut any))?;
                        // `match_all` among them fits everything.
                        if !any.is_empty() { groups.push(any.into_iter().flatten().collect()); }
                    }
                    _ => return None,
                }
            },
            _ => return None,
        }
    }
    Some(())
}

fn no_json(cluster: &Cluster<'_>, body: &str, column: usize) -> Answer {
    let at = body.chars().nth(column.saturating_sub(1)).unwrap_or('}');
    let column = if cluster.version.counts_primaries { column } else { column + 1 };
    let old = cluster.version.is_7();
    let place = if old { "(org.elasticsearch.common.io.stream.ByteBufferStreamInput)".to_owned() } else { format!("(byte[])\"{body:.500}\"") };
    let reason = format!("Unexpected character ('{at}' (code {})): was expecting double-quote to start field name\n at [Source: {place}; line: 1, column: {column}]", u32::from(at));
    if old { return Answer::error("400 Bad Request", "json_parse_exception", &reason, ""); }
    let mut answer = Answer::error("400 Bad Request", "x_content_parse_exception", &format!("[1:{column}] {reason}"), "");
    let cause = format!(",\"caused_by\":{{\"type\":\"json_parse_exception\",\"reason\":{}}}", Value::from(reason));
    answer.body = answer.body.replacen("},\"status\"", &format!("{cause}}},\"status\""), 1);
    answer
}

fn too_large(cluster: &Cluster<'_>, indices: &[&Index], asked: u64) -> Answer {
    let reason = format!("\"type\":\"illegal_argument_exception\",\"reason\":\"Result window is too large, from + size must be less than or equal to: [{WINDOW}] but was [{asked}]. See the scroll api for a more efficient way to request large data sets. This limit can be set by changing the [index.max_result_window] index level setting.\"");
    let causes = vec![format!("{{{reason}}}"); indices.len()].join(",");
    let shards: Vec<String> = indices.iter().enumerate().map(|(at, index)| {
        let node = cluster.nodes.get(at % cluster.nodes.len().max(1)).map_or("", |(name, _)| name);
        format!("{{\"shard\":0,\"index\":\"{}\",\"node\":\"{}\",\"reason\":{{{reason}}}}}", index.name, crate::words::random_id(cluster.company, node))
    }).collect();
    Answer { status: "400 Bad Request", ..Answer::json(format!(
        "{{\"error\":{{\"root_cause\":[{causes}],\"type\":\"search_phase_execution_exception\",\"reason\":\"all shards failed\",\"phase\":\"query\",\"grouped\":true,\"failed_shards\":[{}],\"caused_by\":{{{reason},\"caused_by\":{{{reason}}}}}}},\"status\":400}}",
        shards.join(",")
    )) }
}
