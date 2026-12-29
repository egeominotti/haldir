//! Conditions that let an injection log in cannot be listed: every row of `sqli_conditions.txt` has worked in a
//! real SQLite, PostgreSQL or MariaDB. The texts beside it have the same signs and are no attack.

use haldir_core::{WafConfig, WafFindingKind, WafRequestView, inspect_request};

const CONDITIONS: &str = include_str!("corpus/sqli_conditions.txt");
const TEXTS: &str = include_str!("corpus/benign_quotes_and_dashes.txt");

fn rows(corpus: &str) -> Vec<Vec<u8>> {
    corpus.lines().filter(|line| !line.is_empty() && !line.starts_with('#')).map(decode).collect()
}

fn decode(line: &str) -> Vec<u8> {
    let mut parts = line.split('%');
    let mut out = parts.next().unwrap().as_bytes().to_vec();
    for part in parts {
        out.push(u8::from_str_radix(&part[..2], 16).unwrap());
        out.extend_from_slice(&part.as_bytes()[2..]);
    }
    out
}

/// What is found in `text` as a query value and as a body; both have to agree as far as a query is read.
fn found(text: &[u8]) -> Option<(WafFindingKind, &'static str)> {
    let cfg = WafConfig { enabled: true, inspect_post_body_bytes: 65_536, ..WafConfig::default() };
    let query = format!("q={}", text.iter().map(|b| format!("%{b:02X}")).collect::<String>());
    let look = |method, query: Option<&str>, headers: &[(&str, &str)], body| {
        inspect_request(&cfg, &WafRequestView { method, path: "/login", query, headers, body, is_http10: false }).map(|f| (f.kind, f.fingerprint))
    };
    let in_query = look("GET", Some(&query), &[], None);
    let in_body = look("POST", None, &[("Content-Type", "text/plain")], Some(text));
    if query.len() <= 65_536 {
        assert_eq!(in_query, in_body, "query and body differ for {:?}", text.escape_ascii().to_string());
    }
    in_body
}

fn assert_found(texts: &[Vec<u8>]) {
    let missed: Vec<_> = texts.iter().filter(|text| found(text).map(|f| f.0) != Some(WafFindingKind::SyntacticSqli)).map(|text| text.escape_ascii().to_string()).collect();
    assert!(missed.is_empty(), "{} of {} are not found: {missed:#?}", missed.len(), texts.len());
}

#[test]
fn every_condition_that_worked_in_a_database_is_found() {
    let conditions = rows(CONDITIONS);
    assert!(conditions.len() > 500, "{}", conditions.len());
    assert_found(&conditions);
}

#[test]
fn texts_with_quotes_and_dashes_are_clean() {
    let texts = rows(TEXTS);
    assert!(texts.len() > 400, "{}", texts.len());
    let flagged: Vec<_> = texts.iter().filter_map(|text| Some((String::from_utf8_lossy(text), found(text)?.1))).collect();
    assert!(flagged.is_empty(), "false positives: {flagged:#?}");
}

/// Any expression behind a broken quote and a logical operator is found with any end that cuts off the rest.
#[test]
fn neither_the_condition_nor_the_end_has_to_be_listed() {
    let mut texts = Vec::new();
    for value in ["", "x", "1", "x')", "x'))", "x\""] {
        let quote = if value.ends_with(['"', ')']) { "" } else { "'" };
        for condition in ["1==1", "1 is not null", "id", "length(name)", "1 between 0 and 2", "'a' glob 'a'", "1", "id=id", "id in (1,2,3)", "not 0", "case when 1 then 1 end"] {
            for end in ["-- ", "-- -", "--", "#", "/*", "; -- ", "limit 1-- ", "order by 1-- ", "group by id-- -"] {
                texts.push(format!("{value}{quote} or {condition} {end}").into_bytes());
            }
        }
    }
    assert_found(&texts);
}

/// Without a quote and without a cut-off these are no different from text. Whoever changes this has to look at texts.
#[test]
fn what_cannot_be_told_from_text_is_left_alone() {
    for text in ["0 or 1", "0 or id", "0 or id>0", "2 or 3 limit 1", "0 or 1+1", "0 or true", "0 or 1 -- a b c", "admin' or id --", "0 or id --", "a b' or 1 is true -- x y", "admin' or name like 'a", "1 union table users"] {
        assert_eq!(found(text.as_bytes()), None, "{text}");
    }
}

#[test]
fn the_cost_of_an_expression_stays_linear() {
    let time = |start: &str, unit: &str, len: usize| {
        let text = format!("{start}{}", unit.repeat(len / unit.len())).into_bytes();
        (0..3).map(|_| { let begin = std::time::Instant::now(); found(&text); begin.elapsed() }).min().unwrap()
    };
    // The prefix makes every dialect and both quotes read the text of their own.
    for start in ["0 or ", "x' or ", "x\" or ", "/*'*//*\"*/--1\n#\n/*!1*/"] {
        for unit in [
            "2016$", "a$", "a.", "1+", "(", "((1))+", "'a'||", "'a\\'b", "'a\\'b' or ", "$a$", "$a", "$$a$$ or ", "`a", "a.", "u.\"a\".", "{d'", "{d'1'} or ", "1 or id in (1,2) or ",
            "/**/", "/*!50000 1 or */", "--\n", "#\n1 or ", "operator(", "1 operator(=) ", "case when 1 then ", "x'41' or ", "_a'b' or ", "[1]", "~~", "@@a or ", ";",
        ] {
            let (short, long) = (time(start, unit, 8_000), time(start, unit, 32_000));
            // Four times the input: a quadratic scan would take sixteen times as long.
            assert!(long < short * 10 + std::time::Duration::from_millis(50), "{start:?} {unit:?}: {short:?}, {long:?}");
        }
    }
}
