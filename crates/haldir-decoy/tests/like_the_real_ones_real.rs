//! Odd questions, to which the decoys answer what the real programs were seen to answer.

mod visitor_support;

use visitor_support::mysql::{Mysql, write_packet, read_packet};
use tokio::io::AsyncWriteExt;
use visitor_support::postgres::{Postgres, message, read_message};
use visitor_support::{ANNA, Node, get, get_json, http, redis, send};

const EXPIRY: &str = include_str!("recorded/redis_expiry.txt");

#[tokio::test(flavor = "multi_thread")]
async fn entries_of_redis_run_out_as_in_the_version_it_names() {
    let mut seen = [false; 2];
    for number in 70..82 {
        let node = Node::number(number);
        let old = redis(ANNA, node.redis, "INFO server").await.contains("redis_version:6.0");
        if std::mem::replace(&mut seen[usize::from(old)], true) { node.stop().await; continue; }
        for line in EXPIRY.lines().filter(|line| line.starts_with(if old { "6.0" } else { "7.0" })) {
            let [_, commands, answer] = line.split('\t').collect::<Vec<_>>().try_into().expect("three parts");
            // `a` is no name that a company uses.
            assert_eq!(redis(ANNA, node.redis, &commands.replace(';', "\r\n")).await.replace("\r\n", "|"), answer, "{commands}");
        }
        node.stop().await;
    }
    assert_eq!(seen, [true; 2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn numbers_are_divided_as_in_each_database() {
    let node = Node::number(90);
    let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
    let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", "postgres").await.expect("login");
    for (question, of_maria, of_postgres) in [
        ("10/2", Some("5.0000"), Ok("5")), ("7/2", Some("3.5000"), Ok("3")), ("-7/2", Some("-3.5000"), Ok("-3")), ("5%2", Some("1"), Ok("1")), ("2*3", Some("6"), Ok("6")), ("1+1", Some("2"), Ok("2")),
        ("2+3*4-1", Some("13"), Ok("13")), ("(2+3)*4", Some("20"), Ok("20")), ("10/0", None, Err("division by zero")), ("5%0", None, Err("division by zero")), ("2147483647+1", Some("2147483648"), Err("integer out of range")),
        ("1/3", Some("0.3333"), Ok("0")), ("mod(7,3)", Some("1"), Ok("1")),
    ] {
        let rows = maria.must(&format!("SELECT {question}")).await.rows;
        assert_eq!(rows[0][0].as_deref(), of_maria, "MariaDB: {question}");
        match (pg.ask(&format!("SELECT {question}")).await, of_postgres) {
            (Ok(table), Ok(wanted)) => assert_eq!(table.first(), [wanted], "PostgreSQL: {question}"),
            (Err(error), Err(wanted)) => assert!(error.contains(wanted), "PostgreSQL: {question}: {error}"),
            (found, _) => panic!("PostgreSQL: {question}: {:?}", found.map(|table| table.rows)),
        }
    }
    assert_eq!(maria.must("SELECT 7 DIV 2, 7 MOD 2, left('abc', 2), right('abc', 2)").await.rows[0], ["3", "1", "ab", "bc"].map(|text| Some(text.to_owned())));
    node.stop().await;
}

/// A driver reads the kinds of the columns even if there is no row.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_without_rows_has_the_same_kinds_of_columns() {
    let node = Node::number(89);
    let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", "postgres").await.expect("login").stream;
    let mut kinds = async |question: &str| {
        pg.write_all(&message(b'Q', format!("{question}\0").as_bytes())).await.expect("send");
        let mut found = Vec::new();
        loop {
            let (tag, body) = read_message(&mut pg).await.expect("answer");
            if tag == b'Z' { return found; }
            if tag != b'T' { continue; }
            let mut rest = &body[2..];
            while let Some(end) = rest.iter().position(|byte| *byte == 0) {
                found.push(u32::from_be_bytes(rest[end + 7..end + 11].try_into().expect("four bytes")));
                rest = &rest[end + 19..];
            }
        }
    };
    for question in ["SELECT count(*), max(relname), min(oid), sum(oid::text::int) FROM pg_class", "SELECT max(CASE WHEN relname = 'x' THEN 1 ELSE 2 END) FROM pg_class", "SELECT oid, relname, relname = 'x', 1, 'a' FROM pg_class", "SELECT DISTINCT relkind FROM pg_class"] {
        let whole = kinds(question).await;
        assert!(!whole.is_empty(), "{question}");
        assert_eq!(kinds(&format!("{question} LIMIT 0")).await, whole, "{question}");
    }
    node.stop().await;
}

/// An empty list would be a lie: the database `postgres` has the columns of the whole catalog.
#[tokio::test(flavor = "multi_thread")]
async fn no_database_of_postgres_is_without_columns() {
    let node = Node::number(91);
    for database in ["postgres", node.company.database.as_str()] {
        let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", database).await.expect("login");
        for question in ["SELECT table_name, column_name FROM information_schema.columns", "SELECT count(*) FROM information_schema.columns"] {
            match pg.ask(question).await {
                Ok(table) => assert!(!table.rows.is_empty() && table.first() != ["0"], "{database}: {question}"),
                Err(error) => assert!(database == "postgres" && error.contains("conflict with recovery"), "{database}: {question}: {error}"),
            }
        }
    }
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn elasticsearch_answers_long_requests_like_the_version_it_names() {
    let mut seen = [false; 2];
    for number in 92..112 {
        let node = Node::number(number);
        let version = get_json(ANNA, node.elastic, "/").await["version"]["number"].as_str().expect("version").to_owned();
        let old = version.starts_with("7.");
        if std::mem::replace(&mut seen[usize::from(old)], true) { node.stop().await; continue; }

        let ask = async |line: &str, headers: &str| String::from_utf8(send(ANNA, node.elastic, format!("{line} HTTP/1.1\r\nHost: es:9200\r\n{headers}Connection: close\r\n\r\n").as_bytes()).await).expect("text");
        let kind = if old { "application/json; charset=UTF-8" } else { "application/json" };
        let refused = |protocol: &str, kind_of_error: &str, reason: &str| {
            let body = format!("{{\"error\":{{\"root_cause\":[{{\"type\":\"{kind_of_error}\",\"reason\":\"{reason}\"}}],\"type\":\"{kind_of_error}\",\"reason\":\"{reason}\"}},\"status\":400}}");
            format!("{protocol} 400 Bad Request\r\nX-elastic-product: Elasticsearch\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n\r\n{body}", body.len())
        };
        // 7.17.9 was the last of these that gave the error its older name.
        let (of_line, of_header) = if version == "7.17.9" { ("too_long_frame_exception", "too_long_frame_exception") } else { ("too_long_http_line_exception", "too_long_http_header_exception") };
        // `GET /`, the letters and ` HTTP/1.1` are 4096 bytes together.
        assert!(ask(&format!("GET /{}", "a".repeat(4_081)), "").await.starts_with("HTTP/1.1 404 Not Found"), "{version}");
        assert_eq!(ask(&format!("GET /{}", "a".repeat(4_082)), "").await, refused("HTTP/1.0", of_line, "An HTTP line is larger than 4096 bytes."), "{version}");
        let (fits, too_much, limit) = if old { (8_100, 8_300, 8_192) } else { (16_300, 16_500, 16_384) };
        assert!(ask("GET /", &format!("Cookie: {}\r\n", "c".repeat(fits))).await.starts_with("HTTP/1.1 200 OK"), "{version}");
        assert_eq!(ask("GET /", &format!("Cookie: {}\r\n", "c".repeat(too_much))).await, refused("HTTP/1.1", of_header, &format!("HTTP header is larger than {limit} bytes.")), "{version}");

        // 320 words of 28 bytes are more than 8 KB. That is no long question for a real one.
        let words = vec!["{\"match\":{\"message\":\"error\"}}"; 320].join(",");
        let (head, body) = http(ANNA, node.elastic, "POST", "/_search", &format!("{{\"query\":{{\"bool\":{{\"should\":[{words}]}}}}}}")).await;
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}\n{body}");
        let one = get_json(ANNA, node.elastic, "/_search?q=message:error").await;
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).expect("json")["hits"]["total"], one["hits"]["total"], "{version}: the same word 320 times finds what it finds once");

        // Lists for people have nothing to make pretty.
        for list in ["/_cat/health?v", "/_cat/indices?v&h=index,docs.count", "/_cat"] {
            let sign = if list.contains('?') { '&' } else { '?' };
            let (plain, pretty) = (get(ANNA, node.elastic, list).await, get(ANNA, node.elastic, &format!("{list}{sign}pretty")).await);
            let without_time = |text: &str| text.lines().map(|line| line.split_whitespace().filter(|word| !word.contains(':') && word.parse::<u64>().is_err()).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>();
            assert_eq!(without_time(&plain), without_time(&pretty), "{version}: {list}");
            assert!(!pretty.contains(" : "), "{version}: {pretty}");
        }
        assert!(get(ANNA, node.elastic, "/_cluster/health?pretty").await.starts_with("{\n  \"cluster_name\" : "), "{version}");
        node.stop().await;
    }
    assert_eq!(seen, [true; 2]);
}

/// `mysqladmin status` and `SHOW GLOBAL STATUS` tell the same, and it is not the same on every node.
#[tokio::test(flavor = "multi_thread")]
async fn the_counters_of_mariadb_agree_and_follow_the_node() {
    let mut all = Vec::new();
    for number in 112..118 {
        let node = Node::number(number);
        let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
        let listed = maria.must("SHOW GLOBAL STATUS WHERE Variable_name IN ('Open_tables','Opened_tables','Threads_connected','Slow_queries')").await;
        let value = |name: &str| listed.rows.iter().find(|row| row[0].as_deref() == Some(name)).and_then(|row| row[1].clone()).unwrap_or_else(|| panic!("{name}"));
        let connections = maria.must("SHOW PROCESSLIST").await.rows.iter().filter(|row| row[1].as_deref() != Some("system user")).count();
        let mut stream = maria.into_stream();
        write_packet(&mut stream, 0, &[9]).await;
        let (_, status) = read_packet(&mut stream).await.expect("status");
        let status = String::from_utf8(status).expect("text");
        for (word, name) in [("Threads", "Threads_connected"), ("Slow queries", "Slow_queries"), ("Opens", "Opened_tables"), ("Open tables", "Open_tables")] {
            assert!(status.contains(&format!("  {word}: {}  ", value(name))), "{name} {}: {status}", value(name));
        }
        assert_eq!(value("Threads_connected"), connections.to_string());
        all.push((value("Open_tables"), value("Opened_tables"), status.rsplit(' ').next().map(str::to_owned)));
        node.stop().await;
    }
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 6, "{all:?}");
}
