//! Each service behaves like the version of the program that it names, and its answers agree.

mod visitor_support;

use std::collections::BTreeSet;

use serde_json::Value;
use visitor_support::mysql::{Mysql, Table};
use visitor_support::postgres::Postgres;
use visitor_support::{ANNA, BEN, Node, connect, get, get_json, http, redis, send};

/// Commit, build date and Lucene version from the manifests of the released packages on Maven Central. Each
/// commit is that of the tag of the same name in github.com/elastic/elasticsearch.
const ELASTIC: &[(&str, &str, &str, &str)] = &[
    ("7.17.9", "ef48222227ee6b9e70e502f0f0daa52435ee634d", "2023-01-31T05:34:43.305517834Z", "8.11.1"),
    ("7.17.28", "139cb5a961d8de68b8e02c45cc47f5289a3623af", "2025-02-20T09:05:31.349013687Z", "8.11.3"),
    ("8.13.2", "16cc90cd2d08a3147ce02b07e50894bc060a4cbf", "2024-04-05T14:45:26.420424304Z", "9.10.0"),
    ("8.15.3", "f97532e680b555c3a05e73a74c28afb666923018", "2024-10-09T22:08:00.328917561Z", "9.11.1"),
    ("8.17.0", "2b6a7fed44faa321997703718f07ee0420804b41", "2024-12-11T12:08:05.663969764Z", "9.12.0"),
    ("8.19.8", "e34ace04b64e9bfa3f9e785b08e6d81f8efe314b", "2025-11-26T23:06:12.342148294Z", "9.12.2"),
];

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("no text: {value}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn elasticsearch_names_a_version_that_was_released() {
    let mut versions = BTreeSet::new();
    for number in 40..56 {
        let node = Node::number(number);
        let root = get(ANNA, node.elastic, "/").await;
        let json: Value = serde_json::from_str(&root).expect("json");
        let version = &json["version"];
        let known = ELASTIC.iter().find(|known| known.0 == text(&version["number"])).unwrap_or_else(|| panic!("{root}"));
        assert_eq!((text(&version["build_hash"]), text(&version["build_date"]), text(&version["lucene_version"])), (known.1, known.2, known.3));
        let oldest = if known.0.starts_with('8') { ("7.17.0", "7.0.0") } else { ("6.8.0", "6.0.0-beta1") };
        assert_eq!((text(&version["minimum_wire_compatibility_version"]), text(&version["minimum_index_compatibility_version"])), oldest);
        // The real one writes this answer for people, and its keys in this order.
        assert!(root.starts_with("{\n  \"name\" : \"") && root.ends_with("\n  \"tagline\" : \"You Know, for Search\"\n}\n"), "{root}");
        let order = ["name", "cluster_name", "cluster_uuid", "version", "number", "build_flavor", "build_type", "build_hash",
            "build_date", "build_snapshot", "lucene_version", "minimum_wire_compatibility_version", "tagline"];
        let places: Vec<_> = order.iter().map(|key| root.find(&format!("\"{key}\" : ")).unwrap_or_else(|| panic!("{key}"))).collect();
        assert!(places.is_sorted(), "{root}");
        assert!(is_id(text(&json["cluster_uuid"])), "{root}");
        versions.insert(known.0);
        node.stop().await;
    }
    assert!(versions.len() >= 3, "{versions:?}");
}

/// Twenty-two characters of base64 for addresses, as Elasticsearch makes its ids.
fn is_id(id: &str) -> bool {
    id.len() == 22 && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_answers_of_elasticsearch_agree() {
    for number in 60..64 {
        let node = Node::number(number);
        let get = async |target: &str| get_json(ANNA, node.elastic, target).await;
        // The index of today grows, so ask before and after.
        let before = get("/_cat/indices?format=json").await;
        let plain = visitor_support::get(ANNA, node.elastic, "/_cat/indices").await;
        let titled = visitor_support::get(ANNA, node.elastic, "/_cat/indices?v").await;
        let indices = before.as_array().expect("list");
        assert!((3..=9).contains(&indices.len()), "{before}");
        let mut same = 0;
        for (index, line) in indices.iter().zip(plain.lines()) {
            let cells: Vec<&str> = line.split_whitespace().collect();
            let known = index.as_object().expect("index");
            let (name, uuid) = (text(&index["index"]), text(&index["uuid"]));
            assert_eq!(cells.len(), known.len(), "{line}");
            assert_eq!((cells[0], cells[1], cells[2], cells[3]), (text(&index["health"]), "open", name, uuid));
            assert!(is_id(uuid), "{uuid}");
            let count = get(&format!("/{name}/_count")).await["count"].as_u64().expect("count");
            let found = get(&format!("/{name}/_search?size=2")).await;
            let (total, relation) = (found["hits"]["total"]["value"].as_u64().expect("total"), text(&found["hits"]["total"]["relation"]));
            assert_eq!((total, relation), if count > 10_000 { (10_000, "gte") } else { (count, "eq") }, "{name}");
            let hits = found["hits"]["hits"].as_array().expect("hits");
            assert_eq!(hits.len() as u64, count.min(2), "{name}");
            assert!(hits.iter().all(|hit| text(&hit["_index"]) == name), "{found}");
            same += u64::from(count.to_string() == text(&index["docs.count"]) && cells[6] == count.to_string());
        }
        assert!(same + 1 >= indices.len() as u64, "only the index of today may have grown: {plain}");
        let counts: BTreeSet<&str> = indices.iter().map(|index| text(&index["docs.count"])).collect();
        assert_eq!(counts.len(), indices.len(), "no two days have the same number of lines: {plain}");
        assert_eq!((plain.lines().count(), titled.lines().count()), (indices.len(), indices.len() + 1));
        assert!(titled.starts_with("health status index "), "{titled}");

        let health = get("/_cluster/health").await;
        let root = get("/").await;
        assert_eq!(health["cluster_name"], root["cluster_name"]);
        let red_yellow_green = |name: &str| indices.iter().any(|index| text(&index["health"]) == name);
        assert_eq!(text(&health["status"]), if red_yellow_green("yellow") { "yellow" } else { "green" });
        node.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn elasticsearch_listens_to_the_question() {
    let node = Node::number(65);
    let get = async |target: &str| get_json(ANNA, node.elastic, target).await;
    let all = get("/_search").await;
    assert_eq!(all["hits"]["hits"].as_array().expect("hits").len(), 10, "ten, if nobody asks for more");
    for target in ["/_search?size=3", "/_all/_search?size=3", "/*/_search?size=3"] {
        assert_eq!(get(target).await["hits"]["hits"].as_array().expect("hits").len(), 3, "{target}");
    }
    let none = get("/_search?size=0").await;
    assert_eq!((none["hits"]["hits"].as_array().map(Vec::len), &none["hits"]["max_score"]), (Some(0), &Value::Null));
    let (_, posted) = http(ANNA, node.elastic, "POST", "/_search", r#"{"query":{"match_all":{}},"size":4}"#).await;
    let posted: Value = serde_json::from_str(&posted).expect("json");
    assert_eq!(posted["hits"]["hits"].as_array().map(Vec::len), Some(4), "{posted}");
    // Whoever looks for a word gets what holds it.
    let region = get(&format!("/_search?q={}", node.company.region)).await;
    let hits = region["hits"]["hits"].as_array().expect("hits");
    assert!(!hits.is_empty() && hits.iter().all(|hit| hit["_source"].to_string().contains(node.company.region)), "{region}");
    assert_eq!(get("/_search?q=zzzzzz").await["hits"]["total"]["value"], 0);

    let old = text(&get("/").await["version"]["number"]).starts_with('7');
    for (method, target) in [("GET", "/nosuch"), ("GET", "/nosuch/_search"), ("GET", "/nosuch/_doc/1"), ("GET", "/_cat/indices/nosuch")] {
        let kind = if old && target.contains("_doc") { "index_expression" } else { "index_or_alias" };
        let (head, body) = http(ANNA, node.elastic, method, target, "").await;
        assert!(head.starts_with("HTTP/1.1 404 Not Found\r\nX-elastic-product: Elasticsearch\r\ncontent-type: application/json"), "{head}");
        let reason = format!(r#""type":"index_not_found_exception","reason":"no such index [nosuch]","resource.type":"{kind}","resource.id":"nosuch","index_uuid":"_na_","index":"nosuch""#);
        assert_eq!(body, format!(r#"{{"error":{{"root_cause":[{{{reason}}}],{reason}}},"status":404}}"#), "{target}");
    }
    let (head, body) = http(ANNA, node.elastic, "PUT", "/_search", "").await;
    // Java puts them in another order each time the program starts.
    let (listed, told) = if head.contains("Allow: GET,POST\r\n") { ("GET,POST", "GET, POST") } else { ("POST,GET", "POST, GET") };
    assert!(head.starts_with(&format!("HTTP/1.1 405 Method Not Allowed\r\nAllow: {listed}\r\n")), "{head}");
    assert_eq!(body, format!(r#"{{"error":"Incorrect HTTP method for uri [/_search] and method [PUT], allowed: [{told}]","status":405}}"#));
    // Those who delete everything and leave a note find a cluster that refuses to write.
    let name = text(&all["hits"]["hits"][0]["_index"]).to_owned();
    for (method, target) in [("DELETE", format!("/{name}")), ("PUT", "/read_me".to_owned()), ("POST", format!("/{name}/_doc"))] {
        let (head, body) = http(ANNA, node.elastic, method, &target, "{}").await;
        assert!(head.starts_with("HTTP/1.1 403 Forbidden\r\n") && body.contains("cluster_block_exception"), "{method} {target}: {head} {body}");
    }
    let (head, _) = http(ANNA, node.elastic, "HEAD", "/", "").await;
    assert!(head.contains("content-length: 5"), "{head}");
    node.stop().await;
}

/// A client that asks twice over one connection gets two answers, and each question is recorded.
#[tokio::test(flavor = "multi_thread")]
async fn elasticsearch_keeps_a_connection_open() {
    let node = Node::number(66);
    let ask = "GET /_cluster/health HTTP/1.1\r\nHost: es\r\n\r\n";
    let answer = String::from_utf8(send(ANNA, node.elastic, ask.repeat(3).as_bytes()).await).expect("text");
    assert_eq!(answer.matches("HTTP/1.1 200 OK\r\n").count(), 3, "{answer}");
    let events = node.store.list_audit_events_async(50).await.expect("events");
    assert_eq!(events.len(), 3);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn redis_answers_like_the_version_it_names() {
    let mut versions = BTreeSet::new();
    for number in 70..82 {
        let node = Node::number(number);
        let ask = async |commands: &str| redis(ANNA, node.redis, commands).await;
        let info = ask("INFO").await;
        let version = info.lines().find_map(|line| line.strip_prefix("redis_version:")).expect("version").to_owned();
        let old = version.starts_with("6.");
        assert!(["6.0.16", "7.0.15"].contains(&version.as_str()), "{version}");
        assert!(info.contains(if old { "gcc_version:10.2.1\r\n" } else { "gcc_version:12.2.0\r\n" }), "{info}");
        for (command, before, since) in [
            ("FOO a bb", "-ERR unknown command `FOO`, with args beginning with: `a`, `bb`, \r\n", "-ERR unknown command 'FOO', with args beginning with: 'a' 'bb' \r\n"),
            ("CONFIG SET dir /root/.ssh", "-ERR Changing directory: Permission denied\r\n", "-ERR CONFIG SET failed (possibly related to argument 'dir') - can't set protected config\r\n"),
            ("CONFIG GET nosuch", "*0\r\n", "*0\r\n"),
            ("GET", "-ERR wrong number of arguments for 'get' command\r\n", "-ERR wrong number of arguments for 'get' command\r\n"),
            ("GET nosuch", "$-1\r\n", "$-1\r\n"),
            ("AUTH x", "-ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?\r\n", "-ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?\r\n"),
            ("AUTH root x", "-WRONGPASS invalid username-password pair\r\n", "-WRONGPASS invalid username-password pair or user is disabled.\r\n"),
            ("HELLO 4", "-NOPROTO unsupported protocol version\r\n", "-NOPROTO unsupported protocol version\r\n"),
            ("SELECT 99", "-ERR DB index is out of range\r\n", "-ERR DB index is out of range\r\n"),
            ("SLAVEOF NO ONE", "+OK\r\n", "+OK\r\n"),
            ("SAVE", "+OK\r\n", "+OK\r\n"),
            ("BGSAVE", "+Background saving started\r\n", "+Background saving started\r\n"),
            ("ACL WHOAMI", "$7\r\ndefault\r\n", "$7\r\ndefault\r\n"),
            ("PING hello", "$5\r\nhello\r\n", "$5\r\nhello\r\n"),
            ("CLUSTER INFO", "-ERR This instance has cluster support disabled\r\n", "-ERR This instance has cluster support disabled\r\n"),
        ] {
            assert_eq!(ask(command).await, if old { before } else { since }, "{version}: {command}");
        }
        versions.insert(version);
        node.stop().await;
    }
    assert_eq!(versions.len(), 2, "{versions:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_answers_of_redis_agree() {
    let node = Node::number(83);
    let ask = async |commands: &str| redis(ANNA, node.redis, commands).await;
    let listed = ask("KEYS *").await;
    let names: Vec<&str> = listed.lines().filter(|line| !line.starts_with(['*', '$'])).collect();
    assert!((3..=12).contains(&names.len()), "{listed}");
    assert_eq!(listed.lines().next(), Some(format!("*{}", names.len()).as_str()));
    assert_eq!(ask("DBSIZE").await, format!(":{}\r\n", names.len()));
    assert!(ask("INFO keyspace").await.contains(&format!("db0:keys={},", names.len())));
    let scanned = ask("SCAN 0 COUNT 1000").await;
    let prefix = names[0].split([':', '-', '.']).next().expect("prefix");
    for name in &names {
        assert!(scanned.contains(&format!("\r\n{name}\r\n")), "{scanned}");
        assert_eq!(ask(&format!("EXISTS {name}")).await, ":1\r\n");
        assert_ne!(ask(&format!("TTL {name}")).await, ":-2\r\n");
        let (kind, wrong) = (ask(&format!("TYPE {name}")).await, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
        let (as_text, as_hash) = (ask(&format!("GET {name}")).await, ask(&format!("HGETALL {name}")).await);
        match kind.as_str() {
            "+string\r\n" => assert!(as_text.starts_with('$') && as_hash == wrong, "{name}"),
            "+hash\r\n" => assert!(as_hash.starts_with('*') && as_text == wrong, "{name}"),
            other => panic!("{name}: {other}"),
        }
    }
    let some = ask(&format!("KEYS {prefix}*")).await;
    assert!(some.contains(names[0]) && !some.contains("*0"), "{some}");
    assert_eq!(ask("KEYS nosuch*").await, "*0\r\n");

    // What somebody writes can be read back in the same session, up to a limit.
    let own = ask("SET note hello\r\nGET note\r\nEXISTS note\r\nDEL note\r\nGET note").await;
    assert_eq!(own, "+OK\r\n$5\r\nhello\r\n:1\r\n:1\r\n$-1\r\n");
    let config = ask("CONFIG GET *").await;
    for name in ["dir", "maxmemory", "port", "requirepass"] {
        let value = config.split(&format!("\r\n{name}\r\n")).nth(1).unwrap_or_else(|| panic!("{name}: {config}")).split("\r\n").nth(1).expect("value");
        assert_eq!(ask(&format!("CONFIG GET {name}")).await, format!("*2\r\n${}\r\n{name}\r\n${}\r\n{value}\r\n", name.len(), value.len()));
    }
    // RESP3 after HELLO 3.
    assert!(ask("HELLO 3\r\nGET nosuch").await.ends_with("_\r\n"));
    node.stop().await;
}

/// Checks on both databases that the tables say the same whichever way somebody asks.
async fn tables_agree(names: Vec<String>, mut ask: impl AsyncFnMut(String) -> Result<Table, String>) {
    assert!((3..=9).contains(&names.len()), "{names:?}");
    for table in names {
        let mut must = async |query: String| ask(query.clone()).await.unwrap_or_else(|err| panic!("{query}: {err}"));
        let all = must(format!("SELECT * FROM {table}")).await;
        assert!(!all.rows.is_empty() && all.rows.iter().all(|row| row.len() == all.columns.len()), "{table}");
        assert_eq!(must(format!("select count(*) from {table}")).await.first(), [all.rows.len().to_string()], "{table}");
        assert_eq!(must(format!("SELECT * FROM {table} LIMIT 1;")).await.rows, all.rows[..1], "{table}");
        let (key, last) = (&all.columns[0], &all.rows[all.rows.len() - 1]);
        let value = last[0].as_deref().expect("key");
        assert_eq!(must(format!("SELECT * FROM {table} WHERE {key} = '{value}'")).await.rows, std::slice::from_ref(last), "{table}");
        let (at, name) = (all.columns.len() - 1, &all.columns[all.columns.len() - 1]);
        let column = must(format!("SELECT {name} FROM {table}")).await;
        assert_eq!(column.columns, std::slice::from_ref(name));
        assert_eq!(column.first(), all.rows.iter().map(|row| row[at].clone().unwrap_or_default()).collect::<Vec<_>>());
        let described = must(format!("SELECT column_name FROM information_schema.columns WHERE table_name = '{table}'")).await;
        assert_eq!(described.first(), all.columns, "{table}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mysql_answers_like_the_version_it_names() {
    let mut versions = BTreeSet::new();
    for number in 90..100 {
        let node = Node::number(number);
        let mut db = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
        let version = db.version.strip_prefix("5.5.5-").expect("MariaDB puts this in front").to_owned();
        assert!(["10.5.23-MariaDB-0+deb11u1", "10.11.19-MariaDB-0+deb12u1"].contains(&version.as_str()), "{version}");
        assert_eq!(db.must("SELECT VERSION()").await, Table { columns: vec!["VERSION()".into()], rows: vec![vec![Some(version.clone())]] });
        assert_eq!(db.must("select @@version_comment limit 1").await.first(), [if version.contains("deb11") { "Debian 11" } else { "Debian 12" }]);
        assert_eq!(db.ask("SHOW TABLES").await, Err("1046 #3D000No database selected".to_owned()));
        assert_eq!(db.ask("USE nodb").await.expect_err("no such database"), "1049 #42000Unknown database 'nodb'");
        let database = &node.company.database;
        assert!(db.must("SHOW DATABASES").await.first().contains(database));
        db.must(&format!("USE {database}")).await;
        assert_eq!(db.must("SELECT DATABASE()").await.first(), [database.as_str()]);
        assert_eq!(db.ask("SELECT * FROM nosuch").await, Err(format!("1146 #42S02Table '{database}.nosuch' doesn't exist")));
        assert_eq!(db.ask("selec").await, Err("1064 #42000You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near 'selec' at line 1".to_owned()));
        assert_eq!(db.ask("DROP TABLE users").await, Err("1290 #HY000The MariaDB server is running with the --read-only option so it cannot execute this statement".to_owned()));
        assert_eq!(db.must("SELECT @@read_only").await.first(), ["1"]);
        assert_eq!(db.must("SELECT load_file('/etc/passwd')").await.rows, [[None]]);
        let tables = db.must("SHOW TABLES").await;
        assert_eq!(tables.columns, [format!("Tables_in_{database}")]);
        assert_eq!(db.must(&format!("SELECT table_name FROM information_schema.tables WHERE table_schema = '{database}'")).await.first(), tables.first());
        tables_agree(tables.first(), async |query| db.ask(&query).await).await;
        versions.insert(version);
        node.stop().await;
    }
    assert_eq!(versions.len(), 2, "{versions:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_answers_like_the_version_it_names() {
    // Where the source of each version reports these errors, from servers of these packages.
    const LINES: [(&str, u32, u32, u32); 4] = [
        ("12.22 (Debian 12.22-1.pgdg120+1)", 330, 1191, 242), ("13.16 (Debian 13.16-1.pgdg120+1)", 331, 1373, 410),
        ("13.20 (Debian 13.20-1.pgdg120+1)", 331, 1373, 410), ("13.23 (Debian 13.23-1.pgdg13+1)", 339, 1373, 410),
    ];
    let mut versions = BTreeSet::new();
    for number in 110..122 {
        let node = Node::number(number);
        let database = &node.company.database;
        let mut db = Postgres::login(ANNA, node.postgres, "postgres", "postgres", database).await.expect("login");
        let names: Vec<&str> = db.settings.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["application_name", "client_encoding", "DateStyle", "integer_datetimes", "IntervalStyle", "is_superuser",
            "server_encoding", "server_version", "session_authorization", "standard_conforming_strings", "TimeZone"]);
        let version = db.settings[7].1.clone();
        let (_, password, relation, read_only) = *LINES.iter().find(|line| line.0 == version).unwrap_or_else(|| panic!("{version}"));
        assert!(db.must("SELECT version()").await.first()[0].starts_with(&format!("PostgreSQL {version} on x86_64-pc-linux-gnu, compiled by gcc (Debian 1")));
        assert_eq!(db.must("SHOW server_version").await, Table { columns: vec!["server_version".into()], rows: vec![vec![Some(version.clone())]] });
        assert!(db.must("SELECT datname FROM pg_database").await.first().contains(database));
        assert_eq!(db.must("SELECT current_database()").await.first(), [database.as_str()]);
        assert_eq!(db.ask("SELECT * FROM nosuch").await, Err(format!("SERROR VERROR C42P01 Mrelation \"nosuch\" does not exist P15 Fparse_relation.c L{relation} RparserOpenTable")));
        assert_eq!(db.ask("DROP TABLE IF EXISTS abc").await, Err(format!("SERROR VERROR C25006 Mcannot execute DROP TABLE in a read-only transaction Futility.c L{read_only} RPreventCommandIfReadOnly")));
        assert!(db.ask("selec").await.expect_err("no such word").contains("C42601 Msyntax error at or near \"selec\" P1 Fscan.l"));
        assert_eq!(db.must("SELECT pg_is_in_recovery()").await.first(), ["t"]);
        let refused = |user: &str| Err(format!("SFATAL VFATAL C28P01 Mpassword authentication failed for user \"{user}\" Fauth.c L{password} Rauth_failed"));
        assert_eq!(Postgres::login(ANNA, node.postgres, "postgres", "Xk29-unlikely", database).await.map(|_| ()), refused("postgres"));
        assert_eq!(Postgres::login(ANNA, node.postgres, "nobody-here", "postgres", database).await.map(|_| ()), refused("nobody-here"));
        let missing = Postgres::login(ANNA, node.postgres, "postgres", "postgres", "nodb").await.map(|_| ()).expect_err("no such database");
        assert!(missing.starts_with("SFATAL VFATAL C3D000 Mdatabase \"nodb\" does not exist Fpostinit.c L"), "{missing}");
        let tables = db.must("SELECT tablename FROM pg_tables WHERE schemaname='public'").await.first();
        assert_eq!(db.must("SELECT table_name FROM information_schema.tables WHERE table_schema='public'").await.first(), tables);
        // What psql sends for \dt.
        let listed = db.must("SELECT n.nspname as \"Schema\",\n  c.relname as \"Name\",\n  CASE c.relkind WHEN 'r' THEN 'table' WHEN 'v' THEN 'view' END as \"Type\",\n  pg_catalog.pg_get_userbyid(c.relowner) as \"Owner\"\nFROM pg_catalog.pg_class c\n     LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace\nWHERE c.relkind IN ('r','p','')\n      AND n.nspname <> 'pg_catalog'\n      AND n.nspname <> 'information_schema'\n      AND n.nspname !~ '^pg_toast'\n  AND pg_catalog.pg_table_is_visible(c.oid)\nORDER BY 1,2;").await;
        assert_eq!(listed.columns, ["Schema", "Name", "Type", "Owner"]);
        let listed: BTreeSet<_> = listed.rows.iter().map(|row| (row[0].clone(), row[1].clone(), row[2].clone())).collect();
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(listed, tables.iter().map(|table| (some("public"), some(table), some("table"))).collect());
        tables_agree(tables, async |query| db.ask(&query).await).await;
        versions.insert(version);
        node.stop().await;
    }
    assert!(versions.len() >= 3, "{versions:?}");
}

/// A server that lets everybody in is known by that. Here a visitor guesses once, and has to remember it.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_is_right_or_wrong() {
    let node = Node::number(130);
    let user = node.company.db_user.clone();
    let database = node.company.database.clone();
    for (name, wrong) in [("root", "Xk29-unlikely"), ("nobody-here", "root"), ("nobody-here", "")] {
        let refused = Mysql::login(ANNA, node.mysql, name, wrong).await.map(|_| ()).expect_err("refused");
        let using = if wrong.is_empty() { "NO" } else { "YES" };
        assert_eq!(refused, format!("1045 #28000Access denied for user '{name}'@'127.0.0.1' (using password: {using})"));
    }
    let mysql = async |who, name: &str, password: &str| Mysql::login(who, node.mysql, name, password).await.is_ok();
    assert!(mysql(ANNA, "root", "123456").await, "a password that every list has");
    assert!(!mysql(ANNA, "root", "password").await && !mysql(ANNA, "root", "").await, "only one of them is right");
    assert!(mysql(ANNA, "root", "123456").await);
    let postgres = async |who, name: &str, password: &str| Postgres::login(who, node.postgres, name, password, &database).await.is_ok();
    assert!(postgres(BEN, "postgres", "admin").await && !postgres(BEN, "postgres", "postgres").await);
    assert!(!postgres(BEN, "postgres", "").await, "without a password nobody gets in");
    // The key that stands in the other decoys is the password of the app.
    let key = node.keys_of(ANNA).api_key;
    assert!(mysql(ANNA, &user, &key).await && postgres(ANNA, &user, &key).await);
    assert!(!mysql(BEN, &user, &node.keys_of(ANNA).bearer).await);
    node.stop().await;
}

/// The keys of the caches and the search open the databases: a connection string says where, who and with what.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_string_leads_to_a_database_that_is_there() {
    let node = Node::number(131);
    let names = redis(BEN, node.redis, "KEYS *").await;
    let mut found = get(BEN, node.elastic, "/_search?size=100").await;
    for key in names.lines().filter(|line| !line.starts_with(['*', '$'])) {
        found += &redis(BEN, node.redis, &format!("GET {key}\r\nHGETALL {key}")).await;
    }
    let at = found.find("postgres://").or(found.find("postgresql://")).unwrap_or_else(|| panic!("{found}"));
    let url = found[at..].split(['"', '\r', ' ', '\\']).next().expect("end");
    let (login, place) = url.split_once("://").and_then(|(_, rest)| rest.split_once('@')).expect("user and place");
    let (user, password) = login.split_once(':').expect("password");
    let (_, database) = place.split_once('/').expect("database");
    let database = database.split('?').next().expect("name");
    let mut db = Postgres::login(BEN, node.postgres, user, password, database).await.expect("the string is right");
    assert_eq!(db.must("SELECT current_user").await.first(), [user]);
    assert!(place.starts_with(&node.company.db.name), "{place}");
    node.stop().await;
}

/// Drivers send the values apart from the question.
#[tokio::test(flavor = "multi_thread")]
async fn values_that_come_apart_are_used() {
    let node = Node::number(134);
    let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", &node.company.database).await.expect("login");
    let tables = pg.must("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").await.first();
    for table in &tables {
        let all = pg.must(&format!("SELECT * FROM {table} LIMIT 3")).await;
        let some = pg.ask_with(&format!("SELECT * FROM {table} LIMIT $1 OFFSET $2"), &["2", "1"]).await.expect("rows");
        assert_eq!(some.rows, all.rows.iter().skip(1).take(2).cloned().collect::<Vec<_>>(), "{table}");
    }
    assert_eq!(pg.ask_with("SELECT $1", &["it's"]).await.expect("row").first(), ["it's"]);
    assert_eq!(pg.must("SELECT 1 LIMIT NULL").await.first(), ["1"]);
    let error = pg.ask_with("SELECT * FROM no_such_table WHERE a = $1", &["1"]).await.expect_err("no table");
    assert!(error.contains("C42P01"), "{error}");
    // A short question must not become a long one in the memory of the decoy.
    let many = format!("SELECT {}", vec!["$1"; 1_000].join(","));
    let error = pg.ask_with(&many, &[&"a".repeat(3_000)]).await.expect_err("too long");
    assert!(error.contains("C40001"), "{error}");
    assert_eq!(pg.must("SELECT 1").await.first(), ["1"]);
    node.stop().await;
}

/// What only the program itself could do ends in an error that it has for this, and never in rows that do not fit.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_that_is_too_hard_gets_no_wrong_answer() {
    let node = Node::number(132);
    let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
    let hard = "SELECT a.x, b.y FROM (SELECT 1 AS x) a JOIN (SELECT 2 AS y) b ON a.x < b.y GROUP BY 1, 2 HAVING count(*) > 0";
    assert_eq!(maria.ask(hard).await, Err("1969 #70100Query execution was interrupted (max_statement_time exceeded)".to_owned()));
    let inner = "SELECT table_name FROM information_schema.tables WHERE table_name IN (SELECT DISTINCT table_name FROM information_schema.columns)";
    assert!(maria.ask(inner).await.is_err_and(|error| error.starts_with("1969 ")));
    let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", "postgres").await.expect("login");
    assert!(pg.ask(inner).await.is_err_and(|error| error.contains("C40001")));
    let error = pg.ask(hard).await.expect_err("too hard");
    assert!(error.starts_with("SERROR VERROR C40001 Mcanceling statement due to conflict with recovery DUser query might have needed to see row versions that must be removed. Fpostgres.c L"), "{error}");
    node.stop().await;
}

/// `mysqldump` and `pg_dump` are what comes after a login, and a function of the program must not be unknown to it.
#[tokio::test(flavor = "multi_thread")]
async fn what_programs_ask_is_understood() {
    let node = Node::number(136);
    let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
    maria.must(&format!("USE {}", node.company.database)).await;
    for table in maria.must("SHOW TABLES").await.first() {
        let all = maria.must(&format!("SELECT * FROM `{table}`")).await;
        assert_eq!(maria.must(&format!("SELECT /*!40001 SQL_NO_CACHE */ * FROM `{table}`")).await.rows, all.rows, "{table}");
    }
    maria.must("/*M!100100 SET @@MAX_STATEMENT_TIME=0.000000 */").await;
    let files = "SELECT LOGFILE_GROUP_NAME, FILE_NAME, ENGINE FROM INFORMATION_SCHEMA.FILES WHERE FILE_TYPE = 'UNDO LOG' AND LOGFILE_GROUP_NAME IN (SELECT DISTINCT LOGFILE_GROUP_NAME FROM INFORMATION_SCHEMA.FILES) GROUP BY ENGINE";
    let files = maria.must(files).await;
    assert_eq!((files.columns.len(), files.rows.len()), (3, 0));
    assert!(maria.ask("SELECT soundex('a')").await.is_err_and(|error| error.starts_with("1969 ")));
    assert!(maria.ask("SELECT no_such_function('a')").await.is_err_and(|error| error.starts_with("1305 ")));

    let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", "postgres").await.expect("login");
    assert_eq!(pg.must("SELECT pg_catalog.set_config('search_path', '', false)").await.first(), [""]);
    for there in ["SELECT justify_days('35 days')", "SELECT greatest(1, 2)", "SELECT extract(epoch FROM now())", "SELECT uuid_in('a')"] {
        assert!(pg.ask(there).await.is_err_and(|error| error.contains("C40001")), "{there}");
    }
    assert!(pg.ask("SELECT no_such_function('a')").await.is_err_and(|error| error.contains("C42883")));
    node.stop().await;
}

/// A short question can ask for much: texts that double, chains and nests of signs, very wide rows, long lists to compare
/// with. How long exactly each kind takes is measured in `what_a_visitor_costs_real.rs`, together with every function.
#[tokio::test(flavor = "multi_thread")]
async fn a_short_question_costs_little() {
    let node = Node::number(135);
    let nest = |open: &str, inner: &str, close: &str, depth: usize| format!("SELECT {}{inner}{}", open.repeat(depth), close.repeat(depth));
    let long = "a".repeat(1_500);
    // Both databases have this list, with hundreds of rows in MariaDB.
    let settings = "information_schema.columns";
    let questions = [
        nest("hex(", &format!("'{long}'"), ")", 22),
        nest("replace(", "'aaaaaaaaaaaaaaaa'", ",'a','aaaaaaaaaaaaaaaa')", 20),
        nest("(", "1", " BETWEEN 0 AND 1)", 22),
        nest("concat_ws('", &format!("{long}'"), &format!("{})", ",''".repeat(700)), 1),
        format!("SELECT {}", vec!["1"; 700].join(",")),
        format!("SELECT {}", vec!["1"; 1_900].join("+")),
        format!("SELECT {}", vec!["1"; 500].join(" AND ")),
        format!("SELECT {}", vec!["1"; 500].join(" OR ")),
        format!("SELECT {}1", "NOT ".repeat(900)),
        format!("SELECT {}1", "- ".repeat(1_800)),
        format!("SELECT 1{}", "::text".repeat(600)),
        format!("SELECT {} LIKE '{}b'", format_args!("concat({})", vec![format!("'{}'", "a".repeat(300)); 6].join(",")), "%a".repeat(900)),
        format!("SELECT concat({}) FROM information_schema.columns, information_schema.columns", vec!["table_name"; 300].join(",")),
        format!("SELECT {} FROM information_schema.columns", vec!["concat(table_name,column_name)"; 120].join(",")),
        "SELECT sum(9223372036854775807) FROM information_schema.columns".to_owned(),
        format!("SELECT {} FROM information_schema.columns", vec!["@@port"; 190].join(",")),
        format!("SELECT {} FROM information_schema.columns", vec!["'pg_class'::regclass"; 150].join(",")),
        format!("SELECT count(*) FROM {settings} WHERE {} IN ({})", nest("replace(", "'aaaaaaaaaaaaaaaa'", ",'a','\u{130}\u{130}\u{130}\u{130}\u{130}\u{130}\u{130}\u{130}')", 3).replacen("SELECT ", "", 1), vec!["'a'"; 800].join(",")),
        format!("SELECT count(*) FROM {settings} WHERE CASE '{long}' {} END", vec!["WHEN 'a' THEN 1"; 140].join(" ")),
        format!("SELECT count(*) FROM {settings} WHERE '{}' IN ({})", "7".repeat(1_500), vec!["7"; 1_100].join(",")),
    ];
    for question in &questions {
        let start = question.get(..60).unwrap_or(question);
        let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
        let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", "postgres").await.expect("login");
        let began = std::time::Instant::now();
        for answer in [maria.ask(question).await, pg.ask(question).await] {
            let size = answer.map_or(0, |table| table.text().len());
            assert!(size < 1024 * 1024, "{size} bytes after {start}");
        }
        // The databases themselves wait up to 2 seconds before they give up.
        assert!(began.elapsed() < std::time::Duration::from_secs(4), "{:?} after {start}", began.elapsed());
        assert_eq!(maria.must("SELECT 1").await.first(), ["1"], "after {start}");
        assert_eq!(pg.must("SELECT 1").await.first(), ["1"], "after {start}");
    }
    node.stop().await;
}

/// No question makes a decoy work long or answer at length.
#[tokio::test(flavor = "multi_thread")]
async fn odd_questions_do_no_harm() {
    let node = Node::number(133);
    let long = "(".repeat(3_000);
    let odd = [
        "", ";", ";;;", "'", "\"", "`", "SELECT", "SELECT *", "SELECT * FROM", "SELECT ,", "SELECT 'a", "SELECT \u{1F980} FROM \u{e9}", "WHERE",
        "SELECT * FROM a.b.c.d", "SELECT -1", "SELECT 99999999999999999999999", "SELECT * FROM x LIMIT 99999999999999999999", "/* */", "-- x",
        "SHOW", "DESCRIBE", "USE", "SELECT @@", "SELECT f(", "SET", "\u{0}", long.as_str(),
    ];
    for question in odd {
        let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
        let _ = maria.ask(question).await;
        assert_eq!(maria.must("SELECT 1").await.first(), ["1"], "after {question:?}");
        let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", "postgres").await.expect("login");
        let _ = pg.ask(question).await;
        assert_eq!(pg.must("SELECT 1").await.first(), ["1"], "after {question:?}");
    }
    for target in ["/%", "/%zz/_search", "/?", "//", "/_search?size=-1", "/_search?size=99999999999", "/a,b,c/_search", "/_cat/indices?h=,,&s=:"] {
        let (head, _) = http(ANNA, node.elastic, "GET", target, "").await;
        assert!(head.starts_with("HTTP/1.1 "), "{target}: {head}");
    }
    let mut largest = 0;
    for target in ["/_search?size=10000", "/_all/_search?size=10000&from=0", "/_cat/indices", "/_mapping"] {
        largest = largest.max(get(ANNA, node.elastic, target).await.len());
    }
    assert!(largest < 256 * 1024, "{largest} bytes for one question");
    drop(connect(ANNA, node.redis).await);
    node.stop().await;
}
