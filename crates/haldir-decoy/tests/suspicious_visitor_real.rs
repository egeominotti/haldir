//! Somebody who has read the source of Haldir asks several nodes the same and compares: what Haldir
//! made up must not be the same everywhere. And what a visitor takes away says who they are.

mod visitor_support;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{CanaryId, Moment, reader_key_ids};
use visitor_support::mysql::Mysql;
use visitor_support::phrases::{shared, shared_numbers};
use visitor_support::postgres::Postgres;
use visitor_support::{ANNA, BEN, Node, get, http, http_engine, redis, send};

/// What the real programs say too, each found in an answer of the real one.
const REAL: &[(&str, &[&str])] = &[
    ("greeting and names of fields of Elasticsearch", &[
        "You Know, for Search", "cluster_name", "cluster_uuid", "build_flavor", "build_type", "build_hash", "build_date",
        "build_snapshot", "lucene_version", "minimum_wire_compatibility_version", "minimum_index_compatibility_version",
        "X-elastic-product: Elasticsearch", "HTTP/1.1 200 OK", "HTTP/1.1 404 Not Found", "HTTP/1.1 400 Bad Request",
        "content-type: application/json", "content-type: text/plain", "content-length: 1", "charset=UTF-8",
        "Transfer-Encoding: chunked", "Connection: close", "timed_out", "max_score", "docs.count", "docs.deleted",
        "store.size", "pri.store.size", "dataset.size", "health status index uuid pri rep docs.count docs.deleted store.size pri.store.size",
        "number_of_nodes", "number_of_data_nodes", "active_primary_shards", "active_shards", "relocating_shards",
        "initializing_shards", "unassigned_shards", "delayed_unassigned_shards", "number_of_pending_tasks",
        "number_of_in_flight_fetch", "task_max_waiting_in_queue_millis", "active_shards_percent_as_number",
        "root_cause", "index_not_found_exception", "no such index", "resource.type", "index_or_alias", "index_expression",
        "resource.id", "index_uuid",
    ]),
    ("the lists of _cat", &[
        "epoch timestamp cluster status node.total node.data shards pri relo init unassign pending_tasks max_task_wait_time active_shards_percent", "unassign.pri",
        "ip heap.percent ram.percent cpu load_1m load_5m load_15m node.role master name", "index shard prirep state docs store ip node",
        "2026-12-30T10:28:05.123Z 1", "0 2026-12-30T10:28:05Z",
    ]),
    ("the mapping that it makes for every text", &["ignore_above"]),
    ("the system of a server and names of rules of Redis", &["os:Linux 6.1.0-18-amd64 x86_64", "maxmemory_policy:allkeys-lru", "db0:keys=5,expires=1,avg_ttl=0", "used_memory_human:1.00M", "maxmemory_human:1.00G"]),
    ("errors of Redis", &[
        "WRONGTYPE Operation against a key holding the wrong kind of value", "ERR unknown command 'FOO', with args beginning with: 'bar'", "Changing directory: Permission denied",
        "ERR CONFIG SET failed (possibly related to argument 'dir') - can't set protected config",
    ]),
    ("CLIENT LIST of Redis", &[
        "id=3 addr=127.0.0.1:40000 laddr=127.0.0.1:6379 fd=8 name= age=0 idle=0 flags=N db=0 sub=0 psub=0 ssub=0 multi=-1 qbuf=26 qbuf-free=20448 argv-mem=10 multi-mem=0 rbs=1024 rbp=0 obl=0 oll=0 omem=0 tot-mem=22298 events=r cmd=client|list user=default redir=-1 resp=2",
        "id=3 addr=127.0.0.1:40000 laddr=127.0.0.1:6379 fd=8 name= age=0 idle=0 flags=N db=0 sub=0 psub=0 multi=-1 qbuf=26 qbuf-free=32742 argv-mem=10 obl=0 oll=0 omem=0 tot-mem=61466 events=r cmd=client user=default redir=-1",
    ]),
    ("columns and rights of MariaDB", &[
        "auto_increment", "BINLOG MONITOR", "GRANT SELECT", "GRANT SELECT, PROCESS, SHOW DATABASES, BINLOG MONITOR, SHOW VIEW ON *.* TO", "Grants for root@%", "Variable_name", "information_schema", "performance_schema", "mariadb.sys",
        "@@version_comment", "/var/lib/mysql",
    ]),
    ("threads that every copy of MariaDB has", &["system user", "Slave_IO", "Slave_SQL", "Waiting for master to send event", "Slave has read all relay log; waiting for more updates"]),
    ("what the visitor asked, given back", &["SHOW PROCESSLIST", "no_such_table", "inet_server_addr"]),
    ("settings that PostgreSQL names after a login", &[
        "application_name", "client_encoding", "integer_datetimes", "is_superuser", "server_encoding", "server_version", "session_authorization", "standard_conforming_strings", "Etc/UTC",
    ]),
    ("versions of PostgreSQL for Debian", &[
        "PostgreSQL 13.16 (Debian 13.16-1.pgdg120+1) on x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit", "Debian 13.16-1.pgdg120+1", "x86_64-pc-linux-gnu", "compiled by gcc", "data_directory",
    ]),
    ("roles that it makes for itself", &[
        "pg_monitor", "pg_read_all_settings", "pg_read_all_stats", "pg_stat_scan_tables", "pg_read_server_files", "pg_write_server_files", "pg_execute_server_program", "pg_signal_backend",
    ]),
    ("its directory", &["/var/lib/postgresql/data"]),
    ("what MariaDB counts and tells of each table", &[
        "Aborted_connects", "Com_select", "Max_used_connections", "Open_tables", "Opened_tables", "Slow_queries", "Threads_cached", "Threads_connected", "Threads_created", "Threads_running", "Uptime_since_flush_status",
        "Avg_row_length", "Data_length", "Max_data_length", "Index_length", "Data_free", "Create_time", "Update_time", "Check_time", "Create_options", "Max_index_length", "Row_format", "Auto_increment",
    ]),
    ("the time stamp that Beats and Logstash write into every document", &["@timestamp"]),
];

/// Numbers that stand in the answers of every real server of these versions, or that the question decides.
const REAL_NUMBERS: &[&str] = &[
    "active_shards_percent_as_number 100", "ignore_above 256", "value 10000",
    // The error about an index that is not there, whose name this test has chosen.
    "length 407", "status 404",
    // The list of the clients shows the question itself and the address of this visitor.
    "addr 127", "mem 10", "qbuf 26", "root 127",
    // How bcrypt begins, sizes of columns as programs choose them, and the main version of all these servers.
    "2a 10", "bigint 20", "decimal 10", "innodb 10", "int 11", "varchar 120", "varchar 190", "varchar 20", "varchar 24", "varchar 255", "varchar 32", "varchar 64", "varchar 80",
    "debian 13", "postgresql 13", "server_version 13",
];

/// Settings and lists of real servers, as the decoy keeps them.
const RECORDED: &[&str] = &[
    include_str!("../src/facts/redis_6_0_config.txt"), include_str!("../src/facts/redis_6_0_info.txt"), include_str!("../src/facts/redis_7_0_config.txt"), include_str!("../src/facts/redis_7_0_info.txt"),
    include_str!("../src/facts/maria_10_5.txt"), include_str!("../src/facts/maria_10_11.txt"),
];

/// The first things that scanners and attackers ask, one text for each service.
async fn first_look(node: &Node) -> [String; 4] {
    let mut elastic = String::new();
    for target in [
        "/", "/_cat/indices?v", "/_cat/indices?format=json", "/_cluster/health", "/_cat/health?v", "/_cat/nodes?v",
        "/_search", "/_search?size=100", "/_mapping", "/_aliases", "/no-such-index/_search", "/_cat/shards",
    ] {
        let (head, body) = http(ANNA, node.elastic, "GET", target, "").await;
        elastic += &format!("{head}\n{body}\n");
    }

    let mut cache = redis(ANNA, node.redis, "PING\r\nINFO\r\nCONFIG GET *\r\nCLIENT LIST\r\nDBSIZE\r\nKEYS *").await;
    let keys = redis(ANNA, node.redis, "KEYS *").await;
    for key in keys.lines().filter(|line| !line.starts_with(['*', '$'])) {
        cache += &redis(ANNA, node.redis, &format!("TYPE {key}\r\nTTL {key}\r\nGET {key}\r\nHGETALL {key}")).await;
    }
    cache += &redis(ANNA, node.redis, "FOO bar\r\nCONFIG SET dir /var/spool/cron\r\nSLAVEOF 10.0.0.1 6379\r\nMODULE LIST").await;

    let mut maria = Mysql::login(ANNA, node.mysql, "root", "").await.expect("login");
    let mut tables = maria.version.clone() + "\n";
    for query in [
        "SELECT @@version_comment LIMIT 1", "SELECT VERSION()", "SHOW DATABASES", "SELECT USER()", "SHOW VARIABLES LIKE 'version%'",
        "SHOW GRANTS", "SELECT user, host FROM mysql.user", "SELECT @@hostname, @@datadir", "SHOW PROCESSLIST", "SHOW GLOBAL STATUS LIKE '%'", 
    ] {
        tables += &maria.must(query).await.text();
    }
    let status = maria.must(&format!("SHOW TABLE STATUS FROM {}", node.company.database)).await.text();
    maria.must(&format!("USE {}", node.company.database)).await;
    assert_eq!(status, maria.must("SHOW TABLE STATUS").await.text());
    tables += &status;
    for table in maria.must("SHOW TABLES").await.first() {
        tables += &format!("{table}\n{}", maria.must(&format!("DESCRIBE {table}")).await.text());
        tables += &maria.must(&format!("SELECT * FROM {table}")).await.text();
    }
    tables += &maria.ask("SELECT * FROM no_such_table").await.expect_err("no such table");

    let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", "postgres").await.expect("login");
    let mut rows = format!("{:?}\n", pg.settings);
    for query in [
        "SELECT version()", "SELECT datname FROM pg_database", "SELECT usename, passwd FROM pg_shadow", "SELECT rolname FROM pg_roles",
        "SHOW data_directory", "SELECT inet_server_addr()",
    ] {
        rows += &pg.must(query).await.text();
    }
    let mut pg = Postgres::login(ANNA, node.postgres, "postgres", "postgres", &node.company.database).await.expect("login");
    for table in pg.must("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").await.first() {
        rows += &format!("{table}\n{}", pg.must(&format!("SELECT * FROM {table}")).await.text());
    }
    [elastic, cache, tables, rows]
}

#[tokio::test(flavor = "multi_thread")]
async fn what_haldir_made_up_is_not_the_same_on_most_nodes() {
    let nodes: Vec<Node> = (0..8).map(Node::number).collect();
    let mut answers: [Vec<String>; 4] = Default::default();
    for node in &nodes {
        for (all, answer) in answers.iter_mut().zip(first_look(node).await) {
            all.push(answer);
        }
    }
    let mut found = Vec::new();
    for (service, answers) in ["elasticsearch", "redis", "mysql", "postgres"].into_iter().zip(&answers) {
        let kinds: BTreeSet<_> = answers.iter().collect();
        assert_eq!(kinds.len(), nodes.len(), "{service}: two nodes answer the same");
        assert!(!answers.concat().to_ascii_lowercase().contains("haldir"), "{service} names the product");
        // The clock of Redis is the time, so all of them tell the same one.
        found.extend(shared_numbers(answers, REAL_NUMBERS, RECORDED).into_iter().filter(|number| !number.starts_with("lru_clock ")).map(|number| format!("{service}, a number: {number}")));
        found.extend(shared(answers, REAL, RECORDED).into_iter().map(|phrase| format!("{service}: {phrase}")));
    }
    assert!(found.is_empty(), "on most nodes, and in no list of what the real program says:\n{}", found.join("\n"));
    for node in nodes {
        node.stop().await;
    }
}

/// What one number says about another gives a node away too, and so does a clock whose last digits stand still.
#[tokio::test(flavor = "multi_thread")]
async fn the_counters_of_redis_follow_the_node() {
    let mut all: [BTreeSet<u64>; 4] = Default::default();
    for number in 0..8 {
        let node = Node::number(number);
        let info = redis(ANNA, node.redis, "INFO").await;
        let value = |name: &str| info.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(':')?.parse::<u64>().ok()).unwrap_or_else(|| panic!("{name}: {info}"));
        let commands = value("total_commands_processed").max(1);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("time").as_secs();
        let elapsed = now - value("rdb_last_save_time");
        all[0].insert(value("total_net_input_bytes") / commands);
        all[1].insert(value("total_net_output_bytes") / commands);
        all[2].insert(value("uptime_in_seconds") * 10 / value("expire_cycle_cpu_milliseconds").max(1));
        all[3].insert(elapsed * 10 / value("rdb_changes_since_last_save").max(1));
        node.stop().await;
    }
    assert!(all.iter().all(|kinds| kinds.len() >= 6), "{all:?}");

    let node = Node::number(0);
    let mut ends = BTreeSet::new();
    for _ in 0..8 {
        let time = redis(ANNA, node.redis, "TIME").await;
        ends.insert(time.trim_end().chars().rev().take(3).collect::<String>());
    }
    assert!(ends.len() >= 4, "{ends:?}");
    node.stop().await;
}

/// `2026-12-30 10:28:05`, `2026-12-30T10:28:05Z`, `2026.12.30` and numbers of milliseconds and seconds.
fn dates(text: &str) -> Vec<(String, u64)> {
    let mut found = Vec::new();
    for at in text.char_indices().map(|(at, _)| at) {
        let digits = |from: usize, len: usize| -> Option<u64> {
            let part = text.get(at + from..at + from + len)?;
            part.bytes().all(|byte| byte.is_ascii_digit()).then(|| part.parse().ok()).flatten()
        };
        let sign = |from: usize| text.get(at + from..at + from + 1);
        if at > 0 && text.as_bytes()[at - 1].is_ascii_alphanumeric() { continue; }
        if let (Some(year), Some(month), Some(day), Some(first), Some(second)) = (digits(0, 4), digits(5, 2), digits(8, 2), sign(4), sign(7)) {
            if first != second || !matches!(first, "-" | ".") || !(1970..2200).contains(&year) || !(1..=12).contains(&month) { continue; }
            // How often a day comes back is a question for the calendar, so ask the one that writes the dates.
            let whole = format!("{year:04}-{month:02}-{day:02}");
            let Some(midnight) = (0..84_000).map(|days| Moment::at(days * 86_400)).find(|then| then.day() == whole) else { continue };
            let clock = match (digits(11, 2), digits(14, 2), digits(17, 2)) {
                (Some(h), Some(m), Some(s)) if sign(13) == Some(":") => h * 3600 + m * 60 + s,
                _ => 0,
            };
            found.push((text[at..].chars().take(20).collect(), midnight.secs() + clock));
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn no_date_lies_in_the_future() {
    let mut seen = 0;
    for number in 20..23 {
        let node = Node::number(number);
        let answers = first_look(&node).await;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs();
        for (text, date) in answers.iter().flat_map(|answer| dates(answer)) {
            assert!(date <= now, "{text} lies {} hours ahead", (date - now) / 3600);
            // Builds and rows of a company that exists for some years.
            assert!(date > now - 9 * 365 * 86_400, "{text} is long ago");
            seen += 1;
        }
        node.stop().await;
    }
    assert!(seen > 60, "only {seen} dates");
}

/// All keys that a visitor finds, in each service.
async fn loot(node: &Node, visitor: Ipv4Addr) -> [String; 4] {
    let names = redis(visitor, node.redis, "KEYS *").await;
    let mut cache = String::new();
    for key in names.lines().filter(|line| !line.starts_with(['*', '$'])) {
        cache += &redis(visitor, node.redis, &format!("GET {key}\r\nHGETALL {key}")).await;
    }
    let mut maria = Mysql::login(visitor, node.mysql, "root", "").await.expect("login");
    maria.must(&format!("USE {}", node.company.database)).await;
    let mut mysql = String::new();
    for table in maria.must("SHOW TABLES").await.first() {
        mysql += &maria.must(&format!("SELECT * FROM {table}")).await.text();
    }
    let mut pg = Postgres::login(visitor, node.postgres, "postgres", "postgres", &node.company.database).await.expect("login");
    let mut postgres = String::new();
    for table in pg.must("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").await.first() {
        postgres += &pg.must(&format!("SELECT * FROM {table}")).await.text();
    }
    let mut search = String::new();
    for index in get(visitor, node.elastic, "/_cat/indices?h=index").await.lines() {
        search += &get(visitor, node.elastic, &format!("/{index}/_search?size=50")).await;
    }
    [cache, mysql, postgres, search]
}

#[tokio::test(flavor = "multi_thread")]
async fn each_visitor_gets_keys_of_their_own_and_the_http_side_knows_them() {
    let node = Node::number(30);
    let (anna, again, ben) = (loot(&node, ANNA).await, loot(&node, ANNA).await, loot(&node, BEN).await);
    let engine = http_engine(&node.secret);
    for (visitor, other, found) in [(ANNA, BEN, &anna), (ANNA, BEN, &again), (BEN, ANNA, &ben)] {
        let (keys, others) = (node.keys_of(visitor), node.keys_of(other));
        for (service, text) in ["redis", "mysql", "postgres", "elasticsearch"].into_iter().zip(found) {
            for key in [&keys.aws_key_id, &keys.aws_secret, &keys.bearer, &keys.api_key] {
                assert!(text.contains(key.as_str()), "{visitor} does not find {key} in {service}: {text}");
            }
            for key in [&others.aws_key_id, &others.aws_secret, &others.bearer, &others.api_key] {
                assert!(!text.contains(key.as_str()), "{visitor} finds the key of {other} in {service}");
            }
            assert_eq!(text.matches("AKIA").count(), text.matches(keys.aws_key_id.as_str()).count(), "{service}: another AWS key");
        }
        let ids = reader_key_ids(&node.secret, IpAddr::V4(visitor));
        let sigv4 = format!("AWS4-HMAC-SHA256 Credential={}/20261230/{}/s3/aws4_request", keys.aws_key_id, node.company.region);
        for (header, id) in [(sigv4, ids[0]), (format!("Bearer {}", keys.bearer), ids[1]), (format!("Bearer {}", keys.api_key), ids[2])] {
            let hit = engine.scan_http_headers_and_uri_iter("/", None, [("authorization", header.as_str())]);
            assert_eq!(hit.map(|hit| hit.canary_id), Some(id), "{header}");
        }
    }
    node.stop().await;
}

/// `haldir top` says who took a key, so it must be said of those who saw one, and of nobody else.
#[tokio::test(flavor = "multi_thread")]
async fn an_event_says_which_keys_the_visitor_was_shown() {
    let node = Node::number(31);
    let events = async |what: &str| {
        let all = node.store.load_events_async(None, 0, 500).await.expect("events").events;
        let of = |event: &haldir_storage::SavedEvent| event.record.reason.contains(what);
        all.into_iter().filter(of).map(|event| (event.record.canary_id, event.given_keys)).collect::<Vec<_>>()
    };
    let stolen = loot(&node, BEN).await;
    let (keys, ids) = (node.keys_of(BEN), reader_key_ids(&node.secret, IpAddr::V4(BEN)));
    // The last answer is written down after it was given.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    for (service, stolen) in ["redis", "mysql", "postgres", "elasticsearch"].into_iter().zip(&stolen) {
        let is_there = [stolen.contains(&keys.aws_key_id) || stolen.contains(&keys.aws_secret), stolen.contains(&keys.bearer), stolen.contains(&keys.api_key)];
        let mut given: Vec<CanaryId> = ids.iter().zip(is_there).filter(|(_, is_there)| *is_there).map(|(id, _)| *id).collect();
        given.sort();
        let events = events(&format!(":{service}:")).await;
        let (with, without): (Vec<_>, Vec<_>) = events.into_iter().partition(|(_, keys)| !keys.is_empty());
        assert!(!with.is_empty(), "{service}: nobody was given a key");
        let mut named = Vec::new();
        for (canary, keys) in with {
            assert!(canary.is_some_and(|id: CanaryId| keys.contains(&id)), "{service}: {canary:?}");
            named.extend(keys);
        }
        named.sort();
        named.dedup();
        assert_eq!(named, given, "{service}");
        assert!(without.iter().all(|(canary, _)| canary.is_some_and(|id| !ids.contains(&id))), "{service}");
        assert!(service == "elasticsearch" || !without.is_empty(), "{service}: a login or a list of names holds no key");
    }
    let _ = (redis(ANNA, node.redis, "INFO").await, get(ANNA, node.elastic, "/").await);
    for what in ["redis:info", "elasticsearch:root"] {
        assert!(events(what).await.iter().all(|(_, keys)| keys.is_empty()), "{what} shows no key");
    }
    node.stop().await;
}

/// A new configuration brings a new engine, which knows nothing of the invented account.
#[tokio::test(flavor = "multi_thread")]
async fn keys_stay_the_same_after_a_reload() {
    let node = Node::number(32);
    let before = loot(&node, ANNA).await;
    node.reload.apply(node.config.clone(), haldir_core::CanaryEngine::new(visitor_support::keyring(), Vec::new()));
    let after = loot(&node, ANNA).await;
    let key = node.keys_of(ANNA).aws_key_id;
    for (before, after) in before.iter().zip(&after) {
        assert!(before.contains(&key) && after.contains(&key));
    }
    node.stop().await;
}

/// Older versions gave the same keys to everybody. Whoever still has one is recognised.
#[tokio::test(flavor = "multi_thread")]
async fn keys_of_older_versions_are_still_known() {
    let node = Node::number(33);
    let mut engine = haldir_core::CanaryEngine::new(visitor_support::keyring(), Vec::new());
    let old = haldir_decoy::register_decoy_canaries(&mut engine, &node.secret);
    engine.set_aws_account(node.company.account);
    for canaries in [&old.redis, &old.mysql, &old.postgres, &old.elastic] {
        let sigv4 = format!("AWS4-HMAC-SHA256 Credential={}/20261230/us-east-1/s3/aws4_request", canaries.aws_canary.token);
        for header in [sigv4, format!("Bearer {}", canaries.bearer_token), format!("Bearer {}", canaries.api_key)] {
            let hit = engine.scan_http_headers_and_uri_iter("/", None, [("authorization", header.as_str())]);
            assert_eq!(hit.map(|hit| hit.canary_id), Some(canaries.canary_id), "{header}");
        }
    }
    node.stop().await;
}

/// `nmap -sV` and masscan send these, whatever listens.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_scanner_sees_the_programs() {
    let node = Node::number(34);
    // The unknown protocol version is the first question of nmap, and the line number in the answer tells the version.
    let smb = b"\0\0\0\xa4\xffSMBr\0\0\0\0\x08\x01@\0\0\0\0\0\0\0\0\0\0\0\0\0\0@\x06\0\0\x01\0\0\x81\0\x02PC NETWORK PROGRAM 1.0\0";
    let mut probe = smb.to_vec();
    probe.resize(168, 0);
    let answer = String::from_utf8_lossy(&send(ANNA, node.postgres, &probe).await).into_owned();
    assert!(answer.starts_with('E') && answer.contains("C0A000\0Munsupported frontend protocol 65363.19778: server supports 2.0 to 3.0\0Fpostmaster.c\0L"), "{answer:?}");
    assert!(send(ANNA, node.postgres, b"GET / HTTP/1.0\r\n\r\n").await.is_empty());
    assert_eq!(send(ANNA, node.postgres, &[0, 0, 0, 8, 4, 210, 22, 47]).await, b"N", "no TLS");
    assert_eq!(send(ANNA, node.postgres, &[0, 0, 0, 8, 4, 210, 22, 48]).await, b"G", "no GSS either");

    let greeting = send(ANNA, node.mysql, b"").await;
    let text = String::from_utf8_lossy(&greeting).into_owned();
    assert!(greeting[4] == 10 && text.contains("-MariaDB-0+deb1") && text.ends_with("mysql_native_password\0"), "{text:?}");
    let http = send(ANNA, node.mysql, b"GET / HTTP/1.0\r\n\r\n").await;
    assert!(http.ends_with(b"\xff\x84\x04#08S01Got packets out of order"), "{:?}", String::from_utf8_lossy(&http));

    assert!(send(ANNA, node.redis, b"GET / HTTP/1.0\r\n\r\n").await.is_empty());
    let answer = String::from_utf8_lossy(&send(ANNA, node.elastic, b"GET / HTTP/1.0\r\n\r\n").await).into_owned();
    assert!(answer.starts_with("HTTP/1.0 200 OK\r\nX-elastic-product: Elasticsearch\r\ncontent-type: application/json"), "{answer}");
    node.stop().await;
}
