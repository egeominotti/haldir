use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{CanaryEngine, DecoyServicesConfig, HaldirConfig, KeyRing};
use haldir_decoy::fuzz_api::{fuzz_parse_elastic_bytes, fuzz_parse_mysql_bytes, fuzz_parse_postgres_bytes, fuzz_parse_redis_bytes};
use haldir_decoy::{DecoyDeps, HaldirDecoyServer};
use haldir_enforce::BanTable;
use haldir_storage::SqliteStore;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRunner};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

const IO_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_READ_BYTES: usize = 8192;

fn contains_haldir_ci(bytes: &[u8]) -> bool {
    bytes.windows(6).any(|w| w.eq_ignore_ascii_case(b"haldir"))
}

fn malformed_payload_strategy() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..384),
        prop::sample::select(vec![
            b"".to_vec(),
            b"*-1\r\n".to_vec(),
            b"*999999\r\n$4\r\nPING\r\n".to_vec(),
            b"*1\r\n$999999\r\npartial".to_vec(),
            b"*2\r\n$3\r\nGET\r\n$5\r\nabcde\x00\x00".to_vec(),
            b"\xff\xfe\xfd\x00\r\n".to_vec(),
            b"\xff\xff\xff\x00\x03SELECT 1".to_vec(),
            b"\x01\x00\x00\x01".to_vec(),
            b"\x04\x00\x00\x01\x03ab".to_vec(),
            b"GET /\x00 HTTP/1.1\r\n\r\n".to_vec(),
            b"POST /_search\r\n".to_vec(),
            vec![b'A'; 4200],
        ]),
    ]
    .prop_filter("input must not echo brand string via Redis PING <arg>", |p| {
        !contains_haldir_ci(p)
    })
}

async fn send_and_collect(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let Ok(Ok(mut stream)) = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr)).await else {
        panic!("decoy listener {addr} failed to accept connection during fuzzing");
    };
    let _ = tokio::time::timeout(IO_TIMEOUT, async {
        let _ = stream.write_all(payload).await;
        let _ = stream.shutdown().await;
    })
    .await;

    let mut out = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    let _ = tokio::time::timeout(IO_TIMEOUT, async {
        while out.len() < MAX_READ_BYTES {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let take = n.min(MAX_READ_BYTES - out.len());
                    out.extend_from_slice(&chunk[..take]);
                }
            }
        }
    })
    .await;
    out
}

async fn assert_redis_healthy(addr: SocketAddr) {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .expect("redis connect timeout")
        .expect("redis connect");
    stream.write_all(b"PING\r\nQUIT\r\n").await.expect("redis write");
    stream.shutdown().await.expect("redis shutdown");
    let mut buf = Vec::new();
    tokio::time::timeout(IO_TIMEOUT, stream.read_to_end(&mut buf))
        .await
        .expect("redis read timeout")
        .expect("redis read");
    assert!(
        buf.starts_with(b"+PONG\r\n"),
        "expected Redis +PONG after fuzzing, got: {:?}",
        String::from_utf8_lossy(&buf)
    );
    assert!(!contains_haldir_ci(&buf), "Redis response leaked brand string");
}

async fn assert_mysql_healthy(addr: SocketAddr) {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .expect("mysql connect timeout")
        .expect("mysql connect");
    let mut hdr = [0u8; 4];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut hdr))
        .await
        .expect("mysql hdr timeout")
        .expect("mysql hdr");
    let len = usize::from(hdr[0]) | (usize::from(hdr[1]) << 8) | (usize::from(hdr[2]) << 16);
    let mut payload = vec![0u8; len];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut payload))
        .await
        .expect("mysql payload timeout")
        .expect("mysql payload");
    assert_eq!(hdr[3], 0, "expected MySQL handshake seq 0");
    assert_eq!(payload.first(), Some(&0x0a), "expected MySQL protocol v10");
    assert!(!contains_haldir_ci(&payload), "MySQL handshake leaked brand string");
}

async fn assert_elastic_healthy(addr: SocketAddr) {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .expect("elastic connect timeout")
        .expect("elastic connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("elastic write");
    stream.shutdown().await.expect("elastic shutdown");
    let mut buf = Vec::new();
    tokio::time::timeout(IO_TIMEOUT, stream.read_to_end(&mut buf))
        .await
        .expect("elastic read timeout")
        .expect("elastic read");
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected ES response: {text:?}");
    assert!(text.contains("You Know, for Search"), "missing ES tagline: {text:?}");
    assert!(!contains_haldir_ci(&buf), "Elasticsearch response leaked brand string");
}

#[test]
fn prop_decoy_tcp_parsers_survive_arbitrary_malformed_bytes_without_brand_leak() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("decoy_fuzz.db")).expect("sqlite open");
    let cfg = HaldirConfig {
        shadow_mode: true,
        decoy_services: DecoyServicesConfig {
            enabled: true,
            redis_listen_addr: Some("127.0.0.1:0".to_owned()),
            mysql_listen_addr: Some("127.0.0.1:0".to_owned()),
            postgres_listen_addr: Some("127.0.0.1:0".to_owned()),
            elasticsearch_listen_addr: Some("127.0.0.1:0".to_owned()),
            max_connections: 128,
            max_connections_per_ip: 64,
            idle_timeout_secs: 1,
        },
        ..HaldirConfig::default()
    };

    let ban_table = Arc::new(BanTable::new(cfg.allowlist_cidrs.clone()));
    let keyring = KeyRing::new(1, [0x42u8; 32], Vec::new());
    let server = HaldirDecoyServer::bind(
        cfg,
        DecoyDeps {
            ban_table,
            canary_engine: Arc::new(CanaryEngine::new(keyring, Vec::new())),
            store: Some(store),
            node_secret: [0x77u8; 32],
        },
    )
    .expect("bind decoy server");

    let redis_addr = server.redis_addr().expect("redis addr");
    let mysql_addr = server.mysql_addr().expect("mysql addr");
    let elastic_addr = server.elasticsearch_addr().expect("elastic addr");

    let (tx, rx) = watch::channel(false);
    let server_handle = rt.spawn(async move {
        server.serve(rx).await.expect("serve decoy");
    });

    let mut runner = TestRunner::new(ProptestConfig::with_cases(24));
    let strat = (
        malformed_payload_strategy(),
        malformed_payload_strategy(),
        malformed_payload_strategy(),
    );

    runner
        .run(&strat, |(redis_payload, mysql_payload, elastic_payload)| {
            rt.block_on(async {
                let (r_out, m_out, e_out) = tokio::join!(
                    send_and_collect(redis_addr, &redis_payload),
                    send_and_collect(mysql_addr, &mysql_payload),
                    send_and_collect(elastic_addr, &elastic_payload),
                );
                assert!(
                    !contains_haldir_ci(&r_out),
                    "Redis leaked brand string on malformed input: {:?}",
                    String::from_utf8_lossy(&r_out)
                );
                assert!(
                    !contains_haldir_ci(&m_out),
                    "MySQL leaked brand string on malformed input: {:?}",
                    String::from_utf8_lossy(&m_out)
                );
                assert!(
                    !contains_haldir_ci(&e_out),
                    "Elasticsearch leaked brand string on malformed input: {:?}",
                    String::from_utf8_lossy(&e_out)
                );
            });
            Ok(())
        })
        .expect("decoy parser proptest must pass");

    // Server must remain completely healthy and responsive after all malformed inputs.
    rt.block_on(async {
        assert_redis_healthy(redis_addr).await;
        assert_mysql_healthy(mysql_addr).await;
        assert_elastic_healthy(elastic_addr).await;
        let _ = tx.send(true);
        server_handle.await.expect("decoy server graceful shutdown");
    });
}

/// Parts of questions that are understood. Random bytes would not get beyond the first word.
const WORDS: &[&str] = &[
    "SELECT", "SELECT", "SELECT", "*", "FROM", "WHERE", "ORDER BY", "DESC", "LIMIT", "OFFSET", "DISTINCT", "AS", "AND", "OR", "NOT", "IN (", "BETWEEN", "LIKE", "IS NULL", "CASE", "WHEN", "THEN", "ELSE", "END",
    "(", ")", ")", ",", ",", ";", "=", "<>", "<", ">=", "+", "-", "*", "/", "%", "DIV", "MOD", "||", "::", "::int", "::text", ".", "~", "1", "0", "-1", "2.5", "9223372036854775807", "99999999999999999999", "'a'", "''", "'%'", "'5'",
    "'\u{130}\u{df}'", "NULL", "TRUE", "@@version", "@@wsrep_on", "@x", "name", "setting", "table_name", "user", "x",
    "information_schema.tables", "information_schema.columns", "information_schema.global_variables", "mysql.user", "pg_settings", "pg_class", "pg_database", "pg_shadow", "pg_roles", "dual",
    "concat(", "replace(", "repeat(", "substr(", "left(", "right(", "hex(", "reverse(", "lower(", "length(", "md5(", "count(*)", "count(", "max(", "min(", "sum(", "group_concat(", "string_agg(", "array_agg(", "array_to_string(",
    "coalesce(", "if(", "cast(", "extractvalue(", "sleep(", "pg_sleep(", "benchmark(", "current_setting(", "pg_get_userbyid(", "pg_size_pretty(", "to_regclass(", "abs(", "lpad(", "version()", "database()", "now()",
    "SHOW", "TABLES", "DATABASES", "VARIABLES", "STATUS", "GLOBAL", "TABLE STATUS", "PROCESSLIST", "DESCRIBE", "USE", "SET", "TABLE", "COPY", "TO STDOUT", "BEGIN", "COMMIT", "ROLLBACK", "EXPLAIN", "PREPARE", "GROUP BY", "UNION", "JOIN", "ON",
];
const COMMANDS: &[&str] = &[
    "GET", "SET", "SETEX", "PSETEX", "GETSET", "EXPIRE", "PEXPIRE", "TTL", "PERSIST", "HSET", "HMSET", "HGETALL", "HMGET", "KEYS", "SCAN", "CONFIG", "CLIENT", "HELLO", "INFO", "MULTI", "EXEC", "DISCARD", "INCR", "APPEND", "MGET", "DEL",
    "RENAME", "TYPE", "SELECT", "AUTH", "SLAVEOF", "DEBUG", "MEMORY", "OBJECT", "ACL", "LIST", "REWRITE", "RESETSTAT", "EX", "PX", "NX", "XX", "GT", "LT", "KEEPTTL", "MATCH", "COUNT", "a", "b", "*", "?*", "[a-z]*", "[^", "\\", "0", "1", "-1", "3",
    "9223372036854775807", "\"a b\"", "\"", "\r\n", "\r\n", "\r\n", "\r\n", "\r\n",
];
const REQUESTS: &[&str] = &[
    "GET ", "POST ", "HEAD ", "PUT ", "/", "/_search", "/_cat/indices", "/_cat/nodes", "/_mapping", "/_cluster/health", "?", "&", "size=5", "from=2", "q=level:error", "sort=@timestamp:desc", "format=json", "v", "pretty", "h=index", "=", ",", "%41", "%",
    " HTTP/1.1\r\n", " HTTP/1.0\r\n", "Host: a\r\n", "User-Agent: Mozilla/5.0\r\n", "Content-Type: application/json\r\n", "Content-Length: 30\r\n", "Transfer-Encoding: chunked\r\n", "\r\n", "\r\n",
    "{\"query\":", "{\"match\":{\"message\":\"a\"}}", "{\"bool\":{\"should\":[", "{\"match_all\":{}}", "]}}", "}", "\"size\":", "5", "a\r\n", "0\r\n",
];

fn some_of(words: &'static [&'static str], between: &'static str) -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(words), 1..40).prop_map(move |words| words.join(between))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, ..ProptestConfig::default() })]

    /// The code behind the connection, as `fuzz/` calls it: whatever is asked, there is an answer, and never a long one.
    #[test]
    fn questions_made_of_real_words_are_answered(question in some_of(WORDS, " "), commands in some_of(COMMANDS, " "), request in some_of(REQUESTS, "")) {
        const LONGEST: usize = 600_000;
        let mut mysql = (question.len() as u32 + 1).to_le_bytes()[..3].to_vec();
        mysql.extend_from_slice(&[0, 3]);
        mysql.extend_from_slice(question.as_bytes());
        let size = fuzz_parse_mysql_bytes(&mysql);
        prop_assert!((1..LONGEST).contains(&size), "MariaDB, {} bytes: {}", size, question);

        let mut postgres = b"\0\0\0\x08\0\x03\0\0Q".to_vec();
        postgres.extend_from_slice(&(question.len() as u32 + 5).to_be_bytes());
        postgres.extend_from_slice(question.as_bytes());
        postgres.push(0);
        let size = fuzz_parse_postgres_bytes(&postgres);
        prop_assert!((1..LONGEST).contains(&size), "PostgreSQL, {} bytes: {}", size, question);

        prop_assert!(fuzz_parse_redis_bytes(commands.as_bytes()) < 8 * LONGEST, "Redis: {}", commands);
        prop_assert!(fuzz_parse_elastic_bytes(request.as_bytes()) < 8 * LONGEST, "Elasticsearch: {}", request);
    }

    #[test]
    fn any_bytes_are_read(data in prop::collection::vec(any::<u8>(), 0..600)) {
        fuzz_parse_redis_bytes(&data);
        fuzz_parse_mysql_bytes(&data);
        fuzz_parse_postgres_bytes(&data);
        fuzz_parse_elastic_bytes(&data);
    }
}
