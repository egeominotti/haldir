use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryKind, ContainmentState,
    DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE, EnforcementAction, HaldirConfig,
    KeyRing, KillChainLayer, correlate_audit_records,
};
use haldir_decoy::{DecoyDeps, DecoyError, HaldirDecoyServer};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_storage::SqliteStore;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
}

fn test_keyring() -> KeyRing {
    KeyRing::new(1, [0x42u8; 32], Vec::new())
}

fn base_decoy_config(redis: bool, mysql: bool, elastic: bool) -> HaldirConfig {
    HaldirConfig {
        shadow_mode: false,
        // The clients of these tests come from loopback, and by default a proxy is expected there.
        trusted_proxies: Vec::new(),
        decoy_services: haldir_core::DecoyServicesConfig {
            enabled: true,
            redis_listen_addr: redis.then(|| "127.0.0.1:0".to_owned()),
            mysql_listen_addr: mysql.then(|| "127.0.0.1:0".to_owned()),
            postgres_listen_addr: None,
            elasticsearch_listen_addr: elastic.then(|| "127.0.0.1:0".to_owned()),
            max_connections: 32,
            max_connections_per_ip: 8,
            idle_timeout_secs: 5,
        },
        ..HaldirConfig::default()
    }
}

struct TestHarness {
    _dir: TempDir,
    store: SqliteStore,
    ban_table: Arc<BanTable>,
    engine: Arc<CanaryEngine>,
    redis_addr: Option<SocketAddr>,
    mysql_addr: Option<SocketAddr>,
    postgres_addr: Option<SocketAddr>,
    elastic_addr: Option<SocketAddr>,
    tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

fn spawn_test_server(cfg: HaldirConfig) -> TestHarness {
    spawn_test_server_with_secret(cfg, [0x99u8; 32])
}

fn spawn_test_server_with_secret(cfg: HaldirConfig, node_secret: [u8; 32]) -> TestHarness {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("decoy.db")).expect("sqlite open");
    let ban_table = Arc::new(BanTable::new(cfg.allowlist_cidrs.clone()));
    let initial_engine = Arc::new(CanaryEngine::new(test_keyring(), Vec::new()));
    let server = HaldirDecoyServer::bind(
        cfg,
        DecoyDeps {
            ban_table: Arc::clone(&ban_table),
            canary_engine: initial_engine,
            store: Some(store.clone()),
            node_secret,
        },
    )
    .expect("bind decoy server");
    let engine = server.canary_engine();
    let redis_addr = server.redis_addr();
    let mysql_addr = server.mysql_addr();
    let postgres_addr = server.postgres_addr();
    let elastic_addr = server.elasticsearch_addr();
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        server.serve(rx).await.expect("serve decoy");
    });
    TestHarness {
        _dir: dir,
        store,
        ban_table,
        engine,
        redis_addr,
        mysql_addr,
        postgres_addr,
        elastic_addr,
        tx,
        handle,
    }
}

async fn read_resp_bulk(reader: &mut BufReader<tokio::net::tcp::ReadHalf<'_>>) -> String {
    let mut header = String::new();
    reader.read_line(&mut header).await.expect("bulk header");
    assert!(header.starts_with('$'), "expected bulk header, got: {header:?}");
    let len: usize = header[1..].trim().parse().expect("bulk len");
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.expect("bulk body");
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await.expect("bulk crlf");
    assert_eq!(&crlf, b"\r\n");
    String::from_utf8(buf).expect("utf8 bulk")
}

async fn read_mysql_pkt(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.expect("mysql hdr");
    let len = usize::from(hdr[0]) | (usize::from(hdr[1]) << 8) | (usize::from(hdr[2]) << 16);
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.expect("mysql payload");
    (hdr[3], payload)
}

async fn write_mysql_pkt(stream: &mut TcpStream, seq: u8, payload: &[u8]) {
    let len = payload.len();
    let hdr = [
        (len & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        ((len >> 16) & 0xff) as u8,
        seq,
    ];
    stream.write_all(&hdr).await.expect("write mysql hdr");
    stream.write_all(payload).await.expect("write mysql payload");
    stream.flush().await.expect("flush mysql");
}

fn parse_lenenc_row(mut slice: &[u8]) -> Vec<String> {
    let mut cells = Vec::new();
    while !slice.is_empty() {
        let len = match slice[0] {
            n if n < 251 => {
                slice = &slice[1..];
                usize::from(n)
            }
            0xfc => {
                let n = u16::from_le_bytes([slice[1], slice[2]]);
                slice = &slice[3..];
                usize::from(n)
            }
            other => panic!("unexpected lenenc byte: {other:#x}"),
        };
        cells.push(String::from_utf8(slice[..len].to_vec()).expect("utf8 cell"));
        slice = &slice[len..];
    }
    cells
}

async fn read_mysql_resultset(stream: &mut TcpStream) -> Vec<Vec<String>> {
    let (_seq, col_count_pkt) = read_mysql_pkt(stream).await;
    let col_count = usize::from(col_count_pkt[0]);
    for _ in 0..col_count {
        let _ = read_mysql_pkt(stream).await;
    }
    let (_seq, eof1) = read_mysql_pkt(stream).await;
    assert_eq!(eof1[0], 0xfe, "expected first EOF packet");

    let mut rows = Vec::new();
    loop {
        let (_seq, pkt) = read_mysql_pkt(stream).await;
        if pkt.first() == Some(&0xfe) && pkt.len() <= 5 {
            break;
        }
        rows.push(parse_lenenc_row(&pkt));
    }
    rows
}

async fn http_request(addr: SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect elastic");
    stream.write_all(req.as_bytes()).await.expect("write http");
    stream.flush().await.expect("flush http");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read http");
    String::from_utf8(resp).expect("utf8 http")
}

#[tokio::test]
async fn test_redis_decoy_real_tcp_canaries_and_sqlite_persistence() {
    let cfg = base_decoy_config(true, false, false);
    let h = spawn_test_server(cfg);
    let (store, ban_table, engine, addr) = (h.store, h.ban_table, h.engine, h.redis_addr.expect("redis bound"));

    let mut wire_log = String::new();
    let mut stream = TcpStream::connect(addr).await.expect("connect redis");
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);

    // 1. Inline PING
    write_half.write_all(b"PING\r\n").await.expect("write ping");
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("read pong");
    assert_eq!(line, "+PONG\r\n");
    wire_log.push_str(&line);

    // 2. RESP array INFO
    write_half.write_all(b"*1\r\n$4\r\nINFO\r\n").await.expect("write info");
    let info_body = read_resp_bulk(&mut reader).await;
    assert!(info_body.contains("redis_version:7.2.4"));
    assert!(info_body.contains("db0:keys=4"));
    wire_log.push_str(&info_body);

    // 3. Inline KEYS *
    write_half.write_all(b"KEYS *\r\n").await.expect("write keys");
    line.clear();
    reader.read_line(&mut line).await.expect("keys array hdr");
    assert_eq!(line, "*4\r\n");
    let mut keys = Vec::new();
    for _ in 0..4 {
        let k = read_resp_bulk(&mut reader).await;
        wire_log.push_str(&k);
        keys.push(k);
    }
    assert_eq!(keys, vec!["config:prod", "aws:credentials", "session:admin", "db:primary"]);

    // 4. RESP array GET aws:credentials
    write_half
        .write_all(b"*2\r\n$3\r\nGET\r\n$15\r\naws:credentials\r\n")
        .await
        .expect("write get aws");
    let aws_body = read_resp_bulk(&mut reader).await;
    wire_log.push_str(&aws_body);
    let aws_json: Value = serde_json::from_str(&aws_body).expect("aws json");
    let akia = aws_json["aws_access_key_id"].as_str().expect("akia");
    assert!(akia.starts_with("AKIA"));
    let sigv4 = format!("AWS4-HMAC-SHA256 Credential={akia}/20261220/us-east-1/s3/aws4_request");
    let aws_match = engine
        .scan_http_headers_and_uri_iter("/", None, [("authorization", sigv4.as_str())])
        .expect("AKIA must verify in CanaryEngine");
    assert_eq!(aws_match.kind, CanaryKind::AwsAccessKey);

    // 5. Inline GET config:prod -> live ApiKey
    write_half.write_all(b"GET config:prod\r\n").await.expect("write get config");
    let cfg_body = read_resp_bulk(&mut reader).await;
    wire_log.push_str(&cfg_body);
    let cfg_json: Value = serde_json::from_str(&cfg_body).expect("config json");
    let api_key = cfg_json["api_key"].as_str().expect("api_key");
    assert_eq!(
        engine.verify_stateless(CanaryKind::ApiKey, api_key, DEFAULT_HTTP_API_KEY_SCOPE),
        Some(aws_match.canary_id)
    );

    // 6. Inline GET session:admin -> live BearerToken
    write_half.write_all(b"GET session:admin\r\n").await.expect("write get session");
    let sess_body = read_resp_bulk(&mut reader).await;
    wire_log.push_str(&sess_body);
    let sess_json: Value = serde_json::from_str(&sess_body).expect("session json");
    let bearer = sess_json["bearer_token"].as_str().expect("bearer");
    assert_eq!(
        engine.verify_stateless(CanaryKind::BearerToken, bearer, DEFAULT_HTTP_BEARER_SCOPE),
        Some(aws_match.canary_id)
    );

    // 7. Inline GET db:primary -> Postgres DSN containing tracked canary password
    write_half.write_all(b"GET db:primary\r\n").await.expect("write get db");
    let dsn = read_resp_bulk(&mut reader).await;
    wire_log.push_str(&dsn);
    assert!(dsn.starts_with("postgres://billing_ro:"));
    assert!(dsn.contains(api_key));

    // 8. Inline QUIT
    write_half.write_all(b"QUIT\r\n").await.expect("write quit");
    line.clear();
    reader.read_line(&mut line).await.expect("read quit ok");
    assert_eq!(line, "+OK\r\n");
    drop(stream);

    // Stealth check: ZERO "haldir" strings anywhere on wire.
    assert!(!wire_log.to_ascii_lowercase().contains("haldir"), "leaked brand name: {wire_log}");

    // BanTable & SQLite WAL checks: 1st session -> Tarpit + single outbox row (no spam).
    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(ban_table.check(&actor, None, now_ms()), BanVerdict::Tarpit);
    let outbox = store.claim_pending_outbox_async(now_ms() + 1000, 16).await.expect("outbox");
    assert_eq!(outbox.len(), 1, "expected exactly 1 enforcement row for single Redis session");
    let audits = store.list_audit_events_async(32).await.expect("audits");
    assert!(audits.len() >= 8);
    assert!(audits.iter().all(|a| a.decision == "decoy_service"));
    assert!(audits.iter().any(|a| a.reason == "decoy_service:redis:get:aws:credentials"));

    // Second connection from same IP escalates Tarpit -> Drop.
    let mut s2 = TcpStream::connect(addr).await.expect("reconnect redis");
    s2.write_all(b"PING\r\nQUIT\r\n").await.expect("ping2");
    let mut sink = Vec::new();
    let _ = s2.read_to_end(&mut sink).await;
    assert_eq!(ban_table.check(&actor, None, now_ms()), BanVerdict::Drop);

    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}

#[tokio::test]
async fn test_mysql_decoy_real_tcp_handshake_resultsets_and_sqlite() {
    let cfg = base_decoy_config(false, true, false);
    let h = spawn_test_server(cfg);
    let (store, ban_table, engine, addr) = (h.store, h.ban_table, h.engine, h.mysql_addr.expect("mysql bound"));

    let mut stream = TcpStream::connect(addr).await.expect("connect mysql");

    // 1. Parse MySQL v10 Initial Handshake Packet.
    let (seq0, hs) = read_mysql_pkt(&mut stream).await;
    assert_eq!(seq0, 0);
    assert_eq!(hs[0], 0x0a, "expected MySQL protocol v10");
    let hs_text = String::from_utf8_lossy(&hs);
    assert!(hs_text.contains("8.0.36-0ubuntu0.24.04.1"));
    assert!(hs_text.contains("mysql_native_password"));
    assert!(!hs_text.to_ascii_lowercase().contains("haldir"));

    // 2. Send client HandshakeResponse (seq 1) and verify OK packet (seq 2).
    let client_hs = b"\x0d\xa2\x08\x00\x00\x00\x00\x01\x21\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00root\x00\x00";
    write_mysql_pkt(&mut stream, 1, client_hs).await;
    let (seq2, ok_pkt) = read_mysql_pkt(&mut stream).await;
    assert_eq!(seq2, 2);
    assert_eq!(ok_pkt, vec![0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]);

    // 3. COM_QUERY: SHOW DATABASES
    write_mysql_pkt(&mut stream, 0, b"\x03SHOW DATABASES").await;
    let dbs = read_mysql_resultset(&mut stream).await;
    assert_eq!(
        dbs,
        vec![
            vec!["information_schema".to_owned()],
            vec!["billing_prod".to_owned()],
            vec!["auth_core".to_owned()],
        ]
    );

    // 4. COM_QUERY: SHOW TABLES
    write_mysql_pkt(&mut stream, 0, b"\x03SHOW TABLES").await;
    let tables = read_mysql_resultset(&mut stream).await;
    assert_eq!(
        tables,
        vec![
            vec!["users".to_owned()],
            vec!["api_tokens".to_owned()],
            vec!["aws_integrations".to_owned()],
        ]
    );

    // 5. COM_QUERY: SELECT * FROM api_tokens -> returns live tracked canaries
    write_mysql_pkt(&mut stream, 0, b"\x03SELECT * FROM api_tokens").await;
    let creds = read_mysql_resultset(&mut stream).await;
    assert_eq!(creds.len(), 4);
    let akia = &creds[0][1];
    let api_key = &creds[2][1];
    let bearer = &creds[3][1];
    assert!(akia.starts_with("AKIA"));
    for row in &creds {
        for cell in row {
            assert!(!cell.to_ascii_lowercase().contains("haldir"));
        }
    }

    let sigv4 = format!("AWS4-HMAC-SHA256 Credential={akia}/20261220/us-east-1/s3/aws4_request");
    let aws_m = engine
        .scan_http_headers_and_uri_iter("/", None, [("authorization", sigv4.as_str())])
        .expect("MySQL AKIA must verify");
    assert_eq!(
        engine.verify_stateless(CanaryKind::ApiKey, api_key, DEFAULT_HTTP_API_KEY_SCOPE),
        Some(aws_m.canary_id)
    );
    assert_eq!(
        engine.verify_stateless(CanaryKind::BearerToken, bearer, DEFAULT_HTTP_BEARER_SCOPE),
        Some(aws_m.canary_id)
    );

    // 6. COM_QUIT
    write_mysql_pkt(&mut stream, 0, b"\x01").await;
    drop(stream);

    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(ban_table.check(&actor, None, now_ms()), BanVerdict::Tarpit);
    let audits = store.list_audit_events_async(32).await.expect("audits");
    assert!(audits.iter().any(|a| a.reason == "decoy_service:mysql:handshake"));
    assert!(audits.iter().any(|a| a.reason == "decoy_service:mysql:select_query"));

    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}

#[tokio::test]
async fn test_elasticsearch_decoy_real_tcp_endpoints_canaries_and_sqlite() {
    let cfg = base_decoy_config(false, false, true);
    let h = spawn_test_server(cfg);
    let (store, engine, addr) = (h.store, h.engine, h.elastic_addr.expect("elastic bound"));

    // 1. GET /
    let root_resp = http_request(addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(root_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(root_resp.contains("X-elastic-product: Elasticsearch\r\n"));
    assert!(!root_resp.to_ascii_lowercase().contains("haldir"));
    let (_, root_body) = root_resp.split_once("\r\n\r\n").expect("split root");
    let root_json: Value = serde_json::from_str(root_body).expect("root json");
    assert_eq!(root_json["version"]["number"], "8.13.2");
    assert_eq!(root_json["tagline"], "You Know, for Search");

    // 2. GET /_cat/indices
    let cat_resp = http_request(addr, "GET /_cat/indices HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(cat_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(cat_resp.contains("green open prod-customers-2026"));
    assert!(cat_resp.contains("green open audit-secrets-2026"));
    assert!(cat_resp.contains("green open billing-ledger"));
    assert!(!cat_resp.to_ascii_lowercase().contains("haldir"));

    // 3. GET /_search -> live AKIA, ApiKey, and BearerToken canaries
    let search_resp = http_request(addr, "GET /_search HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(search_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(!search_resp.to_ascii_lowercase().contains("haldir"));
    let (_, search_body) = search_resp.split_once("\r\n\r\n").expect("split search");
    let search_json: Value = serde_json::from_str(search_body).expect("search json");
    let hits = search_json["hits"]["hits"].as_array().expect("hits array");
    assert_eq!(hits.len(), 3);
    let akia = hits[0]["_source"]["aws_access_key_id"].as_str().expect("akia");
    let api_key = hits[1]["_source"]["internal_api_key"].as_str().expect("api_key");
    let bearer = hits[2]["_source"]["bearer_token"].as_str().expect("bearer");
    let sigv4 = format!("AWS4-HMAC-SHA256 Credential={akia}/20261220/us-east-1/s3/aws4_request");
    let aws_m = engine
        .scan_http_headers_and_uri_iter("/", None, [("authorization", sigv4.as_str())])
        .expect("ES AKIA must verify");
    assert_eq!(
        engine.verify_stateless(CanaryKind::ApiKey, api_key, DEFAULT_HTTP_API_KEY_SCOPE),
        Some(aws_m.canary_id)
    );
    assert_eq!(
        engine.verify_stateless(CanaryKind::BearerToken, bearer, DEFAULT_HTTP_BEARER_SCOPE),
        Some(aws_m.canary_id)
    );

    // 4. Unknown path -> 404 ES JSON
    let nf_resp = http_request(addr, "GET /unknown-index HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(nf_resp.starts_with("HTTP/1.1 404 Not Found\r\n"));
    assert!(nf_resp.contains("index_not_found_exception"));

    let audits = store.list_audit_events_async(32).await.expect("audits");
    assert!(audits.iter().any(|a| a.reason == "decoy_service:elasticsearch:root"));
    assert!(audits.iter().any(|a| a.reason == "decoy_service:elasticsearch:_cat_indices"));
    assert!(audits.iter().any(|a| a.reason == "decoy_service:elasticsearch:_search"));

    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}

#[tokio::test]
async fn test_allowlist_never_banned_and_cross_ip_kill_chain_correlation() {
    // Part A: Allowlisted loopback IP receives audit-only, NEVER banned or enqueued.
    let mut allow_cfg = base_decoy_config(true, false, true);
    allow_cfg.allowlist_cidrs = vec!["127.0.0.0/8".parse().expect("cidr")];
    let h1 = spawn_test_server(allow_cfg);
    let (store1, ban1, engine1, redis1, elastic1) =
        (h1.store, h1.ban_table, h1.engine, h1.redis_addr, h1.elastic_addr);

    // Harvest Redis AKIA and Elasticsearch BearerToken from allowlisted IP 127.0.0.1.
    let mut r_stream = TcpStream::connect(redis1.expect("redis")).await.expect("connect");
    let (rh, mut wh) = r_stream.split();
    let mut reader = BufReader::new(rh);
    wh.write_all(b"GET aws:credentials\r\nQUIT\r\n").await.expect("write");
    let aws_body = read_resp_bulk(&mut reader).await;
    let aws_json: Value = serde_json::from_str(&aws_body).expect("aws json");
    let stolen_akia = aws_json["aws_access_key_id"].as_str().expect("akia").to_owned();
    drop(r_stream);

    let es_resp = http_request(
        elastic1.expect("elastic"),
        "GET /_search HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let (_, es_body) = es_resp.split_once("\r\n\r\n").expect("split");
    let es_json: Value = serde_json::from_str(es_body).expect("es json");
    let stolen_bearer = es_json["hits"]["hits"][2]["_source"]["bearer_token"]
        .as_str()
        .expect("bearer")
        .to_owned();

    // Give server a brief moment to complete final QUIT flush/write if needed.
    tokio::time::sleep(Duration::from_millis(25)).await;

    let local_actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(
        ban1.check(&local_actor, None, now_ms()),
        BanVerdict::Allow,
        "allowlisted IP must NEVER be banned"
    );
    let pending = store1.claim_pending_outbox_async(now_ms() + 1000, 16).await.expect("outbox");
    assert!(pending.is_empty(), "allowlisted IP must NEVER enqueue outbox enforcement");

    // Part B: Cross-IP Kill-Chain Correlation — replay stolen Redis AKIA and ES BearerToken from IP2.
    let sigv4 = format!("AWS4-HMAC-SHA256 Credential={stolen_akia}/20261220/us-east-1/s3/aws4_request");
    let redis_replay = engine1
        .scan_http_headers_and_uri_iter("/api/export", None, [("authorization", sigv4.as_str())])
        .expect("replayed Redis AKIA must trip CanaryEngine");

    let bearer_hdr = format!("Bearer {stolen_bearer}");
    let elastic_replay = engine1
        .scan_http_headers_and_uri_iter("/api/admin", None, [("authorization", bearer_hdr.as_str())])
        .expect("replayed ES BearerToken must trip CanaryEngine");

    let mut records = store1.list_audit_events_async(64).await.expect("audits");
    let attacker_ip_2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    records.push(AuditRecord {
        timestamp_ms: now_ms() + 500,
        actor: ActorKey::Ip(attacker_ip_2),
        actor_class: ActorClass::HumanAttacker,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(redis_replay.canary_id),
        canary_kind: Some(redis_replay.kind),
        action: None,
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    });
    records.push(AuditRecord {
        timestamp_ms: now_ms() + 600,
        actor: ActorKey::Ip(attacker_ip_2),
        actor_class: ActorClass::HumanAttacker,
        containment: ContainmentState::Blocked,
        offense_count: 2,
        canary_id: Some(elastic_replay.canary_id),
        canary_kind: Some(elastic_replay.kind),
        action: None,
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    });

    let campaigns = correlate_audit_records(&records);
    assert_eq!(campaigns.len(), 1, "expected 1 cross-IP campaign: {campaigns:?}");
    let camp = &campaigns[0];
    assert_eq!(camp.severity, "critical");
    assert!(camp.actor_ips.contains(&"127.0.0.1".to_owned()));
    assert!(camp.actor_ips.contains(&"203.0.113.77".to_owned()));
    assert!(camp.layers.contains(&KillChainLayer::DecoyService));
    assert!(camp.layers.contains(&KillChainLayer::HttpCanary));
    assert_eq!(camp.linked_canary_ids.len(), 2);

    let _ = h1.tx.send(true);
    h1.handle.await.expect("shutdown join");
}

#[tokio::test]
async fn test_fail_closed_bind_and_shadow_mode_audit_only() {
    // 1. Fail-closed bind on an already occupied port.
    let occupied = StdTcpListener::bind("127.0.0.1:0").expect("occupy port");
    let occupied_addr = occupied.local_addr().expect("addr");
    let mut conflict_cfg = base_decoy_config(true, false, false);
    conflict_cfg.decoy_services.redis_listen_addr = Some(occupied_addr.to_string());
    let res = HaldirDecoyServer::bind(
        conflict_cfg,
        DecoyDeps {
            ban_table: Arc::new(BanTable::new(Vec::new())),
            canary_engine: Arc::new(CanaryEngine::new(test_keyring(), Vec::new())),
            store: None,
            node_secret: [0x11u8; 32],
        },
    );
    assert!(matches!(res, Err(DecoyError::Bind { service: "redis", .. })));
    drop(occupied);

    // 2. Shadow mode records audit events without banning.
    let mut shadow_cfg = base_decoy_config(true, false, false);
    shadow_cfg.shadow_mode = true;
    let h = spawn_test_server(shadow_cfg);
    let mut stream = TcpStream::connect(h.redis_addr.expect("redis")).await.expect("connect");
    stream.write_all(b"PING\r\nQUIT\r\n").await.expect("write");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;

    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(h.ban_table.check(&actor, None, now_ms()), BanVerdict::Allow);
    let pending = h.store.claim_pending_outbox_async(now_ms() + 1000, 16).await.expect("outbox");
    assert!(pending.is_empty());
    let audits = h.store.list_audit_events_async(16).await.expect("audits");
    assert!(!audits.is_empty());
    assert!(audits.iter().all(|a| a.shadow_mode && a.decision == "decoy_service"));

    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}

fn parse_mysql_handshake_conn_and_scramble(hs: &[u8]) -> (u32, [u8; 20]) {
    assert_eq!(hs[0], 0x0a, "expected MySQL protocol v10");
    let nul_pos = hs[1..].iter().position(|&b| b == 0).expect("version NUL") + 1;
    let conn_id_start = nul_pos + 1;
    let conn_id = u32::from_le_bytes(
        hs[conn_id_start..conn_id_start + 4].try_into().expect("conn_id bytes"),
    );
    let part1_start = conn_id_start + 4;
    // part1(8) + filler(1) + cap_low(2) + charset(1) + status(2) + cap_high(2) + auth_len(1) + reserved(10) = 27
    let part2_start = part1_start + 27;
    let mut scramble = [0u8; 20];
    scramble[..8].copy_from_slice(&hs[part1_start..part1_start + 8]);
    scramble[8..20].copy_from_slice(&hs[part2_start..part2_start + 12]);
    (conn_id, scramble)
}

#[tokio::test]
async fn test_mysql_per_connection_handshake_and_elastic_per_node_identity() {
    // 1. Two MySQL connections on the same node get distinct connection_id and 20-byte ASCII scrambles.
    let h_mysql = spawn_test_server_with_secret(base_decoy_config(false, true, false), [0xA1; 32]);
    let mysql_addr = h_mysql.mysql_addr.expect("mysql addr");

    let mut s1 = TcpStream::connect(mysql_addr).await.expect("mysql conn 1");
    let (seq1, hs1) = read_mysql_pkt(&mut s1).await;
    assert_eq!(seq1, 0);
    let (cid1, sc1) = parse_mysql_handshake_conn_and_scramble(&hs1);
    drop(s1);

    let mut s2 = TcpStream::connect(mysql_addr).await.expect("mysql conn 2");
    let (seq2, hs2) = read_mysql_pkt(&mut s2).await;
    assert_eq!(seq2, 0);
    let (cid2, sc2) = parse_mysql_handshake_conn_and_scramble(&hs2);
    drop(s2);

    assert_ne!(cid1, cid2, "MySQL connection_id must vary per connection");
    assert_eq!(cid2, cid1.wrapping_add(1));
    assert_ne!(cid1, 42);
    assert_ne!(sc1, sc2, "MySQL auth scramble must vary per connection");
    assert_ne!(&sc1, b"7k9m2p4qr8t3v6x1z4b9");
    assert_ne!(&sc2, b"7k9m2p4qr8t3v6x1z4b9");
    assert!(sc1.iter().all(|&b| (0x21..=0x7e).contains(&b)));
    assert!(sc2.iter().all(|&b| (0x21..=0x7e).contains(&b)));

    let _ = h_mysql.tx.send(true);
    h_mysql.handle.await.expect("mysql shutdown");

    // 2. Two Elasticsearch nodes with different node_secret derive distinct cluster_uuid values.
    let h_es1 = spawn_test_server_with_secret(base_decoy_config(false, false, true), [0x11; 32]);
    let h_es2 = spawn_test_server_with_secret(base_decoy_config(false, false, true), [0x22; 32]);
    let es1_addr = h_es1.elastic_addr.expect("es1 addr");
    let es2_addr = h_es2.elastic_addr.expect("es2 addr");

    let parse_root = |resp: &str| -> Value {
        let (_, body) = resp.split_once("\r\n\r\n").expect("split http");
        serde_json::from_str(body).expect("json body")
    };
    let r1a = parse_root(&http_request(es1_addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await);
    let r1b = parse_root(&http_request(es1_addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await);
    let r2 = parse_root(&http_request(es2_addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await);

    let uuid1a = r1a["cluster_uuid"].as_str().expect("uuid1a");
    let uuid1b = r1b["cluster_uuid"].as_str().expect("uuid1b");
    let uuid2 = r2["cluster_uuid"].as_str().expect("uuid2");
    assert_eq!(uuid1a, uuid1b, "same node_secret must produce deterministic cluster_uuid");
    assert_ne!(uuid1a, uuid2, "different node_secret must produce distinct cluster_uuid");
    for uuid in [uuid1a, uuid2] {
        assert_eq!(uuid.len(), 20);
        assert!(uuid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(uuid, "9f2a8c1e7b4d40a39e1c");
    }
    let valid_names = ["es-data-01", "es-data-02", "es-data-03", "es-data-04"];
    assert!(valid_names.contains(&r1a["name"].as_str().expect("name1")));
    assert!(valid_names.contains(&r2["name"].as_str().expect("name2")));

    let _ = h_es1.tx.send(true);
    let _ = h_es2.tx.send(true);
    h_es1.handle.await.expect("es1 shutdown");
    h_es2.handle.await.expect("es2 shutdown");
}

fn build_pg_startup_packet(user: &str, database: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes());
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0");
    body.extend_from_slice(database.as_bytes());
    body.push(0);
    body.push(0);
    let mut pkt = ((body.len() + 4) as u32).to_be_bytes().to_vec();
    pkt.extend_from_slice(&body);
    pkt
}

fn build_pg_msg(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(5 + payload.len());
    pkt.push(tag);
    pkt.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

async fn read_pg_until_ready(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.expect("pg backend hdr");
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len - 4];
        stream.read_exact(&mut body).await.expect("pg backend body");
        let tag = hdr[0];
        msgs.push((tag, body));
        if tag == b'Z' {
            break;
        }
    }
    msgs
}

#[tokio::test]
async fn test_postgres_decoy_real_tcp_wire_v3_canaries_and_live_reload() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("pg-decoy.db")).expect("sqlite");
    let mut cfg = base_decoy_config(false, false, false);
    cfg.decoy_services.postgres_listen_addr = Some("127.0.0.1:0".to_owned());
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let initial_engine = Arc::new(CanaryEngine::new(test_keyring(), Vec::new()));
    let server = HaldirDecoyServer::bind(
        cfg.clone(),
        DecoyDeps {
            ban_table: Arc::clone(&ban_table),
            canary_engine: initial_engine,
            store: Some(store.clone()),
            node_secret: [0x5Au8; 32],
        },
    )
    .expect("bind pg decoy");
    let engine = server.canary_engine();
    let reload = server.reload_handle();
    let pg_addr = server.postgres_addr().expect("postgres bound");
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        server.serve(rx).await.expect("serve pg");
    });

    let mut stream = TcpStream::connect(pg_addr).await.expect("connect pg");
    // 1. SSLRequest -> 'N'
    stream.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]).await.expect("sslreq");
    let mut ssl_reply = [0u8; 1];
    stream.read_exact(&mut ssl_reply).await.expect("sslreply");
    assert_eq!(&ssl_reply, b"N");

    // 2. StartupMessage -> AuthenticationCleartextPassword ('R', auth_type=3)
    stream
        .write_all(&build_pg_startup_packet("billing_ro", "billing_prod"))
        .await
        .expect("startup");
    let mut auth_hdr = [0u8; 5];
    stream.read_exact(&mut auth_hdr).await.expect("auth hdr");
    assert_eq!(auth_hdr[0], b'R');
    let mut auth_body = [0u8; 4];
    stream.read_exact(&mut auth_body).await.expect("auth body");
    assert_eq!(u32::from_be_bytes(auth_body), 3);

    // 3. PasswordMessage -> AuthOk + ParameterStatus + BackendKeyData + ReadyForQuery
    stream.write_all(&build_pg_msg(b'p', b"supersecret\0")).await.expect("pw");
    let startup_msgs = read_pg_until_ready(&mut stream).await;
    assert!(startup_msgs.iter().any(|(t, b)| *t == b'R' && b == &[0, 0, 0, 0]));
    assert!(startup_msgs.iter().any(|(t, b)| *t == b'S' && String::from_utf8_lossy(b).contains("16.4")));

    // 4. SimpleQuery SELECT * FROM api_tokens -> extract tracked AKIA canary
    stream
        .write_all(&build_pg_msg(b'Q', b"SELECT * FROM api_tokens;\0"))
        .await
        .expect("query");
    let q_msgs = read_pg_until_ready(&mut stream).await;
    let wire_text: String = q_msgs
        .iter()
        .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!wire_text.to_ascii_lowercase().contains("haldir"), "leaked brand name: {wire_text}");
    let akia_pos = wire_text.find("AKIA").expect("AKIA canary in PG resultset");
    let akia = &wire_text[akia_pos..akia_pos + 20];
    let sigv4 = format!("AWS4-HMAC-SHA256 Credential={akia}/20261221/us-east-1/s3/aws4_request");
    let matched = engine
        .scan_http_headers_and_uri_iter("/", None, [("authorization", sigv4.as_str())])
        .expect("PG AKIA must verify in CanaryEngine");
    assert_eq!(matched.kind, CanaryKind::AwsAccessKey);

    // 5. Terminate ('X')
    stream.write_all(&build_pg_msg(b'X', &[])).await.expect("terminate");
    drop(stream);

    let local_actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(ban_table.check(&local_actor, None, now_ms()), BanVerdict::Tarpit);

    // 6. Live DecoyReloadHandle: allowlist 127.0.0.0/8 + unban -> subsequent PG session stays Allow!
    ban_table.unban_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut updated = cfg;
    updated.allowlist_cidrs = vec!["127.0.0.0/8".parse().expect("cidr")];
    reload.apply(updated, CanaryEngine::new(test_keyring(), Vec::new()));
    let mut s2 = TcpStream::connect(pg_addr).await.expect("reconnect pg");
    s2.write_all(&build_pg_startup_packet("billing_ro", "billing_prod")).await.expect("startup2");
    let mut hdr2 = [0u8; 9];
    s2.read_exact(&mut hdr2).await.expect("auth2");
    s2.write_all(&build_pg_msg(b'p', b"pw\0")).await.expect("pw2");
    let _ = read_pg_until_ready(&mut s2).await;
    s2.write_all(&build_pg_msg(b'X', &[])).await.expect("term2");
    drop(s2);
    assert_eq!(
        ban_table.check(&local_actor, None, now_ms()),
        BanVerdict::Allow,
        "live-reloaded allowlist must suppress bans on subsequent PG sessions"
    );

    let _ = tx.send(true);
    handle.await.expect("pg shutdown");
}

#[tokio::test]
async fn test_redis_rejected_first_command_is_recorded_and_banned() {
    let big = "x".repeat(5000);
    let mut set_big = format!("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n${}\r\n", big.len()).into_bytes();
    set_big.extend_from_slice(big.as_bytes());
    set_big.extend_from_slice(b"\r\n");
    let mset = format!("*19\r\n$4\r\nMSET\r\n{}", "$1\r\nk\r\n".repeat(18)).into_bytes();
    let restore = b"*4\r\n$7\r\nRESTORE\r\n$1\r\nk\r\n$1\r\n0\r\n$4\r\n\x00\xff\xfe\x09\r\n".to_vec();
    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));

    for payload in [set_big, mset, restore] {
        let h = spawn_test_server(base_decoy_config(true, false, false));
        let addr = h.redis_addr.expect("redis bound");

        // Connecting and leaving without a command is not an event.
        drop(TcpStream::connect(addr).await.expect("silent connect"));

        let mut stream = TcpStream::connect(addr).await.expect("connect redis");
        stream.write_all(&payload).await.expect("write payload");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("read reply");
        let reply = String::from_utf8(reply).expect("utf8 reply");
        assert!(reply.starts_with("-ERR Protocol error"), "got {reply:?}");

        let audits = h.store.list_audit_events_async(16).await.expect("audits");
        let reasons: Vec<&str> = audits.iter().map(|a| a.reason.as_str()).collect();
        assert_eq!(reasons, vec!["decoy_service:redis:malformed_command"]);
        assert_eq!(h.ban_table.check(&actor, None, now_ms()), BanVerdict::Tarpit);

        let _ = h.tx.send(true);
        h.handle.await.expect("shutdown join");
    }
}

/// A `VACUUM` may hold the write lock longer than the five seconds the store waits for it.
#[tokio::test]
async fn test_ban_is_saved_after_the_database_was_locked() {
    let h = spawn_test_server(base_decoy_config(true, false, false));
    let lock = rusqlite::Connection::open(h._dir.path().join("decoy.db")).expect("second connection");
    lock.execute_batch("BEGIN IMMEDIATE").expect("lock");

    let mut stream = TcpStream::connect(h.redis_addr.expect("redis bound")).await.expect("connect");
    stream.write_all(b"*4\r\n$7\r\nRESTORE\r\n$1\r\nk\r\n$1\r\n0\r\n$4\r\n\x00\xff\xfe\x09\r\n").await.expect("write");
    tokio::time::sleep(Duration::from_millis(5_500)).await;
    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(h.ban_table.check(&actor, None, now_ms()), BanVerdict::Tarpit);
    lock.execute_batch("COMMIT").expect("unlock");

    let mut saved = 0;
    for _ in 0..200 {
        saved = h.store.count_rows_async().await.expect("counts").outbox_pending;
        if saved > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(saved, 1, "the ban is gone after a restart");
    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}

/// Without a packet filter a banned client still reaches the decoys. Each command was a trip and an audit row:
/// one address filled the disk with 7 MB per second.
#[tokio::test(flavor = "multi_thread")]
async fn test_a_banned_client_cannot_fill_the_database() {
    let harness = spawn_test_server(base_decoy_config(true, false, false));
    let addr = harness.redis_addr.expect("redis");
    for _ in 0..12 {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(&b"*1\r\n$4\r\nINFO\r\n".repeat(32)).await.expect("ask");
        let mut answers = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answers)).await;
        assert!(!answers.is_empty(), "the client still sees a server");
    }
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(!matches!(harness.ban_table.check(&ActorKey::Ip(ip), None, now_ms()), BanVerdict::Allow));
    let rows = harness.store.count_rows_async().await.expect("counts").canary_trips;
    assert!((256..=258).contains(&rows), "384 commands of one client left {rows} rows");
    let _ = harness.tx.send(true);
    harness.handle.await.expect("server");
}

#[tokio::test]
async fn test_decoy_bans_follow_the_ipv6_prefix() {
    let neighbour = ActorKey::Ip("::2".parse().expect("v6"));
    let outsider = ActorKey::Ip("0:0:0:1::1".parse().expect("v6"));
    let ping = |addr: SocketAddr| async move {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(b"PING\r\nQUIT\r\n").await.expect("ping");
        let mut sink = Vec::new();
        let _ = stream.read_to_end(&mut sink).await;
    };

    let mut cfg = base_decoy_config(true, false, false);
    cfg.decoy_services.redis_listen_addr = Some("[::1]:0".to_owned());
    cfg.enforce.ipv6_prefix_ban_len = Some(64);
    let h = spawn_test_server(cfg);
    let addr = h.redis_addr.expect("redis bound");
    ping(addr).await;
    assert_eq!(h.ban_table.check(&neighbour, None, now_ms()), BanVerdict::Tarpit);
    // Of two bans dated in the same millisecond the ban table keeps the tarpit on purpose.
    tokio::time::sleep(Duration::from_millis(5)).await;
    ping(addr).await;
    assert_eq!(h.ban_table.check(&neighbour, None, now_ms()), BanVerdict::Drop);
    assert_eq!(h.ban_table.check(&outsider, None, now_ms()), BanVerdict::Allow);
    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");

    // IPv4 is unaffected by the prefix option.
    let mut cfg = base_decoy_config(true, false, false);
    cfg.enforce.ipv6_prefix_ban_len = Some(64);
    let h = spawn_test_server(cfg);
    let addr = h.redis_addr.expect("redis bound");
    ping(addr).await;
    ping(addr).await;
    let audits = h.store.list_audit_events_async(16).await.expect("audits");
    assert!(
        audits.iter().any(|a| matches!(
            a.action,
            Some(EnforcementAction::DropIp { ip: IpAddr::V4(Ipv4Addr::LOCALHOST), .. })
        )),
        "{audits:?}"
    );
    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}

#[tokio::test]
async fn test_postgres_extended_protocol_serves_the_canary() {
    let mut cfg = base_decoy_config(false, false, false);
    cfg.decoy_services.postgres_listen_addr = Some("127.0.0.1:0".to_owned());
    let h = spawn_test_server(cfg);
    let mut stream = TcpStream::connect(h.postgres_addr.expect("pg bound")).await.expect("connect pg");
    stream.write_all(&build_pg_startup_packet("billing_ro", "billing_prod")).await.expect("startup");
    let mut auth = [0u8; 9];
    stream.read_exact(&mut auth).await.expect("auth request");
    stream.write_all(&build_pg_msg(b'p', b"pw\0")).await.expect("password");
    let _ = read_pg_until_ready(&mut stream).await;

    let tags = |msgs: &[(u8, Vec<u8>)]| -> String { msgs.iter().map(|(t, _)| char::from(*t)).collect() };
    let text = |msgs: &[(u8, Vec<u8>)]| -> String {
        msgs.iter().map(|(_, b)| String::from_utf8_lossy(b).into_owned()).collect()
    };
    let parse = |query: &str| build_pg_msg(b'P', format!("\0{query}\0\0\0").as_bytes());
    let sync = build_pg_msg(b'S', b"");
    let bind = build_pg_msg(b'B', b"\0\0\0\0\0\0\0\0");
    let execute = build_pg_msg(b'E', b"\0\0\0\0\0");

    // What pgx sends first: Parse, Describe(statement), Sync in one write.
    let batch = [parse("SELECT * FROM users"), build_pg_msg(b'D', b"S\0"), sync.clone()].concat();
    stream.write_all(&batch).await.expect("prepare");
    let prepared = read_pg_until_ready(&mut stream).await;
    assert_eq!(tags(&prepared), "1tTZ", "one ReadyForQuery, for Sync only");

    // Bind, Describe(portal), Execute, Sync.
    let batch = [bind.clone(), build_pg_msg(b'D', b"P\0"), execute.clone(), sync.clone()].concat();
    stream.write_all(&batch).await.expect("execute");
    let result = read_pg_until_ready(&mut stream).await;
    assert_eq!(tags(&result), "2TDDDDCZ");
    assert!(text(&result).contains("AKIA"), "canary must reach extended-protocol drivers");

    // A statement without rows, as pgjdbc sends while connecting; Flush gets no answer of its own.
    let batch = [
        parse("SET extra_float_digits = 3"),
        bind,
        build_pg_msg(b'D', b"P\0"),
        execute.clone(),
        build_pg_msg(b'C', b"P\0"),
        build_pg_msg(b'H', b""),
        sync.clone(),
    ]
    .concat();
    stream.write_all(&batch).await.expect("set");
    assert_eq!(tags(&read_pg_until_ready(&mut stream).await), "12nC3Z");

    // An unknown statement is one error, and everything up to Sync is skipped.
    let skipped = build_pg_msg(b'Q', b"SELECT 1;\0");
    let batch = [build_pg_msg(b'B', b"\0nope\0\0\0\0\0\0\0"), execute, skipped, sync].concat();
    stream.write_all(&batch).await.expect("bad bind");
    let failed = read_pg_until_ready(&mut stream).await;
    assert_eq!(tags(&failed), "EZ");
    assert!(text(&failed).contains("26000"));

    stream.write_all(&build_pg_msg(b'Q', b"SELECT 1;\0")).await.expect("simple query");
    assert!(text(&read_pg_until_ready(&mut stream).await).contains("AKIA"));

    let audits = h.store.list_audit_events_async(16).await.expect("audits");
    let count = |reason: &str| audits.iter().filter(|a| a.reason == reason).count();
    assert_eq!(count("decoy_service:postgres:select_query"), 2, "{audits:?}");
    assert_eq!(count("decoy_service:postgres:query"), 1);
    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}

#[test]
fn test_decoy_fuzz_entrypoints_are_panic_free() {
    use haldir_decoy::fuzz_api::{
        fuzz_parse_elastic_bytes, fuzz_parse_mysql_bytes, fuzz_parse_postgres_bytes,
        fuzz_parse_redis_bytes,
    };

    let samples: &[&[u8]] = &[
        b"",
        b"\x00\xff\xfe\xfd",
        b"*2\r\n$3\r\nGET\r\n$15\r\naws:credentials\r\n",
        b"GET /_search HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
        b"\x05\x00\x00\x00\x03SHOW DATABASES",
    ];
    for s in samples {
        fuzz_parse_redis_bytes(s);
        fuzz_parse_mysql_bytes(s);
        fuzz_parse_elastic_bytes(s);
        fuzz_parse_postgres_bytes(s);
    }
}

/// What the system holds for a decoy at `port`: for connections in use, and for those that the decoy has closed.
#[cfg(target_os = "linux")]
fn waits(port: u16) -> (Vec<usize>, Vec<usize>) {
    let (table, port) = (std::fs::read_to_string("/proc/net/tcp").expect("table"), format!(":{port:04X}"));
    let of = |closed: bool| {
        let waits = |line: &str| {
            let field: Vec<&str> = line.split_whitespace().collect();
            let queue = usize::from_str_radix(field.get(4)?.split(':').next()?, 16).ok()?;
            (field.get(1)?.ends_with(&port) && (*field.get(9)? == "0") == closed && queue > 1).then_some(queue)
        };
        table.lines().skip(1).filter_map(waits).collect()
    };
    (of(false), of(true))
}

/// Linux counts it towards the memory limit of the service, and no limit of the decoys knew of it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_client_that_takes_nothing_leaves_little_in_the_system() {
    let harness = spawn_test_server(base_decoy_config(true, false, false));
    let addr = harness.redis_addr.expect("redis");
    let mut clients = Vec::new();
    for ask in ["INFO\r\n".repeat(20_000), "INFO\r\n".repeat(60) + "QUIT\r\n"] {
        for _ in 0..4 {
            let socket = tokio::net::TcpSocket::new_v4().expect("socket");
            socket.set_recv_buffer_size(4096).expect("small buffer");
            let mut client = socket.connect(addr).await.expect("connect");
            let _ = tokio::time::timeout(Duration::from_millis(300), client.write_all(ask.as_bytes())).await;
            clients.push(client);
        }
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (open, closed) = waits(addr.port());
    assert!(open.iter().all(|bytes| *bytes <= 128 * 1024), "bytes on open connections: {open:?}");
    assert!(closed.is_empty(), "bytes on closed ones: {closed:?}");
    let _ = harness.tx.send(true);
}

#[derive(Clone, Default)]
struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// Everything this thread logs from now on, until the guard is dropped.
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let to = log.clone();
        let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || to.clone()).finish();
        (log, tracing::subscriber::set_default(subscriber))
    }

    /// The lines that say what to do about `trusted_proxies`.
    fn warnings(&self) -> Vec<String> {
        let text = String::from_utf8(self.0.lock().expect("log").clone()).expect("text");
        text.lines().filter(|line| line.contains("WARN") && line.contains("trusted_proxies")).map(str::to_owned).collect()
    }
}

fn local_verdict(h: &TestHarness) -> BanVerdict {
    h.ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), None, now_ms())
}

async fn reasons(h: &TestHarness) -> Vec<String> {
    let audits = h.store.list_audit_events_async(64).await.expect("audits");
    audits.into_iter().map(|audit| audit.reason).collect()
}

/// The first bytes of a browser on its way to an `https://` address, with a line feed in the random part.
const TLS_HELLO: &[u8] = b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\xa1 \x0a\xff\x20\x0a\x0a\xfe";

const CHROME: &str = "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/143.0.0.0 Safari/537.36\r\n";

#[tokio::test]
async fn test_a_web_page_cannot_have_its_visitor_banned_by_elasticsearch() {
    let h = spawn_test_server(base_decoy_config(false, false, true));
    let addr = h.elastic_addr.expect("elastic bound");
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let from_pages = [
        format!("GET / HTTP/1.1\r\nHost: shop.example:9200\r\n{CHROME}\r\n"),
        format!("HEAD / HTTP/1.1\r\nHost: shop.example:9200\r\n{CHROME}\r\n"),
        "GET /_search HTTP/1.1\r\nHost: shop.example:9200\r\nReferer: https://evil.example/\r\n\r\n".to_owned(),
        "GET /_search HTTP/1.1\r\nHost: shop.example:9200\r\nsec-fetch-mode: no-cors\r\n\r\n".to_owned(),
        format!("POST /_search HTTP/1.1\r\nHost: shop.example:9200\r\n{CHROME}{form}\r\n"),
        "POST /_search HTTP/1.1\r\nHost: shop.example:9200\r\nOrigin: null\r\ncontent-type: Text/Plain;charset=UTF-8\r\n\r\n".to_owned(),
        format!("POST / HTTP/1.1\r\nHost: shop.example:9200\r\n{CHROME}\r\n"),
        "OPTIONS / HTTP/1.1\r\nHost: shop.example:9200\r\nOrigin: https://evil.example\r\nAccess-Control-Request-Method: PUT\r\n\r\n".to_owned(),
    ];
    for _ in 0..3 {
        for request in &from_pages {
            let answer = http_request(addr, request).await;
            assert!(answer.starts_with("HTTP/1.1 "), "{request}: {answer}");
            assert_eq!(local_verdict(&h), BanVerdict::Allow, "{request}");
        }
    }
    assert_eq!(reasons(&h).await.len(), 3 * from_pages.len(), "each of them is recorded");

    // An address with `https://`.
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(TLS_HELLO).await.expect("hello");
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer).await;
    assert!(answer.is_empty(), "{answer:?}");
    assert_eq!(local_verdict(&h), BanVerdict::Allow);
    assert!(reasons(&h).await.iter().any(|reason| reason == "decoy_service:elasticsearch:tls_hello"));
    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}

#[tokio::test]
async fn test_what_no_web_page_can_send_to_elasticsearch_still_bans() {
    for request in [
        "GET / HTTP/1.1\r\nHost: 203.0.113.1:9200\r\nUser-Agent: curl/8.5.0\r\n\r\n".to_owned(),
        "GET /_cat/indices HTTP/1.1\r\nHost: 203.0.113.1:9200\r\n\r\n".to_owned(),
        format!("POST /_search HTTP/1.1\r\nHost: x\r\n{CHROME}Content-Type: application/json\r\n\r\n"),
        format!("PUT /index HTTP/1.1\r\nHost: x\r\n{CHROME}\r\n"),
        format!("DELETE /index HTTP/1.1\r\nHost: x\r\n{CHROME}\r\n"),
        "OPTIONS / HTTP/1.1\r\nHost: x\r\nOrigin: https://evil.example\r\n\r\n".to_owned(),
        // What stands in the body is no header.
        "POST /_search HTTP/1.1\r\nHost: x\r\n\r\nOrigin: https://evil.example\r\n".to_owned(),
    ] {
        let h = spawn_test_server(base_decoy_config(false, false, true));
        let _ = http_request(h.elastic_addr.expect("elastic bound"), &request).await;
        assert_eq!(local_verdict(&h), BanVerdict::Tarpit, "{request}");
        let _ = h.tx.send(true);
        h.handle.await.expect("shutdown join");
    }
}

#[tokio::test]
async fn test_a_web_page_cannot_have_its_visitor_banned_by_redis() {
    let h = spawn_test_server(base_decoy_config(true, false, false));
    let addr = h.redis_addr.expect("redis bound");
    let get = format!("GET / HTTP/1.1\r\nHost: shop.example:6379\r\n{CHROME}\r\n");
    let post = "POST / HTTP/1.1\r\nHost: shop.example:6379\r\n\r\nCONFIG GET *\r\nGET aws:credentials\r\n";
    let sent: [&[u8]; 4] = [get.as_bytes(), post.as_bytes(), b"Host: shop.example:6379\r\n", TLS_HELLO];
    for payload in sent {
        let mut stream = TcpStream::connect(addr).await.expect("connect redis");
        stream.write_all(payload).await.expect("send");
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer).await;
        assert!(answer.is_empty(), "real Redis hangs up: {:?}", String::from_utf8_lossy(&answer));
        assert_eq!(local_verdict(&h), BanVerdict::Allow, "{:?}", String::from_utf8_lossy(payload));
    }
    assert_eq!(reasons(&h).await, vec!["decoy_service:redis:http_or_tls"; 4]);

    let mut stream = TcpStream::connect(addr).await.expect("connect redis");
    stream.write_all(b"INFO\r\nQUIT\r\n").await.expect("send");
    let _ = stream.read_to_end(&mut Vec::new()).await;
    assert_eq!(local_verdict(&h), BanVerdict::Tarpit, "a client that speaks Redis is banned");
    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}

#[tokio::test]
async fn test_a_trusted_proxy_in_front_of_a_decoy_is_not_banned() {
    let (log, _guard) = Log::start();
    let mut cfg = base_decoy_config(true, false, false);
    cfg.trusted_proxies = vec!["127.0.0.0/8".parse().expect("cidr")];
    let h = spawn_test_server(cfg);
    for _ in 0..3 {
        let mut stream = TcpStream::connect(h.redis_addr.expect("redis bound")).await.expect("connect redis");
        stream.write_all(b"INFO\r\nQUIT\r\n").await.expect("send");
        let _ = stream.read_to_end(&mut Vec::new()).await;
        assert_eq!(local_verdict(&h), BanVerdict::Allow);
    }
    assert!(reasons(&h).await.iter().any(|reason| reason == "decoy_service:redis:info"));
    let bans = h.store.claim_pending_outbox_async(now_ms() + 1_000, 16).await.expect("outbox");
    assert!(bans.is_empty(), "{bans:?}");
    // Two if a minute began in between.
    assert!((1..=2).contains(&log.warnings().len()), "{:?}", log.warnings());
    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}

/// A tarpit that becomes a drop was not saved once the client had used up its share of the database.
#[tokio::test]
async fn test_a_stronger_ban_is_saved_whatever_the_client_did_before() {
    let h = spawn_test_server(base_decoy_config(true, false, false));
    let ping = async || {
        let mut stream = TcpStream::connect(h.redis_addr.expect("redis bound")).await.expect("connect redis");
        stream.write_all(b"PING\r\nQUIT\r\n").await.expect("send");
        let _ = stream.read_to_end(&mut Vec::new()).await;
    };
    ping().await;
    assert_eq!(local_verdict(&h), BanVerdict::Tarpit);
    while h.ban_table.may_save_event(IpAddr::V4(Ipv4Addr::LOCALHOST), now_ms()) {}
    // Of two bans dated in the same millisecond the ban table keeps the tarpit on purpose.
    tokio::time::sleep(Duration::from_millis(5)).await;
    for _ in 0..3 {
        ping().await;
        assert_eq!(local_verdict(&h), BanVerdict::Drop);
    }
    let saved = h.store.claim_pending_outbox_async(now_ms() + 1_000, 16).await.expect("outbox");
    let drops = saved.iter().filter(|cmd| matches!(cmd.action, EnforcementAction::DropIp { .. })).count();
    assert_eq!(drops, 1, "in memory only, the drop is gone after a restart: {saved:?}");
    let _ = h.tx.send(true);
    h.handle.await.expect("shutdown join");
}
