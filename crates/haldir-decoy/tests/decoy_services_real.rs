mod visitor_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryKind, Company, ContainmentState,
    EnforcementAction, HaldirConfig, KeyRing, KillChainLayer, ReaderKeys, correlate_audit_records,
};
use haldir_decoy::{DecoyDeps, DecoyError, DecoyReloadHandle, HaldirDecoyServer};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_storage::SqliteStore;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use visitor_support::mysql::{Mysql, read_greeting, read_packet};
use visitor_support::postgres::{Postgres, message, read_message};
use visitor_support::{ANNA, get, get_json, http, redis};

const NODE: [u8; 32] = [0x99; 32];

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
    reload: DecoyReloadHandle,
    redis_addr: Option<SocketAddr>,
    mysql_addr: Option<SocketAddr>,
    postgres_addr: Option<SocketAddr>,
    elastic_addr: Option<SocketAddr>,
    tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

fn spawn_test_server(cfg: HaldirConfig) -> TestHarness {
    spawn_test_server_with_secret(cfg, NODE)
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
    let (engine, reload) = (server.canary_engine(), server.reload_handle());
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
        reload,
        redis_addr,
        mysql_addr,
        postgres_addr,
        elastic_addr,
        tx,
        handle,
    }
}

impl TestHarness {
    /// The keys that a visitor from loopback finds on this node.
    fn keys(&self) -> ReaderKeys {
        ReaderKeys::of(&self.engine, &NODE, ANNA.into())
    }

    /// Whether the HTTP side of this node would know the AWS key.
    fn knows_aws_key(&self, key: &str) -> bool {
        let sigv4 = format!("AWS4-HMAC-SHA256 Credential={key}/20261220/us-east-1/s3/aws4_request");
        let hit = self.engine.scan_http_headers_and_uri_iter("/", None, [("authorization", sigv4.as_str())]);
        hit.is_some_and(|hit| hit.kind == CanaryKind::AwsAccessKey)
    }

    async fn stop(self) {
        let _ = self.tx.send(true);
        self.handle.await.expect("shutdown join");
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

/// The decoy keeps a connection open, so the last header asks it to close.
async fn http_request(addr: SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect elastic");
    let req = req.replacen("\r\n\r\n", "\r\nConnection: close\r\n\r\n", 1);
    stream.write_all(req.as_bytes()).await.expect("write http");
    stream.flush().await.expect("flush http");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read http");
    String::from_utf8(resp).expect("utf8 http")
}

#[tokio::test]
async fn test_a_session_with_redis_bans_once_and_is_written_down() {
    let h = spawn_test_server(base_decoy_config(true, false, false));
    let addr = h.redis_addr.expect("redis bound");
    let mut stream = TcpStream::connect(addr).await.expect("connect redis");
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);

    // One command as a line and one as an array, then all that is there.
    write_half.write_all(b"PING\r\n*2\r\n$4\r\nKEYS\r\n$1\r\n*\r\n").await.expect("write");
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("pong");
    assert_eq!(line, "+PONG\r\n");
    line.clear();
    reader.read_line(&mut line).await.expect("number of keys");
    let count: usize = line.trim().strip_prefix('*').and_then(|count| count.parse().ok()).expect("number of keys");
    let mut asked = String::new();
    for _ in 0..count {
        let key = read_resp_bulk(&mut reader).await;
        asked += &format!("GET {key}\r\nHGETALL {key}\r\n");
    }
    write_half.write_all(format!("{asked}QUIT\r\n").as_bytes()).await.expect("write");
    let mut found = String::new();
    reader.read_to_string(&mut found).await.expect("values");
    assert!(found.ends_with("+OK\r\n"), "{found}");
    let keys = h.keys();
    for key in [&keys.aws_key_id, &keys.aws_secret, &keys.bearer, &keys.api_key] {
        assert!(found.contains(key.as_str()), "no {key} in {found}");
    }
    assert!(h.knows_aws_key(&keys.aws_key_id));
    assert!(!found.to_ascii_lowercase().contains("haldir"), "{found}");

    // However much was asked: one ban, and each command written down.
    let actor = ActorKey::Ip(ANNA.into());
    assert_eq!(h.ban_table.check(&actor, None, now_ms()), BanVerdict::Tarpit);
    let outbox = h.store.claim_pending_outbox_async(now_ms() + 1000, 16).await.expect("outbox");
    assert_eq!(outbox.len(), 1, "{outbox:?}");
    let audits = h.store.list_audit_events_async(64).await.expect("audits");
    assert_eq!(audits.len(), 3 + 2 * count);
    assert!(audits.iter().all(|audit| audit.decision == "decoy_service"));
    assert!(audits.iter().any(|audit| audit.reason.starts_with("decoy_service:redis:get:")), "{audits:?}");

    // Who comes back is locked out. Of two bans dated in the same millisecond the ban table keeps the tarpit.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let _ = redis(ANNA, addr, "PING").await;
    assert_eq!(h.ban_table.check(&actor, None, now_ms()), BanVerdict::Drop);
    h.stop().await;
}

#[tokio::test]
async fn test_a_session_with_mysql_is_written_down() {
    let h = spawn_test_server(base_decoy_config(false, true, false));
    let mut db = Mysql::login(ANNA, h.mysql_addr.expect("mysql bound"), "root", "").await.expect("login");
    db.must(&format!("USE {}", Company::of(&NODE).database)).await;
    let mut found = String::new();
    for table in db.must("SHOW TABLES").await.first() {
        found += &db.must(&format!("SELECT * FROM `{table}`")).await.text();
    }
    drop(db);
    let keys = h.keys();
    assert!(found.contains(&keys.aws_key_id) && h.knows_aws_key(&keys.aws_key_id), "{found}");
    assert!(!found.to_ascii_lowercase().contains("haldir"), "{found}");
    assert_eq!(h.ban_table.check(&ActorKey::Ip(ANNA.into()), None, now_ms()), BanVerdict::Tarpit);
    let reasons = reasons(&h).await;
    for reason in ["decoy_service:mysql:handshake", "decoy_service:mysql:select_query"] {
        assert!(reasons.iter().any(|known| known == reason), "{reason}: {reasons:?}");
    }
    h.stop().await;
}

#[tokio::test]
async fn test_requests_to_elasticsearch_are_written_down() {
    let h = spawn_test_server(base_decoy_config(false, false, true));
    let addr = h.elastic_addr.expect("elastic bound");
    let (head, root) = http(ANNA, addr, "GET", "/", "").await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n") && head.contains("X-elastic-product: Elasticsearch"), "{head}");
    let mut found = root;
    for index in get(ANNA, addr, "/_cat/indices?h=index").await.lines() {
        found += &get(ANNA, addr, &format!("/{}/_search?size=50", index.trim())).await;
    }
    let _ = get(ANNA, addr, "/_search").await;
    let keys = h.keys();
    assert!(found.contains(&keys.aws_key_id) && h.knows_aws_key(&keys.aws_key_id), "{found}");
    assert!(!found.to_ascii_lowercase().contains("haldir"), "{found}");
    let (head, body) = http(ANNA, addr, "GET", "/unknown-index", "").await;
    assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n") && body.contains("index_not_found_exception"), "{head} {body}");

    let reasons = reasons(&h).await;
    for reason in ["root", "_cat_indices", "_search"] {
        assert!(reasons.iter().any(|known| *known == format!("decoy_service:elasticsearch:{reason}")), "{reason}: {reasons:?}");
    }
    h.stop().await;
}

#[tokio::test]
async fn test_allowlist_never_banned_and_cross_ip_kill_chain_correlation() {
    // Part A: Allowlisted loopback IP receives audit-only, NEVER banned or enqueued.
    let mut allow_cfg = base_decoy_config(true, false, true);
    allow_cfg.allowlist_cidrs = vec!["127.0.0.0/8".parse().expect("cidr")];
    let h1 = spawn_test_server(allow_cfg);
    // Two keys, one from each service. Each is alone in its answer.
    let redis1 = h1.redis_addr.expect("redis");
    let names = redis(ANNA, redis1, "KEYS *").await;
    let mut cache = String::new();
    for key in names.lines().filter(|line| !line.starts_with(['*', '$'])) {
        cache += &redis(ANNA, redis1, &format!("GET {key}\r\nHGETALL {key}")).await;
    }
    let elastic1 = h1.elastic_addr.expect("elastic");
    let mut search = String::new();
    for index in get(ANNA, elastic1, "/_cat/indices?h=index").await.lines() {
        for from in 0..7 {
            search += &get(ANNA, elastic1, &format!("/{}/_search?size=1&from={from}", index.trim())).await;
        }
    }
    let ReaderKeys { aws_key_id: stolen_akia, bearer: stolen_bearer, .. } = h1.keys();
    assert!(cache.contains(&stolen_akia) && search.contains(&stolen_bearer), "{cache} {search}");
    let (store1, ban1, engine1) = (h1.store, h1.ban_table, h1.engine);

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

    let mut records = store1.list_audit_events_async(200).await.expect("audits");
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
    for key in [redis_replay.canary_id, elastic_replay.canary_id] {
        let key: String = key.0.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(camp.linked_canary_ids.contains(&key), "{key}: {camp:?}");
    }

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

#[tokio::test]
async fn test_each_connection_to_mysql_has_its_own_number_and_salt() {
    let h = spawn_test_server(base_decoy_config(false, true, false));
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut stream = TcpStream::connect(h.mysql_addr.expect("mysql addr")).await.expect("connect");
        let (number, greeting) = read_packet(&mut stream).await.expect("greeting");
        assert_eq!((number, greeting[0]), (0, 10));
        let (version, salt) = read_greeting(&greeting);
        let at = 1 + greeting[1..].iter().position(|byte| *byte == 0).expect("end of the version") + 1;
        assert!(salt.len() == 20 && salt.iter().all(|byte| (0x21..=0x7e).contains(byte)), "{version}: {salt:?}");
        seen.push((u32::from_le_bytes(greeting[at..at + 4].try_into().expect("number")), salt));
    }
    assert!(seen[1].0 > seen[0].0, "{seen:?}");
    assert_ne!(seen[0].1, seen[1].1);
    h.stop().await;
}

#[tokio::test]
async fn test_each_elasticsearch_has_its_own_identity() {
    let (one, two) = (
        spawn_test_server_with_secret(base_decoy_config(false, false, true), [0x11; 32]),
        spawn_test_server_with_secret(base_decoy_config(false, false, true), [0x22; 32]),
    );
    let root = async |h: &TestHarness| get_json(ANNA, h.elastic_addr.expect("elastic"), "/").await;
    let (first, again, other) = (root(&one).await, root(&one).await, root(&two).await);
    assert_eq!(first, again);
    assert_ne!(first["cluster_uuid"], other["cluster_uuid"]);
    assert_ne!(first["cluster_name"], other["cluster_name"]);
    one.stop().await;
    two.stop().await;
}

async fn read_pg_until_ready(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut all = Vec::new();
    while !matches!(all.last(), Some((b'Z', _))) { all.push(read_message(stream).await.expect("message")); }
    all
}

#[tokio::test]
async fn test_a_session_with_postgres_is_written_down_and_follows_a_new_configuration() {
    let mut cfg = base_decoy_config(false, false, false);
    cfg.decoy_services.postgres_listen_addr = Some("127.0.0.1:0".to_owned());
    let h = spawn_test_server(cfg.clone());
    let addr = h.postgres_addr.expect("postgres bound");
    let database = Company::of(&NODE).database;

    let mut stream = TcpStream::connect(addr).await.expect("connect pg");
    stream.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]).await.expect("does it speak TLS");
    let mut no = [0u8; 1];
    stream.read_exact(&mut no).await.expect("answer");
    assert_eq!(&no, b"N");
    drop(stream);
    let actor = ActorKey::Ip(ANNA.into());
    assert_eq!(h.ban_table.check(&actor, None, now_ms()), BanVerdict::Allow, "nothing was tried yet");

    let mut db = Postgres::login(ANNA, addr, "postgres", "postgres", &database).await.expect("login");
    let mut found = String::new();
    for table in db.must("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").await.first() {
        found += &db.must(&format!("SELECT * FROM {table}")).await.text();
    }
    drop(db);
    let keys = h.keys();
    assert!(found.contains(&keys.aws_key_id) && h.knows_aws_key(&keys.aws_key_id), "{found}");
    assert!(!found.to_ascii_lowercase().contains("haldir"), "{found}");
    assert_eq!(h.ban_table.check(&actor, None, now_ms()), BanVerdict::Tarpit);

    // The operator takes the ban back and allows the network.
    h.ban_table.unban_ip(ANNA.into());
    cfg.allowlist_cidrs = vec!["127.0.0.0/8".parse().expect("cidr")];
    h.reload.apply(cfg, CanaryEngine::new(test_keyring(), Vec::new()));
    drop(Postgres::login(ANNA, addr, "postgres", "postgres", &database).await.expect("login"));
    assert_eq!(h.ban_table.check(&actor, None, now_ms()), BanVerdict::Allow, "allowed networks are not banned");
    h.stop().await;
}

#[tokio::test]
async fn test_redis_rejected_first_command_is_recorded_and_banned() {
    let big = "x".repeat(5000);
    let mut set_big = format!("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n${}\r\n", big.len()).into_bytes();
    set_big.extend_from_slice(big.as_bytes());
    set_big.extend_from_slice(b"\r\n");
    let mset = format!("*19\r\n$4\r\nMSET\r\n{}", "$1\r\nk\r\n".repeat(18)).into_bytes();
    let no_text = b"*2\r\n$3\r\nGET\r\n$x\r\n".to_vec();
    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));

    for payload in [set_big, mset, no_text] {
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
        stream.write_all(&[b"*1\r\n$4\r\nINFO\r\n".repeat(32), b"QUIT\r\n".to_vec()].concat()).await.expect("ask");
        let mut answers = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answers)).await;
        assert!(!answers.is_empty(), "the client still sees a server");
    }
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(!matches!(harness.ban_table.check(&ActorKey::Ip(ip), None, now_ms()), BanVerdict::Allow));
    let rows = harness.store.count_rows_async().await.expect("counts").canary_trips;
    assert!((256..=258).contains(&rows), "396 commands of one client left {rows} rows");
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
    let mut db = Postgres::login(ANNA, h.postgres_addr.expect("pg bound"), "postgres", "postgres", &Company::of(&NODE).database).await.expect("login");
    let mut tables = db.must("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").await.first().into_iter();
    let (table, rows) = loop {
        let table = tables.next().expect("a table with keys");
        let all = db.must(&format!("SELECT * FROM {table}")).await;
        if all.text().contains("AKIA") { break (table, all.rows.len()); }
    };
    let before = h.store.list_audit_events_async(64).await.expect("audits").len();
    let mut stream = db.stream;

    let tags = |msgs: &[(u8, Vec<u8>)]| -> String { msgs.iter().map(|(t, _)| char::from(*t)).collect() };
    let text = |msgs: &[(u8, Vec<u8>)]| -> String {
        msgs.iter().map(|(_, b)| String::from_utf8_lossy(b).into_owned()).collect()
    };
    let parse = |query: &str| message(b'P', format!("\0{query}\0\0\0").as_bytes());
    let sync = message(b'S', b"");
    let bind = message(b'B', b"\0\0\0\0\0\0\0\0");
    let execute = message(b'E', b"\0\0\0\0\0");

    // What pgx sends first: Parse, Describe(statement), Sync in one write.
    let batch = [parse(&format!("SELECT * FROM {table}")), message(b'D', b"S\0"), sync.clone()].concat();
    stream.write_all(&batch).await.expect("prepare");
    let prepared = read_pg_until_ready(&mut stream).await;
    assert_eq!(tags(&prepared), "1tTZ", "one ReadyForQuery, for Sync only");

    // Bind, Describe(portal), Execute, Sync.
    let batch = [bind.clone(), message(b'D', b"P\0"), execute.clone(), sync.clone()].concat();
    stream.write_all(&batch).await.expect("execute");
    let result = read_pg_until_ready(&mut stream).await;
    assert_eq!(tags(&result), format!("2T{}CZ", "D".repeat(rows)));
    assert!(text(&result).contains("AKIA"), "canary must reach extended-protocol drivers");

    // A statement without rows, as pgjdbc sends while connecting; Flush gets no answer of its own.
    let batch = [
        parse("SET extra_float_digits = 3"),
        bind,
        message(b'D', b"P\0"),
        execute.clone(),
        message(b'C', b"P\0"),
        message(b'H', b""),
        sync.clone(),
    ]
    .concat();
    stream.write_all(&batch).await.expect("set");
    assert_eq!(tags(&read_pg_until_ready(&mut stream).await), "12nC3Z");

    // An unknown statement is one error, and everything up to Sync is skipped.
    let skipped = message(b'Q', b"SELECT 1;\0");
    let batch = [message(b'B', b"\0nope\0\0\0\0\0\0\0"), execute, skipped, sync].concat();
    stream.write_all(&batch).await.expect("bad bind");
    let failed = read_pg_until_ready(&mut stream).await;
    assert_eq!(tags(&failed), "EZ");
    assert!(text(&failed).contains("26000"));

    stream.write_all(&message(b'Q', b"SELECT 1;\0")).await.expect("simple query");
    assert_eq!(tags(&read_pg_until_ready(&mut stream).await), "TDCZ");

    // The question, its rows with the key, and the last question.
    let audits = h.store.list_audit_events_async(64).await.expect("audits");
    let since = &audits[before..];
    let count = |reason: &str| since.iter().filter(|audit| audit.reason == reason).count();
    assert_eq!((count("decoy_service:postgres:select_query"), count("decoy_service:postgres:query")), (3, 1), "{since:?}");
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
    while h.ban_table.may_save_event(IpAddr::V4(Ipv4Addr::LOCALHOST), now_ms(), &[]) {}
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
