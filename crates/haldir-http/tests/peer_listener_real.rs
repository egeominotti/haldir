//! The peer listener over real loopback sockets, with real signatures and a real SQLite store.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing,
    MAX_PEER_SNAPSHOT_BANS, PEER_HEALTH_PATH, PEER_SYNC_VERSION, PeerSyncEnvelope,
};
use haldir_enforce::{
    BanTable, BanVerdict, HEADER_SIGNATURE_256, HEADER_TIMESTAMP, PEER_SYNC_PATH, PeerMeshClient,
    PeerTlsClientConfig, compute_v2_hmac_header,
};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use tempfile::TempDir;
use tokio::sync::watch;

const PEER_SECRET: &[u8] = b"peer-listener-secret-0123456789abcdef";
const DAY_MS: u64 = 86_400_000;

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after epoch").as_millis() as u64
}

fn parse(ip: &str) -> IpAddr {
    ip.parse().expect("test ip")
}

struct Node {
    admin: SocketAddr,
    peer: SocketAddr,
    store: SqliteStore,
    bans: Arc<BanTable>,
    client: reqwest::Client,
    _stop: watch::Sender<bool>,
    _dir: TempDir,
}

impl Node {
    fn start() -> Self {
        Self::start_admitting(Vec::new())
    }

    fn start_admitting(peer_allowed_cidrs: Vec<IpNet>) -> Self {
        let mut cfg = HaldirConfig {
            mode: DeploymentMode::ForwardAuth, shadow_mode: false, ..HaldirConfig::default()
        };
        cfg.http.listen_addr = "127.0.0.1:0".to_owned();
        cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
        cfg.http.peer_listen_addr = Some("127.0.0.1:0".to_owned());
        cfg.http.peer_allowed_cidrs = peer_allowed_cidrs;
        cfg.enforce.peer_secret_env = Some("HALDIR_PEER_SECRET".to_owned());
        let dir = TempDir::new().expect("tempdir");
        let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open store");
        let bans = Arc::new(BanTable::new(Vec::new()));
        let deps = HttpDeps {
            ban_table: Arc::clone(&bans),
            canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x5B; 32], Vec::new()), Vec::new())),
            store: Some(store.clone()),
            llm: None,
            ingest_secret: None,
            node_secret: [0x33; 32],
            metrics_renderer: None,
        };
        let server = HaldirHttpServer::bind(
            HttpServerConfig::new(cfg).with_peer_secret(Some(PEER_SECRET.to_vec())), deps,
        )
        .expect("bind");
        let (admin, peer) = (server.admin_addr(), server.peer_addr().expect("peer addr"));
        // A peer may be reached by a name; resolve one to this node without any DNS server.
        let client = reqwest::Client::builder()
            .resolve("peer-b.example.com", peer)
            .resolve("admin.example.com", admin)
            .build()
            .expect("client");
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(server.serve(stopped));
        Self { admin, peer, store, bans, client, _stop: stop, _dir: dir }
    }

    async fn signed(
        &self, host: &str, method: reqwest::Method, path: &str, body: Vec<u8>, extra: Option<(&str, &str)>,
    ) -> (StatusCode, String) {
        let ts = now_ms() / 1_000;
        let sig = compute_v2_hmac_header(PEER_SECRET, ts, method.as_str(), path, &body).expect("sign");
        let mut req = self
            .client
            .request(method, format!("http://{host}:{}{path}", self.peer.port()))
            .header("content-type", "application/json")
            .header(HEADER_TIMESTAMP, ts.to_string())
            .header(HEADER_SIGNATURE_256, sig)
            .body(body);
        if let Some((name, value)) = extra {
            req = req.header(name, value);
        }
        let resp = req.send().await.expect("peer request");
        (resp.status(), resp.text().await.expect("body"))
    }

    async fn sync(&self, action: EnforcementAction, created_at_ms: u64) -> (StatusCode, String) {
        let env = envelope(action, created_at_ms);
        let body = serde_json::to_vec(&env).expect("envelope");
        self.signed("127.0.0.1", reqwest::Method::POST, PEER_SYNC_PATH, body, None).await
    }

    async fn admin_unban(&self, payload: serde_json::Value) {
        let resp = self
            .client
            .post(format!("http://{}/_haldir/admin/unban", self.admin))
            .header("content-type", "application/json")
            .body(payload.to_string())
            .send()
            .await
            .expect("admin unban");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    fn saved(&self) -> Vec<EnforcementAction> {
        let rows = self.store.list_active_enforcements(now_ms(), 100).expect("active rows");
        rows.into_iter().map(|c| c.action).collect()
    }

    fn verdict(&self, ip: &str) -> BanVerdict {
        self.bans.check(&ActorKey::Ip(parse(ip)), None, now_ms())
    }
}

fn envelope(action: EnforcementAction, created_at_ms: u64) -> PeerSyncEnvelope {
    let key = EnforcementCommand::new(action.clone(), None, 1, created_at_ms, 3_600).idempotency_key;
    PeerSyncEnvelope {
        version: PEER_SYNC_VERSION,
        origin_node_id: "peer000000000002".to_owned(),
        idempotency_key_hex: key.iter().map(|b| format!("{b:02x}")).collect(),
        action,
        created_at_ms,
        ttl_secs: 3_600,
    }
}

fn drop_ip(ip: &str) -> EnforcementAction {
    EnforcementAction::DropIp { ip: parse(ip), ttl_secs: 3_600 }
}

/// A peer resends a ban until it gets a 2xx, so one lifted here in the meantime comes back. Memory
/// refused it, but the database kept it, and the next restart banned the address again.
#[tokio::test]
async fn a_ban_lifted_here_is_not_saved_again_when_a_peer_resends_it() {
    let net: IpNet = "203.0.113.0/24".parse().expect("net");
    let cases = [
        (drop_ip("198.51.100.7"), "198.51.100.7", serde_json::json!({ "ip": "198.51.100.7" })),
        (EnforcementAction::DropCidr { cidr: net, ttl_secs: 3_600 }, "203.0.113.9", serde_json::json!({ "cidr": "203.0.113.0/24" })),
    ];
    for (action, ip, unban) in cases {
        let node = Node::start();
        let created = now_ms();
        assert_eq!(node.sync(action.clone(), created).await.0, StatusCode::ACCEPTED);
        assert_eq!(node.verdict(ip), BanVerdict::Drop);
        node.admin_unban(unban).await;
        assert_eq!(node.saved(), [], "the unban removed the saved row");

        let (status, body) = node.sync(action.clone(), created).await;
        assert_eq!(node.saved(), [], "a refused ban must not be saved");
        assert_eq!(node.verdict(ip), BanVerdict::Allow);
        assert_eq!(status, StatusCode::OK, "the peer must stop resending it");
        assert!(body.contains("ignored_unbanned"), "{body}");

        // A ban decided after the unban is new information and still counts.
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(node.sync(action.clone(), now_ms()).await.0, StatusCode::ACCEPTED);
        assert_eq!(node.verdict(ip), BanVerdict::Drop);
        assert_eq!(node.saved(), [action]);
    }
}

/// The first delivery reached memory but not the database, or a peer simply repeats itself: the
/// rule is not new, and the row must still be there afterwards.
#[tokio::test]
async fn a_repeated_ban_that_memory_already_holds_is_still_saved() {
    let node = Node::start();
    let (action, created) = (drop_ip("198.51.100.8"), now_ms());
    let cmd = EnforcementCommand::new(action.clone(), None, 1, created, 3_600);
    node.bans.apply(&cmd, created);
    assert_eq!(node.sync(action.clone(), created).await.0, StatusCode::ACCEPTED);
    assert_eq!(node.saved(), [action]);
}

/// `created_at` is chosen by the sender: one day ahead makes a one-hour ban last 25 hours, past
/// the receiver's own `max_ttl_secs`.
#[tokio::test]
async fn a_ban_dated_in_the_future_cannot_outlive_the_local_maximum() {
    let node = Node::start();
    let (status, body) = node.sync(drop_ip("198.51.100.9"), now_ms() + DAY_MS).await;
    assert_eq!(node.verdict("198.51.100.9"), BanVerdict::Allow);
    assert_eq!(node.saved(), []);
    assert_eq!(status, StatusCode::OK, "resending it would not help");
    assert!(body.contains("ignored_future"), "{body}");

    // A clock a little ahead is normal, and only counts from now.
    let sent = now_ms() + 120_000;
    assert_eq!(node.sync(drop_ip("198.51.100.10"), sent).await.0, StatusCode::ACCEPTED);
    let bans = node.bans.list_active(now_ms());
    let ban = bans.iter().find(|b| b.target == "198.51.100.10").expect("banned");
    assert!(ban.expires_at_ms <= now_ms() + 3_600_000, "expires {} ms late", ban.expires_at_ms - now_ms() - 3_600_000);
}

/// A snapshot holds the newest 1,000 bans. Credential revocations are never sent to a peer, yet
/// they took the places of the bans that are.
#[tokio::test]
async fn local_only_rows_do_not_push_bans_out_of_the_snapshot() {
    let node = Node::start();
    let (id, ts) = (CanaryId([1; 8]), now_ms());
    let mut cmds = vec![EnforcementCommand::new(drop_ip("198.51.100.11"), Some(id), 0, ts, 3_600)];
    for n in 0..MAX_PEER_SNAPSHOT_BANS as u64 {
        let mut token_hash = [7; 32];
        token_hash[..8].copy_from_slice(&n.to_be_bytes());
        let revoke = EnforcementAction::RevokeCredential { canary_id: id, token_hash };
        cmds.push(EnforcementCommand::new(revoke, Some(id), n, ts, 3_600));
    }
    let actor = ActorKey::Ip(parse("198.51.100.11"));
    let trip = CanaryTripRecord {
        timestamp_ms: ts, actor: actor.clone(), canary_id: id, kind: CanaryKind::Route, token_hash: [1; 32],
        source: "snapshot".to_owned(), action: cmds[0].action.clone(), shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: ts, actor, actor_class: ActorClass::Scanner, containment: ContainmentState::Blocked,
        offense_count: 1, canary_id: Some(id), canary_kind: Some(CanaryKind::Route), action: None,
        decision: "deny_blocked".to_owned(), shadow_mode: false, reason: "snapshot".to_owned(),
    };
    node.store.record_trip_and_enqueue_atomic(&trip, &cmds, &audit).expect("save rows");

    let url = format!("http://{}", node.peer);
    let client = PeerMeshClient::new(
        std::slice::from_ref(&url), PEER_SECRET.to_vec(), "peer000000000002".to_owned(),
        Duration::from_secs(5), &PeerTlsClientConfig::default(), None,
    )
    .expect("mesh client");
    let snapshot = client.fetch_snapshot(&url).await.expect("snapshot");
    let actions: Vec<_> = snapshot.active_bans.into_iter().map(|env| env.action).collect();
    assert_eq!(actions, [drop_ip("198.51.100.11")]);
}

/// Peers may be configured by DNS name. The admin rule that only accepts IP literals as `Host`
/// answered 421 to every one of their requests.
#[tokio::test]
async fn a_peer_reached_by_name_is_served_and_browsers_are_still_refused() {
    let node = Node::start();
    let name = "peer-b.example.com";
    let get = reqwest::Method::GET;
    let (status, body) = node.signed(name, get.clone(), PEER_HEALTH_PATH, Vec::new(), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ban = serde_json::to_vec(&envelope(drop_ip("198.51.100.12"), now_ms())).expect("envelope");
    let (status, body) = node.signed(name, reqwest::Method::POST, PEER_SYNC_PATH, ban, None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    for header in [("origin", "https://evil.example"), ("sec-fetch-site", "cross-site")] {
        for host in [name, "127.0.0.1"] {
            let (status, _) = node.signed(host, get.clone(), PEER_HEALTH_PATH, Vec::new(), Some(header)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{header:?} on {host}");
        }
    }
    // The control plane keeps its DNS-rebinding protection.
    let url = format!("http://admin.example.com:{}/_haldir/admin/bans", node.admin.port());
    let admin = node.client.get(url).send().await.expect("admin by name");
    assert_eq!(admin.status(), StatusCode::MISDIRECTED_REQUEST);
}

/// A network written in IPv4-mapped form names IPv4 peers, but their addresses were compared with it
/// as IPv6, so every connection was closed.
#[tokio::test]
async fn an_ipv4_mapped_network_admits_its_ipv4_peers_only() {
    for (cidr, is_admitted) in [("::ffff:127.0.0.0/104", true), ("::ffff:198.51.100.0/120", false)] {
        let toml = format!("[http]\npeer_allowed_cidrs = [\"{cidr}\"]\n");
        let node = Node::start_admitting(HaldirConfig::from_toml(&toml).expect("config").http.peer_allowed_cidrs);
        let answer = node.client.get(format!("http://{}/healthz", node.peer)).send().await;
        assert_eq!(answer.is_ok_and(|r| r.status() == StatusCode::OK), is_admitted, "{cidr}");
    }
}

/// One saved event this version cannot read made the whole answer fail, so this node was missing from
/// every `haldir report --fleet`.
#[tokio::test]
async fn an_unreadable_audit_event_does_not_hide_the_others_from_a_peer() {
    let node = Node::start();
    for ip in ["198.51.100.21", "198.51.100.22"] {
        assert_eq!(node.sync(drop_ip(ip), now_ms()).await.0, StatusCode::ACCEPTED);
    }
    let raw = rusqlite::Connection::open(node._dir.path().join("haldir.db")).expect("raw");
    let sql = r#"UPDATE audit_events SET record_json = replace(record_json, '"drop_ip"', '"drop_xx"') WHERE id = 1"#;
    assert_eq!(raw.execute(sql, []).expect("damage"), 1);

    let url = format!("http://{}", node.peer);
    let client = PeerMeshClient::new(
        std::slice::from_ref(&url), PEER_SECRET.to_vec(), "peer000000000002".to_owned(),
        Duration::from_secs(5), &PeerTlsClientConfig::default(), None,
    )
    .expect("mesh client");
    let events = client.fetch_audit(&url).await.expect("peer audit").events;
    assert_eq!(events.iter().map(|e| e.actor.ip()).collect::<Vec<_>>(), [Some(parse("198.51.100.22"))]);
}
