//! A node with all four services on loopback, and small clients that speak to it as real ones do.
#![allow(dead_code)]

pub mod mysql;
pub mod postgres;
pub mod phrases;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{ActorKey, CanaryEngine, CanaryId, Company, DecoyServicesConfig, HaldirConfig, KeyRing, ReaderKeys};
use haldir_decoy::{DecoyDeps, DecoyReloadHandle, HaldirDecoyServer};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_storage::SqliteStore;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::watch;

pub const ANNA: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
pub const BEN: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
/// So long a decoy may take for an answer.
pub const PATIENCE: Duration = Duration::from_secs(10);

pub struct Node {
    pub secret: [u8; 32],
    pub company: Company,
    pub store: SqliteStore,
    pub bans: Arc<BanTable>,
    pub redis: SocketAddr,
    pub mysql: SocketAddr,
    pub postgres: SocketAddr,
    pub elastic: SocketAddr,
    pub reload: DecoyReloadHandle,
    pub config: HaldirConfig,
    tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    dir: TempDir,
}

pub fn keyring() -> KeyRing {
    KeyRing::new(1, [0x42; 32], Vec::new())
}

/// The engine as the HTTP side of a node builds it, without anything that the decoys registered.
pub fn http_engine(secret: &[u8; 32]) -> CanaryEngine {
    let mut engine = CanaryEngine::new(keyring(), Vec::new());
    engine.set_aws_account(Company::of(secret).account);
    engine
}

impl Node {
    pub fn number(number: u8) -> Self {
        Self::start(*blake3::hash(&[number]).as_bytes())
    }

    /// Nobody is banned here, because the visitors of these tests come back.
    pub fn start(secret: [u8; 32]) -> Self {
        Self::with(secret, &["127.0.0.0/8"])
    }

    /// A node that bans, as in production.
    pub fn that_bans(number: u8) -> Self {
        Self::with(*blake3::hash(&[number]).as_bytes(), &[])
    }

    fn with(secret: [u8; 32], allowlist: &[&str]) -> Self {
        let any = || Some("127.0.0.1:0".to_owned());
        let config = HaldirConfig {
            shadow_mode: false,
            trusted_proxies: Vec::new(),
            allowlist_cidrs: allowlist.iter().map(|network| network.parse().expect("network")).collect(),
            decoy_services: DecoyServicesConfig {
                enabled: true,
                redis_listen_addr: any(),
                mysql_listen_addr: any(),
                postgres_listen_addr: any(),
                elasticsearch_listen_addr: any(),
                max_connections: 32,
                max_connections_per_ip: 16,
                idle_timeout_secs: 5,
            },
            ..HaldirConfig::default()
        };
        let dir = TempDir::new().expect("directory");
        let store = SqliteStore::open(&dir.path().join("decoy.db")).expect("store");
        let bans = Arc::new(BanTable::new(config.allowlist_cidrs.clone()));
        let deps = DecoyDeps {
            ban_table: Arc::clone(&bans),
            canary_engine: Arc::new(CanaryEngine::new(keyring(), Vec::new())),
            store: Some(store.clone()),
            node_secret: secret,
        };
        let server = HaldirDecoyServer::bind(config.clone(), deps).expect("bind");
        let at = |addr: Option<SocketAddr>| addr.expect("bound");
        let (redis, mysql) = (at(server.redis_addr()), at(server.mysql_addr()));
        let (postgres, elastic) = (at(server.postgres_addr()), at(server.elasticsearch_addr()));
        let reload = server.reload_handle();
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(async move { server.serve(rx).await.expect("serve") });
        Self { secret, company: Company::of(&secret), store, bans, redis, mysql, postgres, elastic, reload, config, tx, task, dir }
    }

    pub fn keys_of(&self, visitor: Ipv4Addr) -> ReaderKeys {
        ReaderKeys::of(&http_engine(&self.secret), &self.secret, IpAddr::V4(visitor))
    }

    pub fn is_banned(&self, visitor: Ipv4Addr) -> bool {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("time").as_millis() as u64;
        self.bans.check(&ActorKey::Ip(IpAddr::V4(visitor)), None, now) != BanVerdict::Allow
    }

    /// Reason and given keys of the events of a visitor, the newest first.
    pub async fn events(&self, visitor: Ipv4Addr) -> Vec<(String, Vec<CanaryId>)> {
        let all = self.store.load_events_async(None, 0, 500).await.expect("events").events;
        all.into_iter().rev().filter(|event| event.record.actor == ActorKey::Ip(IpAddr::V4(visitor))).map(|event| (event.record.reason.to_string(), event.given_keys)).collect()
    }

    /// The events, as soon as there are so many. An answer is with the visitor before it is written down.
    pub async fn events_after(&self, visitor: Ipv4Addr, count: usize) -> Vec<(String, Vec<CanaryId>)> {
        let end = tokio::time::Instant::now() + PATIENCE;
        loop {
            let events = self.events(visitor).await;
            if events.len() >= count { return events; }
            assert!(tokio::time::Instant::now() < end, "only {events:?} of {count}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn stop(self) {
        let _ = self.tx.send(true);
        self.task.await.expect("server");
    }
}

pub async fn connect(from: Ipv4Addr, to: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().expect("socket");
    socket.bind((from, 0).into()).expect("address of the visitor");
    socket.connect(to).await.expect("connect")
}

/// Everything that comes back for `bytes`, until the decoy closes.
pub async fn send(from: Ipv4Addr, to: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut stream = connect(from, to).await;
    let mut answer = Vec::new();
    let all = async {
        stream.write_all(bytes).await?;
        stream.shutdown().await?;
        stream.read_to_end(&mut answer).await
    };
    let _ = tokio::time::timeout(PATIENCE, all).await.expect("the decoy closes");
    answer
}

pub async fn redis(from: Ipv4Addr, to: SocketAddr, commands: &str) -> String {
    let bytes = send(from, to, format!("{commands}\r\nQUIT\r\n").as_bytes()).await;
    let text = String::from_utf8(bytes).expect("text");
    text.strip_suffix("+OK\r\n").expect("answer to QUIT").to_owned()
}

/// Status line with headers, and body.
pub async fn http(from: Ipv4Addr, to: SocketAddr, method: &str, target: &str, body: &str) -> (String, String) {
    let request = format!(
        "{method} {target} HTTP/1.1\r\nHost: es:9200\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let answer = String::from_utf8(send(from, to, request.as_bytes()).await).expect("text");
    let (head, body) = answer.split_once("\r\n\r\n").expect("head");
    if head.contains("chunked") { (head.to_owned(), unchunked(body)) } else { (head.to_owned(), body.to_owned()) }
}

pub async fn get(from: Ipv4Addr, to: SocketAddr, target: &str) -> String {
    http(from, to, "GET", target, "").await.1
}

pub async fn get_json(from: Ipv4Addr, to: SocketAddr, target: &str) -> serde_json::Value {
    let body = get(from, to, target).await;
    serde_json::from_str(&body).unwrap_or_else(|err| panic!("{target}: {err}: {body}"))
}

fn unchunked(mut body: &str) -> String {
    let mut whole = String::new();
    while let Some((size, rest)) = body.split_once("\r\n") {
        let size = usize::from_str_radix(size, 16).expect("size of a chunk");
        whole.push_str(&rest[..size]);
        body = rest[size..].strip_prefix("\r\n").expect("end of a chunk");
        if size == 0 { break; }
    }
    whole
}
