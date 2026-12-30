//! A node on loopback, and a visitor who only has what the network gives him.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, Company, HaldirConfig, KeyRing, RegisteredCanary, derive_ssh_default_credentials,
};
use haldir_enforce::BanTable;
use haldir_ssh::{HaldirSshServer, SshDeps, SshServerConfig};
use haldir_storage::{SavedEvent, SqliteStore};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{ChannelMsg, Names, client};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::machine::app_folder;

pub struct AnyHostKey;

impl client::Handler for AnyHostKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Tells which host key the server has shown.
pub struct HostKey(pub tokio::sync::mpsc::Sender<PublicKey>);

impl client::Handler for HostKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else { return Ok(false) };
        Ok(self.0.send(key.clone()).await.is_ok())
    }
}

/// Tells when a key exchange is done.
pub struct Exchanges(pub tokio::sync::mpsc::Sender<()>);

impl client::Handler for Exchanges {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn kex_done(&mut self, _secret: Option<&[u8]>, _names: &Names, _session: &mut client::Session) -> Result<(), Self::Error> {
        let _ = self.0.send(()).await;
        Ok(())
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs()
}

pub fn secret_of(number: u8) -> [u8; 32] {
    *blake3::hash(&[number]).as_bytes()
}

pub struct Node {
    pub secret: [u8; 32],
    pub addr: SocketAddr,
    pub store: SqliteStore,
    pub ban_table: Arc<BanTable>,
    /// A key that was left somewhere for a thief.
    pub planted: Arc<PrivateKey>,
    dir: TempDir,
    tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), haldir_ssh::SshError>>,
}

impl Node {
    /// `banner`: another one than the default.
    pub fn start(number: u8, banner: Option<&str>) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let host_key = dir.path().join("ssh_host_ed25519_key");
        Self::start_in(dir, &host_key, number, banner)
    }

    pub fn start_in(dir: TempDir, host_key: &Path, number: u8, banner: Option<&str>) -> Self {
        let secret = secret_of(number);
        let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open sqlite");
        let ban_table = Arc::new(BanTable::new(vec![]));
        let mut policy = HaldirConfig { trusted_proxies: vec!["127.0.0.0/8".parse().expect("cidr")], ..HaldirConfig::default() };
        policy.ssh.listen_addr = "127.0.0.1:0".to_owned();
        policy.ssh.host_key_path = host_key.to_string_lossy().into_owned();
        policy.ssh.reject_first_n_auth_attempts = 0;
        policy.ssh.proxy_protocol_v2 = true;
        if let Some(banner) = banner {
            policy.ssh.banner = banner.to_owned();
        }
        let planted = PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).expect("key");
        let canary = RegisteredCanary {
            id: CanaryId([number; 8]),
            kind: CanaryKind::SshPubKey,
            token: planted.public_key().fingerprint(HashAlg::Sha256).to_string(),
            secret: None,
            scope: "ssh:pubkey".to_owned(),
            revoked: false,
            created_at_ms: now_secs() * 1_000,
        };
        let mut engine = CanaryEngine::new(KeyRing::new(1, secret, vec![]), vec![canary]);
        engine.set_aws_account(Company::of(&secret).account);
        let mut cfg = SshServerConfig::new(policy);
        cfg.auth_rejection_delay = Duration::from_millis(5);
        cfg.tarpit_interval = Duration::from_millis(1);
        let deps = SshDeps {
            ban_table: Arc::clone(&ban_table),
            canary_engine: Arc::new(engine),
            store: Some(store.clone()),
            llm: None,
            node_secret: secret,
        };
        let server = HaldirSshServer::bind(cfg, deps).expect("bind ssh");
        let addr = server.local_addr();
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(server.serve(rx));
        Self { secret, addr, store, ban_table, planted: Arc::new(planted), dir, tx, task }
    }

    /// The name and the password of the account that is not `root`.
    pub fn service_login(&self) -> (String, String) {
        let [_, service] = derive_ssh_default_credentials(&self.secret);
        service
    }

    pub fn root_login(&self) -> (String, String) {
        let [root, _] = derive_ssh_default_credentials(&self.secret);
        root
    }

    /// A connection that comes from `visitor`, as a proxy in front of the node reports it.
    pub async fn connect(&self, visitor: Ipv4Addr) -> TcpStream {
        let mut stream = TcpStream::connect(self.addr).await.expect("connect");
        let mut head = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
        head.extend_from_slice(&visitor.octets());
        head.extend_from_slice(&[127, 0, 0, 1, 0xC3, 0x50, 0, 22]);
        stream.write_all(&head).await.expect("proxy header");
        stream
    }

    pub async fn login(&self, visitor: Ipv4Addr, login: (String, String)) -> Visitor {
        self.log_in_on(self.connect(visitor).await, login).await
    }

    /// The visitor that the server takes for a user with a password, on a connection of his own.
    pub async fn log_in_on(&self, stream: TcpStream, (user, password): (String, String)) -> Visitor {
        let mut session = client::connect_stream(Arc::new(client::Config::default()), stream, AnyHostKey).await.expect("ssh");
        assert!(session.authenticate_password(user.clone(), password).await.expect("auth").success(), "{user}");
        Visitor { session, user }
    }

    /// Logs in with the planted key.
    pub async fn login_as_thief(&self, visitor: Ipv4Addr) -> Visitor {
        let stream = self.connect(visitor).await;
        let mut session = client::connect_stream(Arc::new(client::Config::default()), stream, AnyHostKey).await.expect("ssh");
        let key = PrivateKeyWithHashAlg::new(Arc::clone(&self.planted), None);
        assert!(session.authenticate_publickey("deploy", key).await.expect("auth").success());
        Visitor { session, user: "deploy".to_owned() }
    }

    /// What the node has noted down, oldest first.
    pub async fn events(&self) -> Vec<SavedEvent> {
        self.store.load_events_async(None, 0, 100).await.expect("events").events
    }

    /// Returns the folder with its keys and its database.
    pub async fn stop(self) -> TempDir {
        let _ = self.tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), self.task).await.expect("timeout").expect("join").expect("server");
        self.dir
    }
}

pub struct Visitor {
    session: client::Handle<AnyHostKey>,
    pub user: String,
}

impl Visitor {
    /// What a command prints, without a terminal, as in `ssh host 'command'`.
    pub async fn run(&mut self, line: &str) -> String {
        let mut channel = self.session.channel_open_session().await.expect("channel");
        channel.exec(true, line.as_bytes()).await.expect("exec");
        let mut out = Vec::new();
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => out.extend_from_slice(&data),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// Types `lines` in a terminal and returns the whole screen.
    pub async fn type_in(&mut self, lines: &[&str]) -> String {
        let mut channel = self.session.channel_open_session().await.expect("channel");
        channel.request_pty(true, "xterm", 80, 24, 0, 0, &[]).await.expect("pty");
        channel.request_shell(true).await.expect("shell");
        for line in lines.iter().chain(&["exit"]) {
            channel.data(format!("{line}\r").as_bytes()).await.expect("type");
        }
        let mut out = Vec::new();
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => out.extend_from_slice(&data),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        String::from_utf8(out).expect("text").replace("\r\n", "\n")
    }

    /// A second window that stays open until the channel is dropped.
    pub async fn open_terminal(&mut self) -> russh::Channel<client::Msg> {
        let mut channel = self.session.channel_open_session().await.expect("channel");
        channel.request_pty(true, "xterm", 80, 24, 0, 0, &[]).await.expect("pty");
        channel.request_shell(true).await.expect("shell");
        while !matches!(channel.wait().await.expect("a prompt"), ChannelMsg::Data { .. }) {}
        channel
    }

    /// Ends the connection.
    pub async fn leave(self) {
        self.session.disconnect(russh::Disconnect::ByApplication, "", "en").await.expect("disconnect");
        let _ = self.session.await;
    }

    pub async fn app_folder(&mut self) -> String {
        app_folder(&self.run("ps aux").await)
    }
}

/// Types `text` and returns what appears until the screen ends with `end`.
pub async fn type_until(channel: &mut russh::Channel<client::Msg>, text: &str, end: &str) -> String {
    channel.data(text.as_bytes()).await.expect("type");
    let mut screen = String::new();
    let shown = tokio::time::timeout(Duration::from_secs(10), async {
        while !screen.ends_with(end) {
            match channel.wait().await.expect("an open channel") {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => screen.push_str(std::str::from_utf8(&data).expect("text")),
                _ => {}
            }
        }
    });
    assert!(shown.await.is_ok(), "no {end:?} after {text:?}, but {screen:?}");
    screen.replace("\r\n", "\n")
}

/// Each name list of the first packet of the server, by its place in RFC 4253 section 7.1.
pub async fn offered(mut stream: TcpStream) -> BTreeMap<&'static str, Vec<String>> {
    stream.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.expect("banner");
    let mut read = Vec::new();
    let (at, len) = loop {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.expect("read");
        assert!(n > 0, "closed before its first packet");
        read.extend_from_slice(&chunk[..n]);
        if let Some(end) = read.windows(2).position(|w| w == b"\r\n") {
            let at = end + 2;
            if let Some(size) = read.get(at..at + 4) {
                let len = u32::from_be_bytes(size.try_into().expect("four")) as usize;
                if read.len() >= at + 4 + len {
                    break (at, len);
                }
            }
        }
    };
    let packet = &read[at + 4..at + 4 + len];
    assert_eq!(packet[1], 20, "SSH_MSG_KEXINIT");
    let mut rest = &packet[2 + 16..];
    let mut lists = BTreeMap::new();
    for name in ["kex", "host key", "cipher", "cipher back", "mac", "mac back", "compression", "compression back"] {
        let size = u32::from_be_bytes(rest[..4].try_into().expect("four")) as usize;
        let text = std::str::from_utf8(&rest[4..4 + size]).expect("ascii");
        lists.insert(name, text.split(',').map(str::to_owned).collect());
        rest = &rest[4 + size..];
    }
    lists
}

/// What a node offers when the RSA key of its first start is made, which happens in the background.
pub async fn offered_with_rsa(node: &Node, visitor: Ipv4Addr) -> BTreeMap<&'static str, Vec<String>> {
    let started = Instant::now();
    loop {
        let lists = offered(node.connect(visitor).await).await;
        if lists["host key"].len() == 4 || started.elapsed() > Duration::from_secs(60) {
            return lists;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Runs of digits read the same on every node.
pub fn masked(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for c in line.trim().replace('\t', " ").chars() {
        match c {
            '0'..='9' if out.ends_with('#') => {}
            '0'..='9' => out.push('#'),
            ' ' if out.ends_with(' ') => {}
            _ => out.push(c),
        }
    }
    out
}

/// Seconds since 1970 of a date in UTC.
pub fn secs(year: i64, month: i64, day: i64, clock: &str) -> u64 {
    let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * m + 2) / 5 + day - 1 - 719_468;
    let mut parts = clock.split(':').map(|part| part.get(..2).unwrap_or(part).parse::<i64>().expect("number"));
    let mut next = || parts.next().unwrap_or(0);
    let at = days * 86_400 + next() * 3_600 + next() * 60 + next();
    u64::try_from(at).expect("after 1970")
}

pub fn month(name: &str) -> i64 {
    let names = "JanFebMarAprMayJunJulAugSepOctNovDec";
    names.find(name).map(|at| at as i64 / 3 + 1).unwrap_or_else(|| panic!("no month: {name}"))
}

/// Reads `2026-12-30 10:28:05`, or the same with a `T`.
pub fn iso(text: &str) -> u64 {
    let mut date = text[..10].split('-').map(|part| part.parse::<i64>().expect("number"));
    let mut next = || date.next().expect("three parts");
    let (year, month, day) = (next(), next(), next());
    secs(year, month, day, text.get(11..).unwrap_or("0:0"))
}
