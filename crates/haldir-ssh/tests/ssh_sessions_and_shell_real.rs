//! Real `russh` client sessions against a loopback `HaldirSshServer`: resource limits, public-key
//! probes, channel lifecycle and shell behaviour that would otherwise give the honeypot away.

mod machine;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorKey, CanaryEngine, CanaryId, CanaryKind, Company, EnforcementAction, HaldirConfig, KeyRing, RegisteredCanary,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_ssh::{HaldirSshServer, SshDeps, SshServerConfig};
use haldir_storage::SqliteStore;
use russh::client::AuthResult;
use russh::keys::ssh_key::public::{Ed25519PublicKey, KeyData};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, client};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x7A; 32];
const LOCALHOST: ActorKey = ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));

struct NoopClient;

impl client::Handler for NoopClient {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Holds only a public key: counts how often the server asks for a signature and never signs.
#[derive(Default)]
struct PublicHalfOnly {
    asked: usize,
}

#[derive(Debug)]
struct NoPrivateKey;

impl From<russh::SendError> for NoPrivateKey {
    fn from(_: russh::SendError) -> Self {
        Self
    }
}

impl russh::Signer for PublicHalfOnly {
    type Error = NoPrivateKey;

    async fn auth_sign(
        &mut self,
        _key: &russh::keys::agent::AgentIdentity,
        _hash_alg: Option<HashAlg>,
        _to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        self.asked += 1;
        Err(NoPrivateKey)
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

struct Honeypot {
    _dir: TempDir,
    addr: SocketAddr,
    store: SqliteStore,
    ban_table: Arc<BanTable>,
    tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), haldir_ssh::SshError>>,
}

impl Honeypot {
    /// `llm: None` and a real SQLite store, as in the default configuration.
    fn start(canaries: Vec<RegisteredCanary>, tune: impl FnOnce(&mut SshServerConfig)) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open sqlite");
        let ban_table = Arc::new(BanTable::new(vec![]));
        // The clients come from loopback, and by default a proxy is expected there.
        let mut policy = HaldirConfig { trusted_proxies: Vec::new(), ..HaldirConfig::default() };
        policy.ssh.listen_addr = "127.0.0.1:0".to_owned();
        policy.ssh.host_key_path = dir.path().join("host_key").to_string_lossy().into_owned();
        policy.ssh.reject_first_n_auth_attempts = 0;
        policy.ssh.accepted_credentials = vec!["root:toor".to_owned(), "deploy:pw".to_owned()];
        let mut cfg = SshServerConfig::new(policy);
        cfg.auth_rejection_delay = Duration::from_millis(5);
        tune(&mut cfg);
        let mut engine = CanaryEngine::new(KeyRing::new(1, [0x42u8; 32], vec![]), canaries);
        engine.set_aws_account(Company::of(&NODE_SECRET).account);
        let server = HaldirSshServer::bind(
            cfg,
            SshDeps {
                ban_table: Arc::clone(&ban_table),
                canary_engine: Arc::new(engine),
                store: Some(store.clone()),
                llm: None,
                node_secret: NODE_SECRET,
            },
        )
        .expect("bind ssh");
        let addr = server.local_addr();
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(server.serve(rx));
        Self { _dir: dir, addr, store, ban_table, tx, task }
    }

    async fn connect(&self, window_size: u32) -> client::Handle<NoopClient> {
        let cfg = client::Config { window_size, ..client::Config::default() };
        client::connect(Arc::new(cfg), self.addr, NoopClient).await.expect("connect")
    }

    async fn login_with_window(&self, user: &str, window_size: u32) -> client::Handle<NoopClient> {
        let mut session = self.connect(window_size).await;
        let password = if user == "root" { "toor" } else { "pw" };
        let auth = session.authenticate_password(user, password).await.expect("auth");
        assert!(auth.success(), "{user} must be able to log in");
        session
    }

    async fn login(&self, user: &str) -> client::Handle<NoopClient> {
        self.login_with_window(user, client::Config::default().window_size).await
    }

    async fn canary_trips(&self) -> u64 {
        self.store.count_rows_async().await.expect("counts").canary_trips
    }

    fn verdict(&self) -> BanVerdict {
        self.ban_table.check(&LOCALHOST, None, now_unix_ms())
    }

    async fn stop(self) {
        let _ = self.tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("shutdown timeout")
            .expect("join")
            .expect("server ok");
    }
}

#[derive(Debug, Default)]
struct Transcript {
    stdout: String,
    stderr: String,
    code: Option<u32>,
    closed: bool,
}

/// Collects everything the server sends on `channel` until it closes or `limit` passes.
async fn collect(channel: &mut Channel<client::Msg>, limit: Duration) -> Transcript {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut transcript = Transcript::default();
    let _ = tokio::time::timeout(limit, async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => err.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => transcript.code = Some(exit_status),
                ChannelMsg::Close => {
                    transcript.closed = true;
                    break;
                }
                _ => {}
            }
        }
    })
    .await;
    transcript.stdout = String::from_utf8_lossy(&out).into_owned();
    transcript.stderr = String::from_utf8_lossy(&err).into_owned();
    transcript
}

async fn exec(session: &mut client::Handle<NoopClient>, cmd: &str) -> (String, String, Option<u32>) {
    let mut channel = session.channel_open_session().await.expect("open channel");
    channel.exec(true, cmd.as_bytes()).await.expect("exec");
    let t = collect(&mut channel, Duration::from_secs(20)).await;
    assert!(t.closed, "exec channel for `{cmd}` never closed");
    (t.stdout, t.stderr, t.code)
}

async fn open_shell(session: &mut client::Handle<NoopClient>, pty: bool) -> Channel<client::Msg> {
    let channel = session.channel_open_session().await.expect("open shell channel");
    if pty {
        channel.request_pty(true, "xterm", 80, 24, 0, 0, &[]).await.expect("pty");
    }
    channel.request_shell(true).await.expect("shell");
    channel
}

/// Sends `input` over and over; true if the server ends the session within 20 seconds.
async fn ends_when_flooded(
    session: &client::Handle<NoopClient>,
    shell: &Channel<client::Msg>,
    input: &[u8],
) -> bool {
    let flood = async {
        while shell.data(input).await.is_ok() {}
        std::future::pending::<()>().await;
    };
    let ended = async {
        while !session.is_closed() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        () = flood => false,
        () = ended => true,
        () = tokio::time::sleep(Duration::from_secs(20)) => false,
    }
}

fn pubkey_canary(key: &PublicKey) -> RegisteredCanary {
    RegisteredCanary {
        id: CanaryId([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]),
        kind: CanaryKind::SshPubKey,
        token: key.fingerprint(HashAlg::Sha256).to_string(),
        secret: None,
        scope: "ssh:pubkey".to_owned(),
        revoked: false,
        created_at_ms: now_unix_ms(),
    }
}

fn proxy_v2_preamble(src: impl Into<IpAddr>) -> Vec<u8> {
    let mut pkt = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    match src.into() {
        IpAddr::V4(src) => {
            pkt.extend_from_slice(b"\x21\x11\x00\x0c");
            pkt.extend_from_slice(&src.octets());
            pkt.extend_from_slice(&[127, 0, 0, 1]);
        }
        IpAddr::V6(src) => {
            pkt.extend_from_slice(b"\x21\x21\x00\x24");
            pkt.extend_from_slice(&src.octets());
            pkt.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        }
    }
    pkt.extend_from_slice(&50_000u16.to_be_bytes());
    pkt.extend_from_slice(&2222u16.to_be_bytes());
    pkt
}

/// True if the server sends its SSH identification string within two seconds.
async fn serves_banner(stream: &mut TcpStream) -> bool {
    let mut buf = [0u8; 4];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut buf)).await;
    matches!(read, Ok(Ok(_))) && &buf == b"SSH-"
}

// ---- Resource limits -------------------------------------------------------------------------

#[tokio::test]
async fn test_real_ssh_shut_window_bounds_channels_and_programs_per_channel() {
    let pot = Honeypot::start(vec![], |_| {});
    let stalled = pot.login_with_window("deploy", 0).await;

    // One program per channel: a second exec on the same channel must not run.
    let first = stalled.channel_open_session().await.expect("first channel");
    first.exec(true, "cat /etc/passwd").await.expect("exec 1");
    first.exec(true, "mkdir /tmp/second").await.expect("exec 2");

    // Channels whose output the client never takes still count towards the cap of four.
    let mut held = vec![first];
    for _ in 0..3 {
        let channel = stalled.channel_open_session().await.expect("channel below the cap");
        channel.exec(true, "cat /etc/passwd").await.expect("exec");
        held.push(channel);
    }
    assert!(
        stalled.channel_open_session().await.is_err(),
        "a fifth channel must be refused while four outputs are still queued"
    );

    let mut other = pot.login("deploy").await;
    let (listing, _, _) = exec(&mut other, "ls /tmp").await;
    assert!(!listing.contains("second"), "second exec on one channel ran: {listing:?}");
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_shell_waits_for_a_client_that_keeps_its_window_shut() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut stalled = pot.login_with_window("deploy", 0).await;
    let shell = open_shell(&mut stalled, true).await;
    let mut script = "cat /etc/passwd /etc/passwd /etc/passwd /etc/passwd\n".repeat(8);
    script.push_str("mkdir /tmp/last\n");
    shell.data(script.as_bytes()).await.expect("send script");
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut other = pot.login("deploy").await;
    let (listing, _, _) = exec(&mut other, "ls /tmp").await;
    assert!(
        !listing.contains("last"),
        "commands kept running although none of their output was taken: {listing:?}"
    );

    // The input held back for such a client is bounded too: the session ends, not the memory.
    let line = format!("echo {}\n", "A".repeat(4000));
    assert!(ends_when_flooded(&stalled, &shell, line.as_bytes()).await, "waiting input must be bounded");

    // So is echo: Ctrl-C prints `^C` and never submits a line.
    let mut stalled = pot.login_with_window("deploy", 0).await;
    let shell = open_shell(&mut stalled, true).await;
    assert!(ends_when_flooded(&stalled, &shell, &[0x03; 4096]).await, "waiting echo must be bounded");
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_small_window_client_still_gets_complete_output() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut small = pot.login_with_window("deploy", 16 * 1024).await;
    let (_, _, code) = exec(&mut small, &format!("echo {} > /tmp/chunk", "A".repeat(3800))).await;
    assert_eq!(code, Some(0));
    let big = ["cat /tmp/chunk /tmp/chunk /tmp/chunk"; 8].join("; ");
    for _ in 0..6 {
        let (out, _, _) = exec(&mut small, &big).await;
        assert_eq!(out.len(), haldir_core::MAX_SHELL_OUTPUT_BYTES);
    }

    // The same through a shell: every line is answered as the client takes the output.
    let mut shell = open_shell(&mut small, true).await;
    let mut script = "cat /tmp/chunk /tmp/chunk /tmp/chunk\n".repeat(12);
    script.push_str("exit\n");
    shell.data(script.as_bytes()).await.expect("send script");
    let t = collect(&mut shell, Duration::from_secs(20)).await;
    assert!(t.closed, "shell must reach `exit`");
    assert_eq!(t.stdout.matches("AAAA").count(), 12 * 3 * 3800 / 4);
    pot.stop().await;
}

/// A TCP relay for one client that counts what the server sends.
async fn counting_relay(upstream: SocketAddr) -> (SocketAddr, Arc<std::sync::atomic::AtomicU64>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
    let addr = listener.local_addr().expect("relay addr");
    let sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counter = Arc::clone(&sent);
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.expect("accept");
        let server = TcpStream::connect(upstream).await.expect("connect upstream");
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.into_split();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
        });
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n @ 1..) = from_server.read(&mut buf).await {
            counter.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            if to_client.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
    });
    (addr, sent)
}

#[tokio::test]
async fn test_real_ssh_tiny_client_packet_size_does_not_multiply_output() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut setup = pot.login("deploy").await;
    let (_, _, code) = exec(&mut setup, &format!("echo {} > /tmp/c", "A".repeat(3800))).await;
    assert_eq!(code, Some(0));

    let (relay, sent) = counting_relay(pot.addr).await;
    let cfg = client::Config {
        maximum_packet_size: 1,
        window_size: 64 << 20,
        ..client::Config::default()
    };
    let mut session = client::connect(Arc::new(cfg), relay, NoopClient).await.expect("connect");
    assert!(session.authenticate_password("deploy", "pw").await.expect("auth").success());
    // Refusing such a channel is a correct answer.
    let Ok(mut channel) = session.channel_open_session().await else {
        return pot.stop().await;
    };
    let before = sent.load(std::sync::atomic::Ordering::Relaxed);
    let cmd = format!("cat{}", " /tmp/c".repeat(17));
    channel.exec(true, cmd.as_bytes()).await.expect("exec");
    let t = collect(&mut channel, Duration::from_secs(60)).await;
    let wire = sent.load(std::sync::atomic::Ordering::Relaxed) - before;
    // A packet for every byte would take 36 bytes or more each, 2.3 MB.
    assert!(wire < 1 << 20, "{} bytes of output became {wire} bytes", t.stdout.len());
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_shut_window_hides_no_tiny_packet_size() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut setup = pot.login("deploy").await;
    let (_, _, code) = exec(&mut setup, &format!("echo {} > /tmp/c", "A".repeat(3800))).await;
    assert_eq!(code, Some(0));

    // The window is shut, so nobody can tell what size of packet this client asked for. A small
    // output waits for it, but not one that could become megabytes of packets.
    let stalled = pot.login_with_window("deploy", 0).await;
    let channel = stalled.channel_open_session().await.expect("channel");
    channel.exec(true, "cat /etc/passwd").await.expect("small exec");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!stalled.is_closed(), "a small output may wait");
    let channel = stalled.channel_open_session().await.expect("channel");
    let cmd = format!("cat{}", " /tmp/c".repeat(17));
    channel.exec(true, cmd.as_bytes()).await.expect("big exec");
    for _ in 0..100 {
        if stalled.is_closed() {
            return pot.stop().await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("64 KiB wait for a client that may want a packet for every byte");
}

/// A TCP relay that stops handing on what the server sends once the flag is set.
async fn stalling_relay(upstream: SocketAddr) -> (SocketAddr, Arc<std::sync::atomic::AtomicBool>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
    let addr = listener.local_addr().expect("relay addr");
    let stalled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&stalled);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let server = TcpStream::connect(upstream).await.expect("connect upstream");
            let (mut from_client, mut to_client) = client.into_split();
            let (mut from_server, mut to_server) = server.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
            });
            let flag = Arc::clone(&flag);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    if flag.load(std::sync::atomic::Ordering::Relaxed) {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    let Ok(n @ 1..) = from_server.read(&mut buf).await else { return };
                    if to_client.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, stalled)
}

#[tokio::test]
async fn test_real_ssh_output_nobody_takes_is_bounded_over_all_sessions() {
    const SESSIONS: usize = 8;
    let pot = Honeypot::start(vec![], |_| {});
    let mut other = pot.login("deploy").await;
    let fill = format!("echo -n '{}' > /tmp/n", "\n".repeat(4000));
    assert_eq!(exec(&mut other, &fill).await.2, Some(0));
    let join = format!("cat{} > /tmp/m", " /tmp/n".repeat(16));
    assert_eq!(exec(&mut other, &join).await.2, Some(0));

    let (relay, stalled) = stalling_relay(pot.addr).await;
    let cfg = Arc::new(client::Config { window_size: 1 << 28, ..client::Config::default() });
    let mut shells = Vec::new();
    for _ in 0..SESSIONS {
        let mut session = client::connect(Arc::clone(&cfg), relay, NoopClient).await.expect("connect");
        assert!(session.authenticate_password("deploy", "pw").await.expect("auth").success());
        let shell = open_shell(&mut session, true).await;
        shells.push((session, shell));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    stalled.store(true, std::sync::atomic::Ordering::Relaxed);

    let mut finished = 0;
    for (i, (_session, shell)) in shells.iter().enumerate() {
        let script = format!("{}mkdir /tmp/last{i}\n", "cat /tmp/m\n".repeat(62));
        shell.data(script.as_bytes()).await.expect("send script");
        let mut done = false;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let (listing, _, _) = exec(&mut other, "ls /tmp").await;
            if listing.lines().any(|l| l == format!("last{i}")) {
                done = true;
                break;
            }
        }
        if !done {
            break;
        }
        finished += 1;
    }
    // 62 x 64000 newlines leave as 7.9 MB of CRLF per session, and nobody took any of it.
    assert!(finished < SESSIONS, "{finished} sessions hold about 8 MB each of output nobody took");

    // Another client still gets its output, also with several lines at once.
    let mut shell = open_shell(&mut other, true).await;
    shell.data("cat /tmp/n\ncat /tmp/n\nexit\n".as_bytes()).await.expect("send");
    let t = collect(&mut shell, Duration::from_secs(20)).await;
    assert!(t.closed && t.stdout.matches("\r\n").count() > 8000, "the other client was cut off");

    // What the stalled sessions held is free again once they are gone.
    drop(shells);
    stalled.store(false, std::sync::atomic::Ordering::Relaxed);
    let mut finished = 0;
    for _ in 0..100 {
        let mut session = pot.login_with_window("deploy", 1 << 28).await;
        let mut shell = open_shell(&mut session, true).await;
        let script = format!("{}exit\n", "cat /tmp/m\n".repeat(60));
        shell.data(script.as_bytes()).await.expect("send script");
        let done = collect(&mut shell, Duration::from_secs(60)).await.closed;
        finished = if done && !session.is_closed() { finished + 1 } else { 0 };
        if finished == SESSIONS {
            return pot.stop().await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("sessions that ended still count");
}

/// A TCP relay for one client. From the first change of the switch on it takes nothing more from the
/// server, and from the second one on it sends the server bytes of its own, as fast as they go.
/// The answer of the task: how much of the server's output had reached the relay without being
/// taken, and how many bytes the server accepted.
async fn hostile_relay(
    upstream: SocketAddr,
    mut switch: watch::Receiver<u8>,
) -> (SocketAddr, tokio::task::JoinHandle<(usize, usize)>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
    let addr = listener.local_addr().expect("relay addr");
    let task = tokio::spawn(async move {
        let (client, _) = listener.accept().await.expect("accept");
        let socket = tokio::net::TcpSocket::new_v4().expect("socket");
        // What waits here is not in the server.
        socket.set_send_buffer_size(16 * 1024).expect("small send buffer");
        let server = socket.connect(upstream).await.expect("connect upstream");
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.into_split();
        let mut stalled = switch.clone();
        let down = tokio::spawn(async move {
            tokio::select! {
                _ = tokio::io::copy(&mut from_server, &mut to_client) => {}
                _ = stalled.wait_for(|at| *at >= 1) => {}
            }
            (from_server, to_client) // Keeps both ends open.
        });
        tokio::select! {
            _ = tokio::io::copy(&mut from_client, &mut to_server) => {}
            _ = switch.wait_for(|at| *at >= 2) => {}
        }
        let (mut from_server, _to_client) = down.await.expect("down");
        let mut waiting = vec![0u8; 16 << 20];
        let arrived = tokio::time::timeout(Duration::from_secs(1), from_server.peek(&mut waiting)).await;
        let arrived = arrived.map_or(0, |bytes| bytes.expect("peek"));
        let mut sent = 0;
        let chunk = [0u8; 16 * 1024];
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(1), to_server.write(&chunk)).await {
            sent += n;
        }
        (arrived, sent)
    });
    (addr, task)
}

/// Linux counts what waits in sockets towards the memory limit of the service, and lets it grow to
/// several megabytes for each connection.
#[tokio::test]
async fn test_real_ssh_sockets_of_a_stalled_client_hold_little() {
    const LINES: usize = 100;
    // More output than the sockets of both ends take together, 6 and 4 MB with the settings of Linux.
    const LINES_NOT_TAKEN: usize = 300;
    let pot = Honeypot::start(vec![], |_| {});
    let mut other = pot.login("deploy").await;
    let fill = format!("echo -n '{}' > /tmp/a", "a".repeat(3900));
    assert_eq!(exec(&mut other, &fill).await.2, Some(0));
    let join = format!("cat{} > /tmp/m", " /tmp/a".repeat(16));
    assert_eq!(exec(&mut other, &join).await.2, Some(0));

    let (switch, seen) = watch::channel(0u8);
    let (relay, flooded) = hostile_relay(pot.addr, seen).await;
    let cfg = client::Config { window_size: 1 << 28, ..client::Config::default() };
    let mut session = client::connect(Arc::new(cfg), relay, NoopClient).await.expect("connect");
    assert!(session.authenticate_password("deploy", "pw").await.expect("auth").success());
    // A fast transfer in both directions first: the buffers grow with it.
    let upload = session.channel_open_session().await.expect("channel");
    for _ in 0..256 {
        upload.data(&[0u8; 32 * 1024][..]).await.expect("upload");
    }
    let mut shell = open_shell(&mut session, true).await;
    // Typed by a task of its own: the client stops when it has to send and nobody takes its messages.
    let mut input = shell.make_writer();
    tokio::spawn(async move {
        for _ in 0..LINES {
            input.write_all(b"cat /tmp/m\n").await.expect("send");
        }
    });
    let mut taken = 0;
    while taken < LINES * 62_400 {
        let msg = tokio::time::timeout(Duration::from_secs(20), shell.wait()).await.expect("output");
        if let Some(ChannelMsg::Data { data }) = msg {
            taken += data.len();
        }
    }

    // The client stalls. Every line in a packet of its own, so that each is within all limits.
    switch.send(1).expect("stall");
    for i in 0..LINES_NOT_TAKEN {
        shell.data(format!("cat /tmp/m; mkdir /tmp/d{i}\n").as_bytes()).await.expect("send");
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (listing, _, _) = exec(&mut other, "ls /tmp").await;
    let written = listing.lines().filter(|name| name.starts_with('d')).count() * 62_400;
    switch.send(2).expect("flood");
    let (arrived, received) = tokio::time::timeout(Duration::from_secs(30), flooded).await.expect("limit").expect("relay");
    let held = written.saturating_sub(arrived);
    // macOS keeps about 500 KiB of input for a buffer of this size. Without the bound it is several MB.
    let limit = if cfg!(target_os = "linux") { 512 * 1024 } else { 1024 * 1024 };
    assert!(
        held < limit && received < limit,
        "a client that takes nothing left {held} bytes of output and {received} bytes of input in the server"
    );
    pot.stop().await;
}

/// The connections to `port` that the system still has although the server has closed them, by what waits on each.
#[cfg(target_os = "linux")]
fn left_behind(port: u16) -> Vec<usize> {
    let (table, port) = (std::fs::read_to_string("/proc/net/tcp").expect("table"), format!(":{port:04X}"));
    let waits = |line: &str| {
        let field: Vec<&str> = line.split_whitespace().collect();
        let queue = usize::from_str_radix(field.get(4)?.split(':').next()?, 16).ok()?;
        (field.get(1)?.ends_with(&port) && *field.get(9)? == "0" && queue > 1).then_some(queue)
    };
    table.lines().skip(1).filter_map(waits).collect()
}

/// No limit counts these any more, but the memory of the service holds what the client has not taken.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_real_ssh_ended_sessions_leave_nothing_in_the_system() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut other = pot.login("deploy").await;
    let fill = format!("echo -n '{}' > /tmp/a", "a".repeat(3900));
    assert_eq!(exec(&mut other, &fill).await.2, Some(0));
    let join = format!("cat{} > /tmp/m", " /tmp/a".repeat(16));
    assert_eq!(exec(&mut other, &join).await.2, Some(0));
    let (relay, stalled) = stalling_relay(pot.addr).await;
    let mut sessions = Vec::new();
    for _ in 0..4 {
        let cfg = client::Config { window_size: 1 << 28, ..client::Config::default() };
        let mut session = client::connect(Arc::new(cfg), relay, NoopClient).await.expect("connect");
        assert!(session.authenticate_password("deploy", "pw").await.expect("auth").success());
        let shell = open_shell(&mut session, true).await;
        sessions.push((session, shell));
    }
    stalled.store(true, std::sync::atomic::Ordering::Relaxed);
    // Little enough that all of it is in the sockets of both ends, and none in the session.
    for _ in 0..3 {
        for (_, shell) in &sessions { shell.data(&b"cat /tmp/m\n"[..]).await.expect("send"); }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The relay tells the server that the clients have gone, and still takes nothing from it.
    for (session, _) in &sessions {
        session.disconnect(russh::Disconnect::ByApplication, "", "en").await.expect("say goodbye");
    }
    drop(sessions);
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(left_behind(pot.addr.port()), Vec::<usize>::new(), "bytes on connections that nobody counts");
    pot.stop().await;
}

/// HTTP takes half of the memory of the service. What the sessions can hold has to fit into the
/// rest, or both together have the daemon killed.
#[tokio::test]
async fn test_real_ssh_sessions_fit_into_the_memory_of_the_service() {
    let served = async |limit: Option<u64>| {
        let pot = Honeypot::start(vec![], |cfg| {
            cfg.policy.ssh.proxy_protocol_v2 = true;
            cfg.policy.trusted_proxies = vec!["127.0.0.0/8".parse().expect("cidr")];
            *cfg = cfg.clone().with_memory_limit(limit);
        });
        let mut open = Vec::new();
        for client in 0..80u8 {
            let mut stream = TcpStream::connect(pot.addr).await.expect("connect");
            stream.write_all(&proxy_v2_preamble([198, 51, 100, client])).await.expect("preamble");
            let served = serves_banner(&mut stream).await;
            open.push((stream, served));
        }
        let served = open.iter().filter(|(_, served)| *served).count();
        pot.stop().await;
        served
    };
    assert_eq!(served(None).await, 80);
    assert_eq!(served(Some(512 << 20)).await, 48);
    assert_eq!(served(Some(256 << 20)).await, 24);
}

#[tokio::test]
async fn test_real_ssh_waiting_input_is_counted_over_all_shells_of_a_session() {
    let pot = Honeypot::start(vec![], |_| {});
    // 200 KB for each shell, whose lines wait because the client does not take their echo.
    let script = format!("echo {}\n", "A".repeat(4000)).repeat(50);
    for (shells, may_wait) in [(2, true), (4, false)] {
        let (relay, stalled) = stalling_relay(pot.addr).await;
        let cfg = client::Config { window_size: 1024, ..client::Config::default() };
        let mut session = client::connect(Arc::new(cfg), relay, NoopClient).await.expect("connect");
        assert!(session.authenticate_password("deploy", "pw").await.expect("auth").success());
        let mut open = Vec::new();
        for _ in 0..shells {
            open.push(open_shell(&mut session, true).await);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        stalled.store(true, std::sync::atomic::Ordering::Relaxed);
        for shell in &open {
            let _ = tokio::time::timeout(Duration::from_secs(5), shell.data(script.as_bytes())).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        stalled.store(false, std::sync::atomic::Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(1)).await;
        // The server has ended it by now, but the client still has input on its way, and on FreeBSD it takes longer to notice.
        for _ in 0..100 {
            if may_wait || session.is_closed() { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(!session.is_closed(), may_wait, "{shells} shells with 200 KB of input each");
    }
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_dropped_output_counts_towards_the_limits_of_a_line() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut session = pot.login("deploy").await;
    // 64 KB that the sanitizer refuses, and as much that it lets through.
    let fill = format!("echo -n '{}' > /tmp/a", "a".repeat(3900));
    assert_eq!(exec(&mut session, &fill).await.2, Some(0));
    let join = format!("cat{} > /tmp/good; cat /tmp/good > /tmp/bad", " /tmp/a".repeat(16));
    assert_eq!(exec(&mut session, &join).await.2, Some(0));
    assert_eq!(exec(&mut session, "echo ' https://evil.test/' >> /tmp/bad").await.2, Some(0));

    // Checking it takes time although nothing is printed, so a line cannot have it done 16 times.
    let line = format!("{}mkdir /tmp/last", "cat /tmp/bad; ".repeat(15));
    assert_eq!(exec(&mut session, &line).await.0, "");
    let (listing, _, _) = exec(&mut session, "ls /tmp").await;
    assert!(!listing.contains("last"), "15 dropped outputs of 64 KB were checked for one line");

    // One of them, or a search that prints a lot, leaves enough for the rest of an ordinary line.
    let (out, _, _) = exec(&mut session, "cat /tmp/bad; grep -r aaaa / | wc -l; mkdir /tmp/end; ls /tmp").await;
    assert!(out.lines().any(|line| line == "end"), "{out:?}");
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_big_pastes_and_files_stay_within_the_limits() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut session = pot.login_with_window("deploy", 1 << 28).await;
    let fill = format!("echo -n '{}' > /tmp/n", "\n".repeat(4000));
    assert_eq!(exec(&mut session, &fill).await.2, Some(0));
    let join = format!("cat{} > /tmp/m", " /tmp/n".repeat(16));
    assert_eq!(exec(&mut session, &join).await.2, Some(0));

    // 60 lines whose output is all line ends, which a terminal gets as CRLF.
    let mut shell = open_shell(&mut session, true).await;
    let script = format!("{}exit\n", "cat /tmp/m\n".repeat(60));
    shell.data(script.as_bytes()).await.expect("send script");
    let t = collect(&mut shell, Duration::from_secs(60)).await;
    assert!(t.closed, "the shell must reach `exit`");
    assert!(t.stdout.matches("\r\n").count() >= 60 * 64_000);

    // Files of 1 MB together, written and read again by several sessions.
    let script: String = (0..15).map(|i| format!("cat /tmp/m > /tmp/f{i}; echo {i} >> /tmp/f{i}\n")).collect();
    let mut shell = open_shell(&mut session, true).await;
    shell.data(format!("{script}exit\n").as_bytes()).await.expect("send");
    assert!(collect(&mut shell, Duration::from_secs(60)).await.closed);
    let mut other = pot.login("root").await;
    for i in 0..15 {
        let (out, err, code) = exec(&mut other, &format!("cat /tmp/f{i}")).await;
        assert_eq!((err.as_str(), code), ("", Some(0)), "f{i}");
        assert!(out == format!("{}{i}\n", "\n".repeat(64_000)), "f{i} has {} bytes", out.len());
    }
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_login_grace_frees_slots_held_without_logging_in() {
    let pot = Honeypot::start(vec![], |cfg| {
        cfg.max_sessions = 2;
        cfg.login_grace = Duration::from_secs(1);
    });
    let mut worker = pot.login("deploy").await;
    let mut silent = TcpStream::connect(pot.addr).await.expect("silent");
    assert!(serves_banner(&mut silent).await);
    let mut refused = TcpStream::connect(pot.addr).await.expect("over the cap");
    assert!(!serves_banner(&mut refused).await, "both slots are taken");

    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut next = TcpStream::connect(pot.addr).await.expect("next");
    assert!(serves_banner(&mut next).await, "the silent connection must have lost its slot");
    let (who, _, _) = exec(&mut worker, "whoami").await;
    assert_eq!(who, "deploy\n", "a session that logged in outlives the grace time");
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_per_address_session_cap() {
    let pot = Honeypot::start(vec![], |cfg| {
        cfg.max_sessions = 16;
        cfg.max_sessions_per_ip = 2;
        cfg.policy.enforce.ipv6_prefix_ban_len = Some(64);
        cfg.policy.ssh.proxy_protocol_v2 = true;
        cfg.policy.trusted_proxies = vec!["127.0.0.0/8".parse().expect("cidr")];
    });
    let mut held = Vec::new();
    let greedy = Ipv4Addr::new(198, 51, 100, 7);
    for expected in [true, true, false] {
        let mut stream = TcpStream::connect(pot.addr).await.expect("connect");
        stream.write_all(&proxy_v2_preamble(greedy)).await.expect("preamble");
        assert_eq!(serves_banner(&mut stream).await, expected, "after {} sessions", held.len());
        held.push(stream);
    }
    let mut other = TcpStream::connect(pot.addr).await.expect("connect other");
    other.write_all(&proxy_v2_preamble(Ipv4Addr::new(198, 51, 100, 8))).await.expect("preamble");
    assert!(serves_banner(&mut other).await, "another address must still be served");

    // Changing the address within one IPv6 prefix does not get around the cap.
    for (src, expected) in [
        ("2001:db8::1", true),
        ("2001:db8::2", true),
        ("2001:db8::3", false),
        ("2001:db8:0:1::1", true),
    ] {
        let mut stream = TcpStream::connect(pot.addr).await.expect("connect");
        let src: Ipv6Addr = src.parse().expect("v6");
        stream.write_all(&proxy_v2_preamble(src)).await.expect("preamble");
        assert_eq!(serves_banner(&mut stream).await, expected, "{src}");
        held.push(stream);
    }

    // A trusted proxy that names no client stands for many clients and is not capped.
    for _ in 0..3 {
        let mut plain = TcpStream::connect(pot.addr).await.expect("connect plain");
        plain.write_all(b"SSH-2.0-client\r\n").await.expect("client id");
        assert!(serves_banner(&mut plain).await, "trusted proxy must not be capped");
        held.push(plain);
    }
    pot.stop().await;
}

// ---- Public keys -----------------------------------------------------------------------------

#[tokio::test]
async fn test_real_ssh_unknown_public_key_is_refused_at_the_probe() {
    let pot = Honeypot::start(vec![], |_| {});
    let key = PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).expect("keygen");
    let mut session = pot.connect(1 << 20).await;
    let mut signer = PublicHalfOnly::default();
    let res = session
        .authenticate_publickey_with("root", key.public_key().clone(), None, &mut signer)
        .await;
    assert_eq!(signer.asked, 0, "server answered PK_OK for an unknown key");
    assert!(matches!(res, Ok(AuthResult::Failure { .. })), "got {res:?}");
    // The connection survives and a password still works, as with sshd.
    assert!(session.authenticate_password("root", "toor").await.expect("password").success());
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_planted_public_key_canary_trips_without_private_key() {
    // `haldir canary plant` writes a `.pub` file whose private half nobody has.
    let planted = PublicKey::new(KeyData::Ed25519(Ed25519PublicKey([0x5Cu8; 32])), "");
    let pot = Honeypot::start(vec![pubkey_canary(&planted)], |_| {});
    let mut session = pot.connect(1 << 20).await;
    let mut signer = PublicHalfOnly::default();
    for _ in 0..2 {
        let _ = session
            .authenticate_publickey_with("root", planted.clone(), None, &mut signer)
            .await;
    }
    assert_eq!(pot.canary_trips().await, 1, "one trip per key and session");
    assert_eq!(pot.verdict(), BanVerdict::Drop);
    pot.stop().await;
}

// ---- Channel lifecycle -----------------------------------------------------------------------

#[tokio::test]
async fn test_real_ssh_subsystem_request_is_refused_at_once() {
    let pot = Honeypot::start(vec![], |_| {});
    let session = pot.login("root").await;
    let mut channel = session.channel_open_session().await.expect("open");
    channel.request_subsystem(true, "sftp").await.expect("subsystem");
    let reply = tokio::time::timeout(Duration::from_secs(2), channel.wait()).await;
    assert!(matches!(reply, Ok(Some(ChannelMsg::Failure))), "got {reply:?}");
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_shell_fed_from_stdin_ends_at_eof() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut session = pot.login("root").await;
    let mut shell = open_shell(&mut session, false).await;
    shell.data(&b"whoami\nmkdir /tmp/last"[..]).await.expect("send");
    shell.eof().await.expect("eof");
    let t = collect(&mut shell, Duration::from_secs(3)).await;
    assert!(t.closed, "channel still open after EOF: {t:?}");
    assert_eq!(t.code, Some(0));
    assert!(t.stdout.contains("root\r\n"), "{t:?}");
    let (listing, _, _) = exec(&mut session, "ls /tmp").await;
    assert!(listing.contains("last"), "the unterminated last line must run: {listing:?}");

    // Two shells of one session: EOF on one leaves the line being typed in the other alone.
    let mut typing = open_shell(&mut session, true).await;
    typing.data(&b"mkdir /tmp/unfin"[..]).await.expect("type");
    let mut ended = open_shell(&mut session, false).await;
    ended.data(&b"pwd"[..]).await.expect("type");
    ended.eof().await.expect("eof");
    let t = collect(&mut ended, Duration::from_secs(3)).await;
    assert!(t.closed && t.stdout.contains("/root\r\n"), "{t:?}");
    typing.data(&b"ished\rexit\r"[..]).await.expect("type");
    assert!(collect(&mut typing, Duration::from_secs(3)).await.closed);
    let (listing, _, _) = exec(&mut session, "ls /tmp").await;
    assert_eq!(listing, "last\nunfinished\n");
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_every_pasted_line_runs() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut session = pot.login("root").await;

    // 19 commands and `exit` in one data packet.
    let mut shell = open_shell(&mut session, true).await;
    let mut script: String = (0..19).map(|i| format!("mkdir /tmp/d{i}\n")).collect();
    script.push_str("exit\n");
    shell.data(script.as_bytes()).await.expect("send");
    let t = collect(&mut shell, Duration::from_secs(5)).await;
    assert!(t.closed, "`exit` on line 20 must close the channel");
    let (listing, _, _) = exec(&mut session, "ls /tmp").await;
    for i in 0..19 {
        assert!(listing.lines().any(|l| l == format!("d{i}")), "d{i} missing in {listing:?}");
    }

    // More output than the client's window: nothing is lost and nobody is disconnected.
    let (_, _, code) = exec(&mut session, &format!("echo {} > /tmp/c", "A".repeat(3800))).await;
    assert_eq!(code, Some(0));
    let mut shell = open_shell(&mut session, true).await;
    let mut script = format!("cat{}\n", " /tmp/c".repeat(17)).repeat(60);
    script.push_str("exit\n");
    shell.data(script.as_bytes()).await.expect("send big");
    let t = collect(&mut shell, Duration::from_secs(60)).await;
    assert!(t.closed, "shell must finish the paste");
    assert_eq!(t.stdout.matches("AAAA").count(), 60 * 17 * 3800 / 4);

    // A stolen token on line 20 is still seen.
    let token = steal_key(&mut session).await;
    let mut shell = open_shell(&mut session, true).await;
    let script = format!("{}echo {token}\nexit\n", "pwd\n".repeat(19));
    shell.data(script.as_bytes()).await.expect("send token");
    assert!(collect(&mut shell, Duration::from_secs(5)).await.closed);
    assert_eq!(pot.canary_trips().await, 2, "the file was read, then the key was used");
    pot.stop().await;
}

async fn steal_key(session: &mut client::Handle<NoopClient>) -> String {
    let app = machine::app_folder(&exec(session, "ps aux").await.0);
    machine::aws_key_id(&exec(session, &format!("cat {app}/.env")).await.0)
}

// ---- Shell behaviour -------------------------------------------------------------------------

#[tokio::test]
async fn test_real_ssh_blocked_error_text_never_names_a_policy() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut session = pot.login("deploy").await;
    for cmd in [
        "cat /etc/shadow",
        "cat ~/.ssh/id_rsa",
        "ls ~/.ssh/id_rsa",
        "cat /nope/id_rsa",
        "ls > /nope/id_rsa",
    ] {
        let (out, err, code) = exec(&mut session, cmd).await;
        assert!(!err.contains("policy") && !out.contains("policy"), "{cmd}: {err:?}");
        let name = if cmd.contains('>') { "bash" } else { &cmd[..cmd.find(' ').expect("command")] };
        assert!(err.starts_with(&format!("{name}: ")), "{cmd}: {err:?}");
        assert_ne!(code, Some(0), "{cmd}");
    }
    let (_, err, code) = exec(&mut session, "cat /etc/shadow").await;
    assert_eq!((err.as_str(), code), ("cat: Permission denied\n", Some(1)));
    // Only the rejected line changes.
    let (_, err, _) = exec(&mut session, "cat /nope /etc/shadow").await;
    assert_eq!(err, "cat: /nope: No such file or directory\ncat: Permission denied\n");

    let mut shell = open_shell(&mut session, true).await;
    shell.data(&b"cat /etc/shadow\rexit\r"[..]).await.expect("type");
    let t = collect(&mut shell, Duration::from_secs(5)).await;
    assert!(!t.stderr.contains("policy") && !t.stdout.contains("policy"), "{t:?}");
    assert_eq!(t.stderr, "cat: Permission denied\r\n");
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_redirects_and_variables_reach_the_builtins() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut session = pot.login("root").await;
    let (hosts, _, _) = exec(&mut session, "cat /etc/hosts").await;
    let (root_dir, _, _) = exec(&mut session, "ls /").await;
    let (hostname, _, _) = exec(&mut session, "hostname").await;
    let root_id = "uid=0(root) gid=0(root) groups=0(root)\n";

    // (command, stdout, stderr, exit code)
    for (cmd, out, err, code) in [
        ("cat /etc/hosts 2>/dev/null", hosts.as_str(), "", 0),
        ("cat /etc/hosts 2>&1", hosts.as_str(), "", 0),
        ("ls / 2> /dev/null", root_dir.as_str(), "", 0),
        ("hostname 2>/dev/null", hostname.as_str(), "", 0),
        ("id 2>/dev/null", root_id, "", 0),
        ("cat /nope 2>/dev/null", "", "", 1),
        ("cat /nope 2>&1", "cat: /nope: No such file or directory\n", "", 1),
        ("cat /nope >/dev/null 2>&1", "", "", 1),
        ("cat /nope 2>&1 >/dev/null", "cat: /nope: No such file or directory\n", "", 1),
        ("cat /etc/hosts &>/dev/null", "", "", 0),
        ("cat /etc/hosts /nope > /dev/null", "", "cat: /nope: No such file or directory\n", 1),
        ("echo ok > /dev/null", "", "", 0),
        ("echo ok 2>/dev/null", "ok\n", "", 0),
        ("echo ok 2>/tmp/x", "ok\n", "", 0),
        ("cat /tmp/x", "", "", 0),
        ("ls / > /tmp/out", "", "", 0),
        ("cat /tmp/out", root_dir.as_str(), "", 0),
        ("id >> /tmp/ids; whoami >> /tmp/ids", "", "", 0),
        ("cat /tmp/ids", "uid=0(root) gid=0(root) groups=0(root)\nroot\n", "", 0),
        ("cat /nope > /tmp/both 2>&1", "", "", 1),
        ("cat /tmp/both", "cat: /nope: No such file or directory\n", "", 0),
        ("ls / > /nope/out", "", "bash: line 1: /nope/out: No such file or directory\n", 1),
        ("echo 2 >/tmp/two; cat /tmp/two", "2\n", "", 0),
        ("echo 'a > b' \"2>&1\"", "a > b 2>&1\n", "", 0),
        ("cat /nope 2>/dev/null | wc -l", "0\n", "", 0),
        ("cat /nope 2>&1 | wc -l", "1\n", "", 0),
        ("cat /tmp/ids | cat > /tmp/copy; tail -n 1 /tmp/copy", "root\n", "", 0),
        (r#"echo "it's \"q\" a|b > c; d" | cat > /tmp/q; cat /tmp/q"#, "it's \"q\" a|b > c; d\n", "", 0),
        ("ss -tlnp 2>/dev/null | grep -i nothing-here", "", "", 1),
        // Several lines in one exec request run one after the other.
        ("hostname\nwhoami\r\nls /nope 2>/dev/null\n", &format!("{hostname}root\n"), "", 2),
        ("whoami\nhostname", &format!("root\n{hostname}"), "", 0),
        ("echo 'a\nb'", "a\nb\n", "", 0),
        ("cd /nope 2>/dev/null &&\necho a\n\nwhoami |\nwc -l | cat\necho c", "1\nc\n", "", 0),
        // Each redirection copies the overlay, so one command may only have a few.
        (">/tmp/m >/tmp/m >/tmp/m >/tmp/m; cat /tmp/m", "", "", 0),
        (&">/tmp/n".repeat(9), "", "", 1),
        ("cat /tmp/n", "", "cat: /tmp/n: No such file or directory\n", 1),
        ("echo $HOME ${USER} $LOGNAME", "/root root root\n", "", 0),
        ("echo \"$HOME:$PWD\" '$HOME' \\$HOME", "/root:/root $HOME $HOME\n", "", 0),
        ("cd /tmp && echo x > $PWD/pwd && cat /tmp/pwd", "x\n", "", 0),
        // Syntax the shell cannot run is never blamed on a command that exists.
        ("cat < /etc/hosts", "", "", 1),
        ("echo $(id)", "", "", 1),
        ("boguscmd", "", "bash: line 1: boguscmd: command not found\n", 127),
        ("boguscmd 2>/dev/null", "", "", 127),
        ("boguscmd 2>&1", "bash: line 1: boguscmd: command not found\n", "", 127),
        ("cat /etc/hosts | boguscmd", "", "bash: line 1: boguscmd: command not found\n", 127),
    ] {
        let got = exec(&mut session, cmd).await;
        assert_eq!(got, (out.to_owned(), err.to_owned(), Some(code)), "`{cmd}`");
    }
    // Error text sent to stdout or a file is made safe line by line as well, not dropped.
    let mut session = pot.login("deploy").await;
    for (cmd, out, code) in [
        ("cat /etc/shadow 2>&1", "cat: Permission denied\n", 1),
        ("ls /etc/hosts /etc/shadow 2>&1", "/etc/hosts\nls: Permission denied\n", 2),
        ("cat /etc/shadow 2>/tmp/e; cat /tmp/e", "cat: Permission denied\n", 0),
        ("cat /root/.bashrc 2>&1; cd /root 2>&1; pwd", "cat: /root/.bashrc: Permission denied\nbash: line 1: cd: /root: Permission denied\n/home/deploy\n", 0),
        ("cd /etc; cat shadow 2>&1", "cat: shadow: Permission denied\n", 1),
    ] {
        assert_eq!(exec(&mut session, cmd).await, (out.to_owned(), String::new(), Some(code)), "`{cmd}`");
    }
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_chain_operators_follow_bash() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut session = pot.login("root").await;
    for (cmd, out, code) in [
        ("ls /nope && echo a && echo b; echo c", "c\n", 0),
        ("ls /nope && echo a", "", 2),
        ("cd /nope && ls; mkdir /tmp/after; ls /tmp", "after\n", 0),
        ("cd /tmp || cd /var; pwd", "/tmp\n", 0),
        ("cd /nope || cd /var; pwd", "/var\n", 0),
        ("cat /nope && echo a || echo b", "b\n", 0),
        ("echo a || echo b && echo c", "a\nc\n", 0),
        ("echo 'x || y'", "x || y\n", 0),
    ] {
        let (got, _, got_code) = exec(&mut session, cmd).await;
        assert_eq!((got.as_str(), got_code), (out, Some(code)), "`{cmd}`");
    }
    pot.stop().await;
}

#[tokio::test]
async fn test_real_ssh_persona_and_host_commands_survive_pipelines() {
    let pot = Honeypot::start(vec![], |_| {});
    let mut root = pot.login("root").await;
    for (cmd, expected) in [
        ("whoami | cat", "root\n"),
        ("id | head -1", "uid=0(root) gid=0(root) groups=0(root)\n"),
        ("env | grep USER", "USER=root\n"),
        ("cat /etc/hosts | whoami", "root\n"),
        ("hostname | cat", &format!("{}\n", Company::of(&NODE_SECRET).app.name)),
        // One for IPv4 and one for IPv6.
        ("ss -tlnp | grep :22 | wc -l", "2\n"),
        ("ls / | cat | cat | cat | cat | grep etc", "etc\n"),
        ("cd /tmp | cat; pwd", "/root\n"),
        // Quoting a command name, a common way around filters, does not change who runs it.
        ("\\whoami", "root\n"),
        ("w\"ho\"ami | cat", "root\n"),
        ("'id'", "uid=0(root) gid=0(root) groups=0(root)\n"),
        ("\\touch /tmp/kept", ""),
        ("ls /tmp", "kept\n"),
    ] {
        let (out, err, code) = exec(&mut root, cmd).await;
        assert_eq!((out.as_str(), err.as_str(), code), (expected, "", Some(0)), "`{cmd}`");
    }
    let mut deploy = pot.login("deploy").await;
    let (who, _, _) = exec(&mut deploy, "whoami | cat").await;
    assert_eq!(who, "deploy\n");
    pot.stop().await;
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

/// Without PROXY protocol v2 every visitor of a proxy has its address, so a ban would hit all of them.
#[tokio::test]
async fn test_real_ssh_proxy_that_names_no_client_is_recorded_but_not_banned() {
    let (log, _guard) = Log::start();
    let planted = PublicKey::new(KeyData::Ed25519(Ed25519PublicKey([0x5Cu8; 32])), "");
    let pot = Honeypot::start(vec![pubkey_canary(&planted)], |cfg| {
        cfg.policy.ssh.proxy_protocol_v2 = true;
        cfg.policy.trusted_proxies = vec!["127.0.0.0/8".parse().expect("cidr")];
    });

    let mut session = pot.connect(1 << 20).await;
    let mut signer = PublicHalfOnly::default();
    let _ = session.authenticate_publickey_with("root", planted.clone(), None, &mut signer).await;
    assert_eq!((pot.canary_trips().await, pot.verdict()), (1, BanVerdict::Allow), "a canary key");

    let mut session = pot.login("deploy").await;
    let stolen = steal_key(&mut session).await;
    let _ = exec(&mut session, &format!("echo {stolen}")).await;
    assert_eq!((pot.canary_trips().await, pot.verdict()), (3, BanVerdict::Allow), "a file with keys, and one of them in a command");

    let audits = pot.store.list_audit_events_async(16).await.expect("audits");
    let named = audits.iter().filter(|audit| audit.reason.starts_with("unnamed_client_of_proxy_")).count();
    assert_eq!(named, 2, "{audits:?}");
    let queued = pot.store.claim_pending_outbox_async(now_unix_ms() + 1_000, 16).await.expect("outbox");
    assert!(queued.iter().all(|cmd| matches!(cmd.action, EnforcementAction::AuditOnly { .. })), "{queued:?}");
    let warnings = log.warnings();
    // Two if a minute began in between.
    assert!((1..=2).contains(&warnings.len()) && warnings[0].contains("ssh.proxy_protocol_v2"), "{warnings:?}");

    // The same proxy, now with the address of the client: that one is banned, also if it is one of the proxies.
    for client in [Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(127, 0, 0, 9)] {
        let mut stream = TcpStream::connect(pot.addr).await.expect("connect");
        stream.write_all(&proxy_v2_preamble(client)).await.expect("preamble");
        let mut session = client::connect_stream(Arc::new(client::Config::default()), stream, NoopClient).await.expect("ssh");
        let _ = session.authenticate_publickey_with("root", planted.clone(), None, &mut signer).await;
        assert_eq!(pot.ban_table.check(&ActorKey::Ip(client.into()), None, now_unix_ms()), BanVerdict::Drop, "{client}");
        assert_eq!(pot.verdict(), BanVerdict::Allow);
    }
    pot.stop().await;
}
