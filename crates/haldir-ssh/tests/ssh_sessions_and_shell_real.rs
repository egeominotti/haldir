//! Real `russh` client sessions against a loopback `HaldirSshServer`: resource limits, public-key
//! probes, channel lifecycle and shell behaviour that would otherwise give the honeypot away.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorKey, CanaryEngine, CanaryId, CanaryKind, HaldirConfig, KeyRing, RegisteredCanary,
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
        let mut policy = HaldirConfig::default();
        policy.ssh.listen_addr = "127.0.0.1:0".to_owned();
        policy.ssh.host_key_path = dir.path().join("host_key").to_string_lossy().into_owned();
        policy.ssh.reject_first_n_auth_attempts = 0;
        policy.ssh.accepted_credentials = vec!["root:toor".to_owned(), "deploy:pw".to_owned()];
        let mut cfg = SshServerConfig::new(policy);
        cfg.auth_rejection_delay = Duration::from_millis(5);
        tune(&mut cfg);
        let server = HaldirSshServer::bind(
            cfg,
            SshDeps {
                ban_table: Arc::clone(&ban_table),
                canary_engine: Arc::new(CanaryEngine::new(
                    KeyRing::new(1, [0x42u8; 32], vec![]),
                    canaries,
                )),
                store: Some(store.clone()),
                llm: None,
                node_secret: [0x7Au8; 32],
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
    let (env, _, _) = exec(&mut session, "cat /srv/app/.env").await;
    let token = env.lines().find_map(|l| l.strip_prefix("SERVICE_API_SECRET=")).expect("token");
    let mut shell = open_shell(&mut session, true).await;
    let script = format!("{}echo {token}\nexit\n", "pwd\n".repeat(19));
    shell.data(script.as_bytes()).await.expect("send token");
    assert!(collect(&mut shell, Duration::from_secs(5)).await.closed);
    assert_eq!(pot.canary_trips().await, 1);
    pot.stop().await;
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
        ("ls / > /nope/out", "", "bash: /nope/out: No such file or directory\n", 1),
        ("echo 2 >/tmp/two; cat /tmp/two", "2\n", "", 0),
        ("echo 'a > b' \"2>&1\"", "a > b 2>&1\n", "", 0),
        ("cat /nope 2>/dev/null | wc -l", "0\n", "", 0),
        ("cat /nope 2>&1 | wc -l", "1\n", "", 0),
        ("cat /tmp/ids | cat > /tmp/copy; tail -n 1 /tmp/copy", "root\n", "", 0),
        (r#"echo "it's \"q\" a|b > c; d" | cat > /tmp/q; cat /tmp/q"#, "it's \"q\" a|b > c; d\n", "", 0),
        ("ss -tlnp 2>/dev/null | grep -i nothing-here", "", "", 1),
        // Error text sent to stdout or a file is made safe line by line as well, not dropped.
        ("cat /etc/shadow 2>&1", "cat: Permission denied\n", "", 1),
        ("ls /etc/hosts /etc/shadow 2>&1", "/etc/hosts\nls: Permission denied\n", "", 2),
        ("cat /etc/shadow 2>/tmp/e; cat /tmp/e", "cat: Permission denied\n", "", 0),
        // Several lines in one exec request run one after the other.
        ("hostname\nwhoami\r\nls /nope 2>/dev/null\n", "prod-app-01\nroot\n", "", 2),
        ("whoami\nhostname", "root\nprod-app-01\n", "", 0),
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
        ("boguscmd", "", "bash: boguscmd: command not found\n", 127),
        ("boguscmd 2>/dev/null", "", "", 127),
        ("boguscmd 2>&1", "bash: boguscmd: command not found\n", "", 127),
        ("cat /srv/app/.env | boguscmd", "", "bash: boguscmd: command not found\n", 127),
    ] {
        let got = exec(&mut session, cmd).await;
        assert_eq!(got, (out.to_owned(), err.to_owned(), Some(code)), "`{cmd}`");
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
        ("hostname | cat", "prod-app-01\n"),
        ("ss -tlnp | grep :22 | wc -l", "1\n"),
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
