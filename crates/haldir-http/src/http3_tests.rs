//! Real clients at the real listener, while the state of the server is one that only a siege brings about.

use std::net::Ipv6Addr;
use std::path::Path;
use std::process::Command;

use bytes::Buf as _;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use rustls_pki_types::pem::PemObject as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};

use super::*;
use crate::effort::Effort;
use crate::{HaldirHttpServer, HttpDeps, HttpServerConfig};

/// 64 for HTTP/3 if there is so little memory.
const LITTLE: u64 = 128 << 20;

fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("openssl");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn certificate(dir: &Path) -> (String, String, String) {
    let at = |name: &str| dir.join(name).to_string_lossy().into_owned();
    openssl(&["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", &at("ca.key"), "-out", &at("ca.crt")]);
    std::fs::write(at("ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:shop\n").expect("ext");
    openssl(&["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=site", "-keyout", &at("key"), "-out", &at("csr")]);
    openssl(&["x509", "-req", "-in", &at("csr"), "-CA", &at("ca.crt"), "-CAkey", &at("ca.key"), "-CAcreateserial", "-days", "1", "-extfile", &at("ext"), "-out", &at("crt")]);
    (at("crt"), at("key"), at("ca.crt"))
}

struct Site { http3: SocketAddr, tcp: SocketAddr, effort: Effort, tls: rustls::ClientConfig, _stop: watch::Sender<bool>, _dir: tempfile::TempDir }

fn site(listen: &str, adjust: impl FnOnce(&mut HaldirConfig)) -> Site {
    let dir = tempfile::TempDir::new().expect("dir");
    let (cert, key, ca) = certificate(dir.path());
    let mut policy = HaldirConfig { mode: DeploymentMode::Standalone, shadow_mode: false, trusted_proxies: Vec::new(), allowlist_cidrs: Vec::new(), ..HaldirConfig::default() };
    policy.http.listen_addr = listen.to_owned();
    policy.http.http3_listen_addr = Some(listen.to_owned());
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    (policy.http.tls_cert_path, policy.http.tls_key_path, policy.http.enable_http3) = (Some(cert), Some(key), true);
    adjust(&mut policy);
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy).with_memory_limit(Some(LITTLE)), deps).expect("bind");
    let (http3, tcp, effort) = (server.http3_addr().expect("http3"), server.local_addr(), server.state.begin.effort.clone());
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(server.serve(stopped));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls_pki_types::CertificateDer::from_pem_slice(&std::fs::read(ca).expect("ca")).expect("ca")).expect("add ca");
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions().expect("versions").with_root_certificates(roots).with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    Site { http3, tcp, effort, tls, _stop: stop, _dir: dir }
}

impl Site {
    fn client(&self, from: &str) -> quinn::Endpoint {
        let tls = quinn::crypto::rustls::QuicClientConfig::try_from(self.tls.clone()).expect("tls");
        let mut endpoint = quinn::Endpoint::client(from.parse().expect("address")).expect("endpoint");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(tls)));
        endpoint
    }

    /// The headers and the size of a page over HTTP/3.
    async fn page(&self, from: &str) -> Result<(axum::http::HeaderMap, usize), quinn::ConnectionError> {
        let conn = self.client(from).connect(self.http3, "shop").expect("connect").await?;
        let (mut driver, mut requests) = h3::client::new(h3_quinn::Connection::new(conn)).await.expect("h3");
        tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
        let mut stream = requests.send_request(axum::http::Request::get("https://shop/").body(()).expect("request")).await.expect("send");
        stream.finish().await.expect("finish");
        let (answer, mut size) = (stream.recv_response().await.expect("answer"), 0);
        while let Some(part) = stream.recv_data().await.expect("body") { size += part.remaining(); }
        Ok((answer.headers().clone(), size))
    }

    /// The first packets of `many` clients that never go on, those of one client together.
    async fn first_packets(&self, many: usize) -> Vec<Vec<Vec<u8>>> {
        let nobody = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let (endpoint, to) = (self.client("127.0.0.1:0"), nobody.local_addr().expect("address"));
        let (mut all, mut seen, mut buf) = (Vec::new(), Vec::<Vec<u8>>::new(), vec![0; 65_536]);
        for _ in 0..many {
            let connecting = endpoint.connect(to, "shop").expect("connect");
            let (mut name, mut packets) = (Vec::new(), Vec::new());
            while let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(if packets.is_empty() { 500 } else { 5 }), nobody.recv_from(&mut buf)).await {
                let of = buf[6..6 + usize::from(buf[5])].to_vec();
                // The one before gives up, which would also end its connection at the site.
                if seen.contains(&of) { continue; }
                name = of;
                packets.push(buf[..n].to_vec());
            }
            drop(connecting);
            assert!(!packets.is_empty());
            seen.push(name);
            all.push(packets);
        }
        all
    }
}

fn refused<T>(result: &Result<T, quinn::ConnectionError>) -> bool {
    matches!(result, Err(quinn::ConnectionError::ConnectionClosed(close)) if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED)
}

/// Whoever has used too much of the processors waited for its turn with a place, and quinn kept up to 10 MiB for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_owes_processor_time_is_sent_to_tcp_and_has_no_place() {
    let site = site("127.0.0.1:0", |_| {});
    site.effort.owe(network([127, 0, 0, 2].into()), Duration::from_secs(5));
    let mut asked = JoinSet::new();
    for _ in 0..8 {
        let client = site.client("127.0.0.2:0");
        let to = site.http3;
        asked.spawn(async move { tokio::time::timeout(Duration::from_secs(2), async { client.connect(to, "shop").expect("connect").await.map(drop) }).await });
    }
    while let Some(answer) = asked.join_next().await {
        let answer = answer.expect("task").expect("hears of it at once");
        assert!(refused(&answer), "{answer:?}");
    }
    assert!(site.page("127.0.0.3:0").await.is_ok(), "somebody else");
}

/// A little over is not much: an office is often. But its others go on using the processors meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_waits_for_long_before_it_is_accepted_or_refused() {
    let site = site("127.0.0.1:0", |_| {});
    let owes_a_little = || site.effort.owe(network([127, 0, 0, 2].into()), Duration::from_micros(51_200));
    owes_a_little();
    assert!(!site.effort.owes(network([127, 0, 0, 2].into())));
    assert!(site.page("127.0.0.2:0").await.is_ok(), "gets in after a moment");
    let effort = site.effort.clone();
    let others = tokio::spawn(async move { loop { effort.owe(network([127, 0, 0, 2].into()), Duration::from_micros(52_000)); tokio::time::sleep(Duration::from_millis(10)).await; } });
    let mut asked = JoinSet::new();
    for _ in 0..8 {
        let (client, to) = (site.client("127.0.0.2:0"), site.http3);
        asked.spawn(async move { tokio::time::timeout(Duration::from_secs(2), async { client.connect(to, "shop").expect("connect").await.map(drop) }).await.is_ok() });
    }
    assert!(asked.join_all().await.into_iter().all(|heard| heard), "each hears yes or no");
    others.abort();
}

/// As much as a client may send before it hears anything, from one that is a little over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_visitor_whose_first_message_takes_many_packets_gets_in() {
    let mut site = site("127.0.0.1:0", |_| {});
    site.tls.alpn_protocols.extend((0..50).map(|n| format!("{n:0>200}").into_bytes()));
    assert!(site.first_packets(1).await[0].len() > 8, "large");
    site.effort.owe(network([127, 0, 0, 2].into()), Duration::from_micros(51_000));
    let (_, size) = site.page("127.0.0.2:0").await.expect("gets in");
    assert!(size > 100, "{size}");
}

/// Of 100 connections that nobody has accepted yet, each got 2 MiB that quinn kept, up to 100 MiB for all. The other tests of
/// this program take memory as well, so this runs in a process of its own.
#[cfg(target_os = "linux")]
#[test]
fn connections_that_are_not_accepted_yet_take_little_memory() {
    let out = std::process::Command::new(std::env::current_exe().expect("this program"))
        .args(["--exact", "http3::tests::memory_of_connections_that_wait", "--nocapture"]).env("WAITING_CONNECTIONS", "1").output().expect("run");
    let text = String::from_utf8_lossy(&out.stdout);
    let held: Option<usize> = text.lines().find_map(|line| line.split("held ").nth(1)?.strip_suffix(" MiB")?.parse().ok());
    assert!(held.is_some_and(|held| held < 16), "{text}{}", String::from_utf8_lossy(&out.stderr));
}

/// What the test above starts.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_of_connections_that_wait() {
    if std::env::var_os("WAITING_CONNECTIONS").is_none() { return; }
    let in_use = || {
        let status = std::fs::read_to_string("/proc/self/status").expect("status");
        let line = status.lines().find_map(|line| line.strip_prefix("RssAnon:")).expect("line");
        line.trim().trim_end_matches(" kB").parse::<usize>().expect("number") / 1024
    };
    let site = site("127.0.0.1:0", |_| {});
    let (cert, key, _) = certificate(site._dir.path());
    let config = crate::tls::load_quic_server_config(&cert, &key).expect("config");
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().expect("address")).expect("endpoint");
    let (to, sender, first) = (endpoint.local_addr().expect("address"), UdpSocket::bind("127.0.0.1:0").await.expect("bind"), site.first_packets(100).await);
    let mut waiting = Vec::new();
    for packets in &first {
        sender.send_to(&packets[0], to).await.expect("send");
        waiting.push(tokio::time::timeout(Duration::from_secs(2), endpoint.accept()).await.expect("in time").expect("incoming"));
    }
    let before = in_use();
    for _ in 0..1_700 {
        for packets in &first { sender.send_to(&packets[0], to).await.expect("send"); }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let more = in_use().saturating_sub(before);
    assert_eq!(waiting.len(), 100);
    println!("\nheld {more} MiB");
}

/// Anybody can write any sender on a packet. Such a connection keeps its place until the handshake is given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_senders_do_not_take_all_places() {
    let site = site("127.0.0.1:0", |_| {});
    let forged = site.first_packets(96).await;
    let (mut senders, mut buf, mut asked_again) = (Vec::new(), [0; 2048], 0);
    for (n, packets) in forged.iter().enumerate() {
        // One address may have eight.
        if n % 6 == 0 { senders.push(UdpSocket::bind(format!("127.0.5.{}:0", 1 + n / 6)).await.expect("bind")); }
        let sender = &senders[n / 6];
        while sender.try_recv_from(&mut buf).is_ok() {}
        for packet in packets { sender.send_to(packet, site.http3).await.expect("send"); }
        // One after the other: the system drops what it has no room for, and that would ask for nothing.
        let answer = tokio::time::timeout(Duration::from_secs(1), sender.recv_from(&mut buf)).await;
        asked_again += usize::from(answer.is_ok() && buf[0] & 0xB0 == 0xB0);
    }
    assert!(asked_again >= 48, "{asked_again} of 96 were asked whether they are there");
    for visitor in 1..=20 {
        let page = site.page(&format!("127.0.6.{visitor}:0")).await;
        assert!(page.is_ok(), "visitor {visitor}: {page:?}");
    }
}

/// Each machine has a /64, and so as many addresses as it wants. Unless they are told apart by `ipv6_prefix_ban_len`, each was
/// a client of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_processor_time_of_ipv6_is_counted_by_network() {
    let paying = |prefix| async move {
        let site = site("[::1]:0", |cfg| cfg.enforce.ipv6_prefix_ban_len = prefix);
        assert!(site.page("[::1]:0").await.is_ok());
        let over_http3 = site.effort.payers();
        let mut tls = site.tls.clone();
        tls.alpn_protocols.clear();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));
        let mut stream = tls.connect("shop".try_into().expect("name"), TcpStream::connect(site.tcp).await.expect("connect")).await.expect("tls");
        stream.write_all(b"GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n").await.expect("request");
        let _ = stream.read_to_end(&mut Vec::new()).await;
        (over_http3, site.effort.payers())
    };
    let network = vec![std::net::IpAddr::from(Ipv6Addr::UNSPECIFIED)];
    for prefix in [None, Some(64), Some(48), Some(128)] { assert_eq!(paying(prefix).await, (network.clone(), network.clone()), "{prefix:?}"); }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_haldir_makes_up_is_kept_by_no_cache() {
    let (headers, _) = site("127.0.0.1:0", |_| {}).page("127.0.0.1:0").await.expect("page");
    assert_eq!(headers["cache-control"], "no-store");
}
