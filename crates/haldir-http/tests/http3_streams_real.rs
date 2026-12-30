//! What visitors over HTTP/3 may expect while others have connections, and how much memory frames may take that never end.
//! The server is a process of its own, so that its memory can be told from that of the clients.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::routing::{any, get, post};
use bytes::Buf as _;
use futures_util::{FutureExt as _, StreamExt as _};
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};
use tokio::time::{sleep, timeout};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());
/// What the app got.
static UPLOADS: Mutex<Vec<String>> = Mutex::const_new(Vec::new());

fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("openssl");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn certificate(dir: &Path) -> (String, String) {
    let at = |name: &str| dir.join(name).to_string_lossy().into_owned();
    openssl(&["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", &at("ca.key"), "-out", &at("ca.crt")]);
    std::fs::write(at("ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n").expect("ext");
    openssl(&["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=site", "-keyout", &at("key"), "-out", &at("csr")]);
    openssl(&["x509", "-req", "-in", &at("csr"), "-CA", &at("ca.crt"), "-CAkey", &at("ca.key"), "-CAcreateserial", "-days", "1", "-extfile", &at("ext"), "-out", &at("crt")]);
    (at("crt"), at("key"))
}

struct Open(Arc<AtomicUsize>);
impl Drop for Open { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::Relaxed); } }

/// The server, run by [`Site::start`] in its own process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "started by the other tests"]
async fn server_process() {
    let Ok(dir) = std::env::var("HALDIR_TEST_SITE_DIR") else { return };
    let dir = PathBuf::from(dir);
    let limit = std::env::var("HALDIR_TEST_SITE_LIMIT").ok().and_then(|mb| mb.parse::<u64>().ok()).map(|mb| mb << 20);
    let events = Arc::new(AtomicUsize::new(0));
    let (opened, asked) = (Arc::clone(&events), Arc::clone(&events));
    let slow = Arc::new(AtomicUsize::new(0));
    let slow_asked = Arc::clone(&slow);
    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .route("/open", get(move || async move { asked.load(Ordering::Relaxed).to_string() }))
        .route("/events", get(move || async move {
            opened.fetch_add(1, Ordering::Relaxed);
            let open = Open(opened);
            // One event, and then nothing for a long time.
            let events = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from("data: hello\n\n"))])
                .chain(futures_util::stream::once(async move { let _open = open; std::future::pending::<()>().await; Ok(Bytes::new()) }));
            ([("content-type", "text/event-stream")], Body::from_stream(events))
        }))
        .route("/slow", get(move || async move { slow.fetch_add(1, Ordering::Relaxed); sleep(Duration::from_millis(100)).await; "slow" }))
        .route("/slow-pages", get(move || async move { slow_asked.load(Ordering::Relaxed).to_string() }))
        .route("/never-reads", post(|req: Request| async move { let _req = req; sleep(Duration::from_secs(40)).await; "late" }))
        .route("/upload", post(|req: Request| async move {
            let (mut all, mut body) = (0, req.into_body().into_data_stream());
            let ends = loop {
                match body.next().await { Some(Ok(part)) => all += part.len(), Some(Err(_)) => break "cut after", None => break "whole with" }
            };
            UPLOADS.lock().await.push(format!("{ends} {all}"));
            all.to_string()
        }))
        .route("/framing", any(|headers: axum::http::HeaderMap, body: Bytes| async move {
            let of = |name: &str| headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or("none").to_owned();
            let (chunked, length) = (of("transfer-encoding"), of("content-length"));
            format!("{chunked} {length} {}", body.len())
        }))
        .route("/echo", post(|req: Request| async move { Body::from_stream(req.into_body().into_data_stream()) }))
        .route("/uploads", get(|| async { UPLOADS.lock().await.join(", ") }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
    let (cert, key) = certificate(&dir);
    let mut policy = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    (policy.http.tls_cert_path, policy.http.tls_key_path) = (Some(cert), Some(key));
    policy.http.enable_http3 = true;
    // Those of 127.0.3.x are not known here.
    if std::env::var_os("HALDIR_TEST_SITE_STRANGERS").is_some() { (policy.trusted_proxies, policy.allowlist_cidrs) = (Vec::new(), Vec::new()); }
    policy.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    let cfg = HttpServerConfig::new(policy).with_memory_limit(limit);
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    println!("\nADDR {}", server.http3_addr().expect("http3"));
    let (stop, stopped) = watch::channel(false);
    let serving = tokio::spawn(async move { let _ = server.serve(stopped).await; });
    // Until the test that started this is gone.
    let _ = tokio::task::spawn_blocking(|| std::io::stdin().read(&mut [0u8; 1])).await;
    let _ = stop.send(true);
    let _ = timeout(Duration::from_secs(5), serving).await;
}

struct Site { addr: SocketAddr, tls: rustls::ClientConfig, child: Child, _dir: tempfile::TempDir }

impl Drop for Site { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }

impl Site {
    fn start(limit_mb: Option<u64>) -> Self { Self::start_with(limit_mb, false) }

    fn start_with(limit_mb: Option<u64>, strangers: bool) -> Self {
        let dir = tempfile::TempDir::new().expect("dir");
        let mut command = Command::new(std::env::current_exe().expect("exe"));
        command.args(["--exact", "server_process", "--ignored", "--nocapture"]).env("HALDIR_TEST_SITE_DIR", dir.path()).stdin(Stdio::piped()).stdout(Stdio::piped());
        if let Some(limit) = limit_mb { command.env("HALDIR_TEST_SITE_LIMIT", limit.to_string()); }
        if strangers { command.env("HALDIR_TEST_SITE_STRANGERS", "1"); }
        let mut child = command.spawn().expect("server");
        let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let addr = lines.by_ref().find_map(|line| line.expect("line").strip_prefix("ADDR ").map(|addr| addr.parse().expect("addr"))).expect("address");
        std::thread::spawn(move || for line in lines { let Ok(line) = line else { break }; println!("server: {line}"); });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&std::fs::read(dir.path().join("ca.crt")).expect("ca")).expect("ca")).expect("add ca");
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions().expect("versions").with_root_certificates(roots).with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        Self { addr, tls, child, _dir: dir }
    }

    /// Resident memory of the server.
    fn in_use(&self) -> usize {
        let Ok(status) = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())) else { return 0 };
        let Some(line) = status.lines().find_map(|line| line.strip_prefix("VmRSS:")) else { return 0 };
        line.trim().trim_end_matches(" kB").parse::<usize>().expect("number") * 1024
    }

    fn client(&self, set: impl FnOnce(&mut quinn::TransportConfig)) -> quinn::ClientConfig {
        let mut client = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(self.tls.clone()).expect("quic tls")));
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(5)));
        set(&mut transport);
        client.transport_config(Arc::new(transport));
        client
    }

    async fn connect(&self, from: &str, to: SocketAddr, client: quinn::ClientConfig) -> (quinn::Endpoint, quinn::Connection) {
        let mut endpoint = quinn::Endpoint::client(format!("{from}:0").parse().expect("addr")).expect("endpoint");
        endpoint.set_default_client_config(client);
        let conn = endpoint.connect(to, "127.0.0.1").expect("connect").await.expect("handshake");
        (endpoint, conn)
    }

    /// As a browser that has a tab open on the site.
    async fn idle(&self, many: usize) -> Vec<(quinn::Endpoint, quinn::Connection, quinn::SendStream)> {
        let mut open = Vec::new();
        for n in 0..many {
            let (endpoint, conn) = self.connect(&format!("127.0.1.{}", 1 + n / 4), self.addr, self.client(|_| {})).await;
            let mut control = conn.open_uni().await.expect("control stream");
            control.write_all(&[0, 4, 0]).await.expect("settings");
            open.push((endpoint, conn, control));
        }
        open
    }
}

type Requests = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

async fn http3(conn: quinn::Connection) -> Requests {
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn)).await.expect("h3");
    tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
    send
}

async fn visit(requests: &Requests, path: &str, cookie: usize) -> Result<String, String> {
    let req = axum::http::Request::get(format!("https://site{path}")).header("cookie", "c".repeat(cookie)).body(()).expect("request");
    let mut stream = requests.clone().send_request(req).await.map_err(|err| format!("send: {err}"))?;
    stream.finish().await.map_err(|err| format!("finish: {err}"))?;
    let status = stream.recv_response().await.map_err(|err| format!("answer: {err}"))?.status();
    let mut all = Vec::new();
    while let Some(mut part) = stream.recv_data().await.map_err(|err| format!("body: {err}"))? { all.extend_from_slice(&part.copy_to_bytes(part.remaining())); }
    if status == 200 { Ok(String::from_utf8_lossy(&all).into_owned()) } else { Err(format!("status {status}")) }
}

/// Asks for `many` parts of a page at once, and returns what went wrong and how long it took.
async fn page(requests: &Requests, many: usize, cookie: usize) -> (Vec<String>, Duration) {
    let (began, mut all) = (Instant::now(), tokio::task::JoinSet::new());
    for _ in 0..many { let requests = requests.clone(); all.spawn(async move { visit(&requests, "/", cookie).await }); }
    (all.join_all().await.into_iter().filter_map(Result::err).collect(), began.elapsed())
}

/// Passes datagrams on between one client and `server`, those to the client after `delay`.
async fn far_line(server: SocketAddr, delay: Duration) -> SocketAddr { bad_line(server, delay, usize::MAX).await }

/// The same, but one in so many is lost in each direction.
async fn bad_line(server: SocketAddr, delay: Duration, one_in: usize) -> SocketAddr {
    let near = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("near"));
    let far = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("far"));
    far.connect(server).await.expect("connect");
    let addr = near.local_addr().expect("addr");
    let client = Arc::new(std::sync::OnceLock::new());
    let (near_in, far_out, seen) = (Arc::clone(&near), Arc::clone(&far), Arc::clone(&client));
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        for count in 1_usize.. {
            let Ok((n, from)) = near_in.recv_from(&mut buf).await else { break };
            let _ = seen.set(from);
            if count % one_in != 0 { let _ = far_out.send(&buf[..n]).await; }
        }
    });
    let (queue, mut queued) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        for count in 1_usize.. {
            let Ok(n) = far.recv(&mut buf).await else { break };
            if count % one_in != 0 && queue.send((tokio::time::Instant::now() + delay, buf[..n].to_vec())).is_err() { break; }
        }
    });
    tokio::spawn(async move {
        while let Some((due, datagram)) = queued.recv().await {
            tokio::time::sleep_until(due).await;
            if let Some(to) = client.get() { let _ = near.send_to(&datagram, to).await; }
        }
    });
    addr
}

/// Pages with heads of several packets, while other visitors have their tabs open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_with_large_cookies_while_others_have_connections() {
    let _alone = ONE_AT_A_TIME.lock().await;
    for (limit, idle) in [(128, 12), (128, 40), (512, 260)] {
        let site = Site::start(Some(limit));
        let _others = site.idle(idle).await;
        for (many, cookie) in [(60, 4000), (100, 6000)] {
            let line = far_line(site.addr, Duration::from_millis(60)).await;
            let (_endpoint, conn) = site.connect("127.0.0.1", line, site.client(|_| {})).await;
            let (errors, took) = page(&http3(conn).await, many, cookie).await;
            println!("limit {limit} MB, {idle} idle connections, {many} parts, cookie of {cookie} bytes: {} failed, {took:.1?}", errors.len());
            assert!(errors.is_empty(), "{errors:?}");
        }
    }
}

/// An upload that its app does not read, and another tab of the same browser.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_that_the_app_leaves_alone_does_not_stop_the_other_tabs() {
    let _alone = ONE_AT_A_TIME.lock().await;
    for (limit, idle) in [(128, 40), (512, 70)] {
        let site = Site::start(Some(limit));
        let _others = site.idle(idle).await;
        let (_endpoint, conn) = site.connect("127.0.0.1", site.addr, site.client(|_| {})).await;
        let requests = http3(conn).await;
        assert_eq!(visit(&requests, "/", 10).await.as_deref(), Ok("ok"));
        let mut other = requests.clone();
        let upload = tokio::spawn(async move {
            let req = axum::http::Request::post("https://site/never-reads").header("content-length", "33554432").body(()).expect("request");
            let mut stream = other.send_request(req).await.expect("request");
            for _ in 0..512 { if stream.send_data(Bytes::from(vec![b'x'; 65_536])).await.is_err() { break; } }
        });
        sleep(Duration::from_secs(2)).await;
        let got = timeout(Duration::from_secs(8), visit(&requests, "/", 200)).await;
        assert!(matches!(&got, Ok(Ok(page)) if page == "ok"), "limit {limit} MB, {idle} idle connections: the other tab got {got:?}");
        upload.abort();
    }
}

/// 10 MiB over a line of 60 ms.
async fn upload(limit: Option<u64>, idle: usize) -> Duration {
    let site = Site::start(limit);
    let _others = site.idle(idle).await;
    let line = far_line(site.addr, Duration::from_millis(60)).await;
    let (_endpoint, conn) = site.connect("127.0.0.1", line, site.client(|_| {})).await;
    let mut requests = http3(conn).await;
    let began = Instant::now();
    let req = axum::http::Request::post("https://site/upload").body(()).expect("request");
    let mut stream = requests.send_request(req).await.expect("request");
    for _ in 0..160 { stream.send_data(Bytes::from(vec![b'x'; 65_536])).await.expect("part"); }
    stream.finish().await.expect("end");
    assert_eq!(stream.recv_response().await.expect("answer").status(), 200);
    began.elapsed()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_is_as_fast_while_others_have_connections() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let alone = upload(None, 0).await;
    for (limit, idle) in [(128, 40), (512, 260)] {
        let took = upload(Some(limit), idle).await;
        println!("10 MiB alone in {alone:.1?}, with a limit of {limit} MB and {idle} idle connections in {took:.1?}");
        assert!(took < 2 * alone + Duration::from_secs(1));
    }
}

/// Opens an event stream, takes the first event and cancels it as a browser does.
async fn events_and_away(requests: &mut Requests) -> Result<(), String> {
    let req = axum::http::Request::get("https://site/events").body(()).expect("request");
    let mut stream = requests.send_request(req).await.map_err(|err| format!("send: {err}"))?;
    stream.finish().await.map_err(|err| format!("finish: {err}"))?;
    let status = stream.recv_response().await.map_err(|err| format!("answer: {err}"))?.status();
    if status != 200 { return Err(format!("status {status}")); }
    let _ = stream.recv_data().await;
    stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    Ok(())
}

/// A visitor who goes from page to page, each of which opens an event stream that ends with the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn event_streams_that_the_browser_has_cancelled_are_over() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = Site::start(Some(128));
    let (_endpoint, conn) = site.connect("127.0.0.1", site.addr, site.client(|_| {})).await;
    let mut requests = http3(conn).await;
    for n in 0..200 {
        let got = timeout(Duration::from_secs(10), events_and_away(&mut requests)).await;
        assert_eq!(got, Ok(Ok(())), "page {n}");
    }
    let mut open = String::new();
    for _ in 0..50 {
        open = visit(&requests, "/open", 10).await.expect("answer");
        if open == "0" { return; }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("the app still has {open} event streams open");
}

/// Connections of one address with settings sent, each packet of which has the size of the line.
async fn padded(site: &Site, many: usize) -> Vec<(quinn::Endpoint, quinn::Connection, quinn::SendStream)> {
    let mut all = Vec::new();
    for _ in 0..many {
        let (endpoint, conn) = site.connect("127.0.0.2", site.addr, site.client(|transport| { transport.pad_to_mtu(true); })).await;
        let mut control = conn.open_uni().await.expect("control stream");
        control.write_all(&[0, 4, 0]).await.expect("settings");
        all.push((endpoint, conn, control));
    }
    all
}

/// The most memory that the server has while `sending` goes on, beyond what it has now.
async fn most_memory(site: &Site, mut sending: tokio::task::JoinSet<()>) -> usize {
    let (before, mut most) = (site.in_use(), 0);
    while !sending.is_empty() {
        while sending.try_join_next().is_some() {}
        most = most.max(site.in_use().saturating_sub(before));
        sleep(Duration::from_millis(50)).await;
    }
    most
}

/// Sends `size` bytes that the app sends back, and says what is wrong with them.
async fn there_and_back(mut requests: Requests, seed: usize, size: usize, trailers: bool) -> Result<(), String> {
    let all: Vec<u8> = (0..size).map(|n| ((n * 31 + n / 251 + seed) % 256) as u8).collect();
    let req = axum::http::Request::post("https://site/echo").body(()).expect("request");
    let (mut send, mut recv) = requests.send_request(req).await.map_err(|err| format!("send: {err}"))?.split();
    let sent = Bytes::from(all.clone());
    let sending = async {
        for part in 0..size.div_ceil(7_000) { send.send_data(sent.slice(part * 7_000..size.min((part + 1) * 7_000))).await.map_err(|err| format!("part: {err}"))?; }
        if trailers { send.send_trailers([("x-sum".parse().expect("name"), "1".parse().expect("value"))].into_iter().collect()).await.map_err(|err| format!("trailers: {err}"))?; }
        send.finish().await.map_err(|err| format!("finish: {err}"))
    };
    let receiving = async {
        let status = recv.recv_response().await.map_err(|err| format!("answer: {err}"))?.status();
        if status != 200 { return Err(format!("status {status}")); }
        let mut got = Vec::new();
        while let Some(mut part) = recv.recv_data().await.map_err(|err| format!("body: {err}"))? { got.extend_from_slice(&part.copy_to_bytes(part.remaining())); }
        Ok(got)
    };
    let (sent, got) = tokio::join!(sending, receiving);
    sent?;
    let got = got?;
    if got == all { Ok(()) } else { Err(format!("{} of {size} bytes, or others", got.len())) }
}

/// Bodies of many sizes at once, with and without trailers, on a good line and on one that loses packets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_arrive_as_they_were_sent() {
    let _alone = ONE_AT_A_TIME.lock().await;
    for one_in in [usize::MAX, 30] {
        let site = Site::start(Some(128));
        let line = bad_line(site.addr, Duration::from_millis(20), one_in).await;
        let (_endpoint, conn) = site.connect("127.0.0.1", line, site.client(|_| {})).await;
        let requests = http3(conn).await;
        let mut all = tokio::task::JoinSet::new();
        for (n, size) in [0, 1, 250, 2_047, 2_048, 2_049, 6_143, 16_384, 70_000, 300_000, 3_000_000].into_iter().enumerate() {
            for trailers in [false, true] {
                let requests = requests.clone();
                // Its head may wait behind the large ones for longer than Haldir does. Then it is refused, and sent again.
                let sent = async move {
                    loop {
                        match there_and_back(requests.clone(), n, size, trailers).await {
                            Err(err) if err == "send: Remote reset: H3_REQUEST_REJECTED" => sleep(Duration::from_millis(100)).await,
                            done => return done,
                        }
                    }
                };
                all.spawn(async move { (size, trailers, timeout(Duration::from_secs(60), sent).await) });
            }
        }
        let wrong: Vec<_> = all.join_all().await.into_iter().filter(|(.., done)| !matches!(done, Ok(Ok(())))).collect();
        assert!(wrong.is_empty(), "one in {one_in} lost: {wrong:?}");
    }
}

/// A frame of 1 MiB - 1 that `h3` keeps until all of it is there.
const HEAD: [u8; 5] = [1, 0x80, 0x0F, 0xFF, 0xFF];

fn length(len: usize) -> [u8; 4] { (0x8000_0000 | u32::try_from(len).expect("length")).to_be_bytes() }

/// A head for `path`. The method is one of the static table: 17 is GET, and 20 is POST.
fn head_of(method: u8, path: &str) -> Vec<u8> {
    let mut fields = vec![0, 0, 0xC0 | method, 0xC0 | 23, 0x50, 4];
    fields.extend_from_slice(b"site");
    fields.extend_from_slice(&[0x51, u8::try_from(path.len()).expect("short")]);
    fields.extend_from_slice(path.as_bytes());
    [&[1][..], &length(fields.len()), &fields].concat()
}

/// A part of a body that is said to have so many bytes.
fn data(says: usize, has: usize) -> Vec<u8> { [&[0][..], &length(says), &vec![b'u'; has]].concat() }

/// The uploads that the app got, after somebody has given one up of which so much had come. The other tabs of the same visitor have
/// all requests that they may, so this one waited until then.
async fn given_up_while_it_waits(sent: &[u8]) -> String {
    let site = Site::start(Some(128));
    let mut busy = Vec::new();
    for _ in 0..3 {
        let (endpoint, conn) = site.connect("127.0.0.1", site.addr, site.client(|_| {})).await;
        let mut control = conn.open_uni().await.expect("control stream");
        control.write_all(&[0, 4, 0]).await.expect("settings");
        let mut requests = Vec::new();
        for _ in 0..100 {
            let (mut send, recv) = conn.open_bi().await.expect("stream");
            send.write_all(&HEAD).await.expect("begin");
            requests.push((send, recv));
        }
        busy.push((endpoint, conn, control, requests));
    }
    sleep(Duration::from_millis(500)).await;
    let (_endpoint, conn) = site.connect("127.0.0.1", site.addr, site.client(|_| {})).await;
    let mut control = conn.open_uni().await.expect("control stream");
    control.write_all(&[0, 4, 0]).await.expect("settings");
    // So many need no share. Somebody looks at them.
    let mut events = Vec::new();
    for _ in 0..4 {
        let (mut send, mut recv) = conn.open_bi().await.expect("stream");
        send.write_all(&head_of(17, "/events")).await.expect("head");
        send.finish().expect("end");
        timeout(Duration::from_secs(5), recv.read_exact(&mut [0; 8])).await.expect("in time").expect("events");
        events.push((send, recv));
    }
    // `h3` takes one more, and Haldir waits for a share for it.
    let mut open = Vec::new();
    for sent in [&head_of(17, "/")[..], sent] {
        let (mut send, recv) = conn.open_bi().await.expect("stream");
        send.write_all(sent).await.expect("send");
        open.push((send, recv));
    }
    sleep(Duration::from_millis(300)).await;
    open[1].0.reset(0x10c_u32.into()).expect("reset");
    sleep(Duration::from_millis(300)).await;
    for (_, conn, ..) in &busy { conn.close(0x100_u32.into(), b""); }
    sleep(Duration::from_secs(1)).await;
    assert_eq!(conn.close_reason(), None, "the other requests go on");
    let (_endpoint, other) = site.connect("127.0.0.1", site.addr, site.client(|_| {})).await;
    visit(&http3(other).await, "/uploads", 1).await.expect("uploads")
}

/// A client may reset its stream without a word about the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_is_given_up_while_it_waits_is_not_taken_for_a_whole_one() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let head = head_of(20, "/upload");
    for sent in [head[..10].to_vec(), [&head[..], &data(100, 50)].concat(), [&head[..], &data(50, 50)].concat()] {
        let uploads = given_up_while_it_waits(&sent).await;
        assert!(!uploads.contains("whole"), "{uploads}");
    }
}

/// Each byte comes in a packet of its own. Before, eight such heads took 250 MiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn frames_in_very_small_parts_take_little_memory() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = Site::start(Some(512));
    for (kind, begin, on_control) in [("head", HEAD.to_vec(), false), ("second head", [head_of(17, "/"), HEAD.to_vec()].concat(), false), ("head on the control stream", HEAD.to_vec(), true)] {
        let all = padded(&site, 8).await;
        let mut sending = tokio::task::JoinSet::new();
        for (endpoint, conn, mut control) in all {
            let begin = begin.clone();
            sending.spawn(async move {
                let _endpoint = endpoint;
                let (mut send, _recv) = conn.open_bi().await.expect("stream");
                let send = if on_control { &mut control } else { &mut send };
                send.write_all(&begin).await.expect("begin");
                let began = Instant::now();
                // It may end the stream or the connection.
                while began.elapsed() < Duration::from_secs(5) && send.write_all(&[0]).await.is_ok() { for _ in 0..4 { tokio::task::yield_now().await; } }
            });
        }
        let most = most_memory(&site, sending).await;
        println!("{kind}, a byte at a time: {} MiB held", most / MIB);
        assert!(most < 40 * MIB, "{kind}: {} MiB", most / MIB);
    }
}

/// Of the requests of one address only so many are counted at a time, and `quinn` keeps what comes for the others. Each has
/// `first` bytes of its head at once, and then a byte in a packet of its own now and then.
async fn waiting_in_small_parts(first: usize) -> usize {
    let site = Site::start(Some(512));
    let mut sending = tokio::task::JoinSet::new();
    for (endpoint, conn, control) in padded(&site, 24).await {
        sending.spawn(async move {
            let (_endpoint, _control, mut open) = (endpoint, control, Vec::new());
            for _ in 0..100 {
                let (mut send, recv) = conn.open_bi().await.expect("stream");
                // There may be no more room for it.
                let _ = timeout(Duration::from_secs(1), send.write_all(&[&HEAD[..], &vec![0; first]].concat())).await;
                open.push((send, recv));
            }
            for _ in 0..40 {
                for (send, _) in &mut open {
                    let _ = send.write_all(&[0]).now_or_never();
                    // Else one packet would have a byte for each of them.
                    sleep(Duration::from_millis(1)).await;
                }
            }
        });
    }
    most_memory(&site, sending).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn requests_that_wait_in_very_small_parts_take_little_memory() {
    let _alone = ONE_AT_A_TIME.lock().await;
    for first in [0, 1_100] {
        let most = waiting_in_small_parts(first).await;
        println!("2,400 requests, {first} bytes and then one at a time: {} MiB held", most / MIB);
        assert!(most < 60 * MIB, "{} MiB", most / MIB);
    }
}

/// Nobody here reads any.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_datagrams_are_not_offered() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = Site::start(None);
    let (_endpoint, conn) = site.connect("127.0.0.1", site.addr, site.client(|_| {})).await;
    assert_eq!(conn.max_datagram_size(), None);
}

/// A connection with settings sent, on which requests are written by hand.
struct Tab { conn: quinn::Connection, _control: quinn::SendStream, _endpoint: quinn::Endpoint }

async fn tab(site: &Site, from: &str, to: SocketAddr) -> Tab {
    let (endpoint, conn) = site.connect(from, to, site.client(|_| {})).await;
    let mut control = conn.open_uni().await.expect("control stream");
    control.write_all(&[0, 4, 0]).await.expect("settings");
    Tab { conn, _control: control, _endpoint: endpoint }
}

/// What the answer to a whole request is, without its frames.
async fn answer(mut recv: quinn::RecvStream) -> String {
    match recv.read_to_end(1 << 20).await {
        Ok(all) => format!("{}{}", if is_503(&all) { "busy " } else { "" }, String::from_utf8_lossy(&all).chars().filter(char::is_ascii_graphic).collect::<String>()),
        Err(err) => format!("{err}"),
    }
}

/// A refusal has no text. `:status 503` is number 28 of the table that every HTTP/3 has, and the first field of the head: after
/// the type of the frame, its length in one or two bytes, and the two bytes with which a head begins.
fn is_503(answer: &[u8]) -> bool {
    let Some([1, len, ..]) = answer.get(..2) else { return false };
    answer.get(if len >> 6 == 0 { 4 } else { 5 }) == Some(&(0xc0 | 28))
}

/// Requests from `from` whose heads never end, as many as its address may have, and new ones for those that are refused.
async fn hogs(site: &Site, from: &str) -> tokio::task::JoinSet<()> {
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..3 {
        let hog = Arc::new(tab(site, from, site.addr).await);
        for _ in 0..100 {
            let hog = Arc::clone(&hog);
            all.spawn(async move {
                while let Ok((mut send, mut recv)) = hog.conn.open_bi().await {
                    if send.write_all(&HEAD).await.is_err() { break; }
                    let _ = recv.read_to_end(1 << 20).await;
                }
            });
        }
    }
    sleep(Duration::from_millis(700)).await;
    all
}

/// One upload whose app reads all of it at once.
async fn one_upload(conn: quinn::Connection, size: usize) -> Result<(), String> {
    let (mut send, recv) = conn.open_bi().await.map_err(|err| err.to_string())?;
    // `quinn` does not wake a writer whose stream is stopped while the windows of the stream and of the connection are both
    // full: such a photo stood still until the connection ended, although Haldir had refused it. Browsers have code of their own.
    let stopped = send.stopped();
    let writing = async {
        send.write_all(&head_of(20, "/upload")).await.map_err(|err| format!("head: {err}"))?;
        for part in 0..size.div_ceil(16 * KIB) {
            let part = (size - part * 16 * KIB).min(16 * KIB);
            send.write_all(&data(part, part)).await.map_err(|err| format!("part: {err}"))?;
        }
        send.finish().map_err(|err| format!("end: {err}"))
    };
    let sending = async {
        tokio::select! {
            biased;
            sent = writing => sent,
            Ok(Some(code)) = stopped => Err(format!("part: sending stopped by peer: error {code}")),
        }
    };
    let (sent, got) = tokio::join!(sending, answer(recv));
    // `H3_NO_ERROR`: there is an answer already, and the rest is not wanted.
    if let Err(err) = sent && !err.ends_with("error 256") { return Err(err); }
    if got.contains(&size.to_string()) { Ok(()) } else { Err(got) }
}

/// Four uploads are on their way, a small request and one or two large uploads wait. The visitor may give up those that wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_large_upload_that_waits_leaves_room_for_the_others() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut wrong = Vec::new();
    for (warm, larges, gives_up) in [(false, 1, true), (false, 1, false), (true, 1, true), (true, 1, false), (true, 2, false)] {
        let site = Site::start(Some(128));
        let tab = tab(&site, "127.0.0.1", site.addr).await;
        if warm { one_upload(tab.conn.clone(), 200_000).await.expect("alone"); }
        let _hogs = hogs(&site, "127.0.0.1").await;
        let (mut four, mut open) = (Vec::new(), Vec::new());
        for _ in 0..4 {
            let (mut send, recv) = tab.conn.open_bi().await.expect("stream");
            send.write_all(&[&head_of(20, "/upload")[..], &data(1000, 1000)].concat()).await.expect("begin");
            four.push((send, recv));
        }
        sleep(Duration::from_millis(300)).await;
        let (mut send, recv) = tab.conn.open_bi().await.expect("stream");
        send.write_all(&head_of(17, "/")).await.expect("small");
        send.finish().expect("end");
        open.push(recv);
        sleep(Duration::from_millis(100)).await;
        // It sends what it may.
        let (mut sent, mut waiting) = (0, Vec::new());
        for _ in 0..larges {
            let (mut large, answer) = tab.conn.open_bi().await.expect("stream");
            large.write_all(&head_of(20, "/upload")).await.expect("head");
            while let Ok(Ok(())) = timeout(Duration::from_millis(500), large.write_all(&data(KIB, KIB))).await { sent += 1; }
            if gives_up { large.reset(0x10c_u32.into()).expect("reset"); }
            waiting.push((large, answer));
        }
        sleep(Duration::from_millis(500)).await;
        let began = Instant::now();
        let mut all = tokio::task::JoinSet::new();
        for (mut send, recv) in four {
            all.spawn(async move {
                let rest = async { send.write_all(&data(30_000, 30_000)).await.expect("rest"); send.finish().expect("end"); answer(recv).await };
                timeout(Duration::from_secs(30), rest).await.map(|got| (got.contains("31000"), got)).unwrap_or((false, "timeout".into()))
            });
        }
        let outcomes = all.join_all().await;
        let good = outcomes.iter().filter(|(good, _)| *good).count();
        println!("given up {gives_up}, warm {warm}: {larges} that wait sent {sent} KiB, and {good} of 4 others were done after {:.1?}: {:?}", began.elapsed(), outcomes.iter().map(|(_, s)| s.clone()).collect::<Vec<_>>());
        // They stood still for 7.5 s, until one that waits was refused.
        if good < 4 || began.elapsed() > Duration::from_secs(4) { wrong.push((warm, larges, gives_up, good)); }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// An upload has waited, and now the app does not read it. Another tab of the same visitor wants a page.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_upload_that_waited_and_is_left_alone_does_not_stop_the_other_tabs() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = Site::start(Some(128));
    let tab = tab(&site, "127.0.0.1", site.addr).await;
    one_upload(tab.conn.clone(), 200_000).await.expect("alone");
    let hogs = hogs(&site, "127.0.0.1").await;
    let mut events = Vec::new();
    for _ in 0..4 {
        let (mut send, mut recv) = tab.conn.open_bi().await.expect("stream");
        send.write_all(&head_of(17, "/events")).await.expect("head");
        send.finish().expect("end");
        timeout(Duration::from_secs(5), recv.read_exact(&mut [0; 8])).await.expect("in time").expect("events");
        events.push((send, recv));
    }
    let (mut send, small) = tab.conn.open_bi().await.expect("stream");
    send.write_all(&head_of(17, "/")).await.expect("small");
    send.finish().expect("end");
    sleep(Duration::from_millis(100)).await;
    let (mut large, _answer) = tab.conn.open_bi().await.expect("stream");
    large.write_all(&head_of(20, "/never-reads")).await.expect("head");
    let mut sent = 0;
    while timeout(Duration::from_millis(500), large.write_all(&data(KIB, KIB))).await.is_ok() { sent += 1; }
    drop(hogs);
    let first = timeout(Duration::from_secs(8), answer(small)).await;
    sleep(Duration::from_secs(1)).await;
    let page = async {
        let (mut send, recv) = tab.conn.open_bi().await.expect("stream");
        send.write_all(&head_of(17, "/")).await.expect("head");
        send.finish().expect("end");
        answer(recv).await
    };
    let began = Instant::now();
    let got = timeout(Duration::from_secs(10), page).await;
    println!("the upload sent {sent} KiB while it waited, the small one got {first:?}, and the other tab {got:?} after {:.1?}", began.elapsed());
    assert!(got.is_ok_and(|got| got.contains("ok")));
}

/// While a connection waits for a place, `h3` does not look at its one-way streams either.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_way_streams_in_very_small_parts_take_little_memory() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut held = Vec::new();
    for waits in [false, true] {
        let site = Site::start(Some(512));
        let mut sending = tokio::task::JoinSet::new();
        for (endpoint, conn, control) in padded(&site, 24).await {
            sending.spawn(async move {
                let (_endpoint, _control, mut open, mut ways) = (endpoint, control, Vec::new(), Vec::new());
                if waits {
                    for _ in 0..100 {
                        let (mut send, recv) = conn.open_bi().await.expect("stream");
                        send.write_all(&HEAD).await.expect("begin");
                        open.push((send, recv));
                    }
                    sleep(Duration::from_millis(500)).await;
                }
                while let Ok(Ok(way)) = timeout(Duration::from_millis(200), conn.open_uni()).await { ways.push(way); }
                for _ in 0..40 {
                    for send in &mut ways {
                        let _ = send.write_all(&[0x21]).now_or_never();
                        sleep(Duration::from_millis(1)).await;
                    }
                }
            });
        }
        let most = most_memory(&site, sending).await;
        println!("one-way streams, requests wait {waits}: {} MiB held", most / MIB);
        held.push(most / MIB);
    }
    assert!(held.iter().all(|most| *most < 60), "{held:?} MiB");
}

/// Four large files and a small request are on their way, and then more files, which have to wait. Two of these had the whole
/// window of the connection, and none of the four arrived. Without the small request, the first of those that wait was not
/// counted, and the four stood still for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn four_uploads_go_on_while_others_wait() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut wrong = Vec::new();
    for (warm, small, wait) in [(true, true, 1), (true, true, 2), (true, true, 4), (false, true, 1), (false, true, 2), (true, false, 2), (true, false, 4), (false, false, 5)] {
        let site = Site::start(Some(128));
        let line = far_line(site.addr, Duration::from_millis(20)).await;
        let tab = tab(&site, "127.0.0.1", line).await;
        if warm { one_upload(tab.conn.clone(), 200_000).await.expect("alone"); }
        let _hogs = hogs(&site, "127.0.0.1").await;
        let mut four = tokio::task::JoinSet::new();
        for _ in 0..4 { let conn = tab.conn.clone(); four.spawn(async move { timeout(Duration::from_millis(3_500), one_upload(conn, 3_000_000)).await }); }
        sleep(Duration::from_millis(50)).await;
        let mut others = tokio::task::JoinSet::new();
        if small {
            let (mut send, recv) = tab.conn.open_bi().await.expect("stream");
            send.write_all(&head_of(17, "/")).await.expect("small");
            send.finish().expect("end");
            others.spawn(async move { answer(recv).await; });
        }
        for _ in 0..wait { let conn = tab.conn.clone(); others.spawn(async move { let _ = one_upload(conn, 3_000_000).await; }); }
        let began = Instant::now();
        let good = four.join_all().await.into_iter().filter(|done| matches!(done, Ok(Ok(())))).count();
        println!("four uploads, warm {warm}, small {small}, {wait} wait: {good} done after {:.1?}", began.elapsed());
        if good < 4 { wrong.push((warm, small, wait, good)); }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Others have more than half of the room, and a visitor sends many photos at once. Those that Haldir has no room for are refused
/// so that they can be sent again. Of 20, only 11 arrived, and the others were cut after half a minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn many_photos_at_once_all_arrive_on_a_full_site() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = Site::start(Some(128));
    let line = far_line(site.addr, Duration::from_millis(20)).await;
    let mut all_hogs = Vec::new();
    for n in 1..=3 { all_hogs.push(hogs(&site, &format!("127.0.2.{n}")).await); }
    let tab = tab(&site, "127.0.0.1", line).await;
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let conn = tab.conn.clone();
        all.spawn(async move {
            let mut again = 0;
            loop {
                match one_upload(conn.clone(), 3_000_000).await {
                    // `H3_REQUEST_REJECTED`: nothing was done with it. Or this visitor has all the places that one may have.
                    Err(err) if (err.contains("error 267") || err.contains("busy")) && again < 60 => { again += 1; sleep(Duration::from_millis(500)).await; }
                    done => return (again, done),
                }
            }
        });
    }
    let began = Instant::now();
    let done = timeout(Duration::from_secs(60), all.join_all()).await.expect("in time");
    println!("20 photos took {:.1?}, sent again {} times", began.elapsed(), done.iter().map(|(again, _)| again).sum::<usize>());
    assert!(done.iter().all(|(_, done)| done.is_ok()), "{done:?}");
}

/// The answer said that the request may be sent again, and the end of its upload said 0, which is no reason in HTTP/3. Who was
/// still sending and heard only of that did not send it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_still_sends_a_request_that_is_refused_hears_that_it_may_be_sent_again() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = Site::start(Some(128));
    let tab = tab(&site, "127.0.0.1", site.addr).await;
    let (mut send, mut recv) = tab.conn.open_bi().await.expect("stream");
    send.write_all(&HEAD).await.expect("begin");
    let both = async { (send.stopped().await.expect("stopped"), recv.read_to_end(1).await) };
    let (stopped, answer) = timeout(Duration::from_secs(60), both).await.expect("in time");
    let again = quinn::VarInt::from_u32(0x10b);
    assert_eq!(stopped, Some(again), "the end of what is sent");
    assert!(matches!(answer, Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) if code == again), "{answer:?}");
}

/// Somebody asks for slow pages, and gives each up after five milliseconds. The app works on all that it hears of.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn who_gives_up_slow_pages_does_not_bring_the_app_more_and_more() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = Site::start(Some(128));
    let (stranger, visitor) = (Arc::new(tab(&site, "127.0.0.2", site.addr).await), tab(&site, "127.0.0.1", site.addr).await);
    let given_up = Arc::new(AtomicUsize::new(0));
    let mut attack = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let (stranger, given_up) = (Arc::clone(&stranger), Arc::clone(&given_up));
        attack.spawn(async move {
            while let Ok((mut send, mut recv)) = stranger.conn.open_bi().await {
                let _ = send.write_all(&head_of(17, "/slow")).await;
                let _ = send.finish();
                sleep(Duration::from_millis(5)).await;
                let _ = recv.stop(0x10c_u32.into());
                given_up.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
    let page = async |path: &str| {
        let (mut send, recv) = visitor.conn.open_bi().await.expect("stream");
        send.write_all(&head_of(17, path)).await.expect("head");
        send.finish().expect("end");
        timeout(Duration::from_secs(5), answer(recv)).await.expect("in time")
    };
    let mut longest = Duration::ZERO;
    for _ in 0..20 {
        sleep(Duration::from_millis(100)).await;
        let began = Instant::now();
        assert!(page("/slow").await.contains("slow"));
        longest = longest.max(began.elapsed());
    }
    attack.shutdown().await;
    let (given_up, heard) = (given_up.load(Ordering::Relaxed), page("/slow-pages").await);
    println!("{given_up} pages given up, the visitor waited for up to {longest:.1?}, and the app heard of {heard}");
    let heard: usize = heard.chars().rev().take_while(char::is_ascii_digit).collect::<Vec<_>>().into_iter().rev().collect::<String>().parse().expect("number");
    assert!(given_up > 3_000 && heard < given_up / 3 && longest < Duration::from_secs(1), "{given_up}, {heard}, {longest:?}");
}

/// A request for `/` with a cookie of 1,000 bytes.
fn picture() -> Vec<u8> {
    let mut fields = head_of(17, "/")[5..].to_vec();
    fields.extend_from_slice(&[0x55, 0x7F, 0xE9, 0x06]);
    fields.extend_from_slice(&[b'c'; 1000]);
    [&[1][..], &length(fields.len()), &fields].concat()
}

/// Visitors who uploaded something have most of the room for windows, and a neighbour behind the same address waits for pictures.
/// Another one sends four small files, and asks for 95 pictures.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn small_uploads_go_on_while_pictures_wait() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut wrong = Vec::new();
    for uploaders in [0, 12] {
        let site = Site::start(Some(128));
        let mut kept = Vec::new();
        for n in 0..uploaders {
            let tab = tab(&site, &format!("127.0.1.{}", n + 1), site.addr).await;
            one_upload(tab.conn.clone(), 40_000).await.expect("upload");
            kept.push(tab);
        }
        let tab = tab(&site, "127.0.0.1", site.addr).await;
        let _hogs = hogs(&site, "127.0.0.1").await;
        let neighbour = self::tab(&site, "127.0.0.1", site.addr).await;
        let mut theirs = Vec::new();
        for n in 0..34 {
            let (mut send, recv) = neighbour.conn.open_bi().await.expect("stream");
            // Four that never end have its places.
            if n < 4 { send.write_all(&HEAD).await.expect("begin"); } else { send.write_all(&picture()).await.expect("picture"); }
            theirs.push((send, recv));
        }
        let mut four = Vec::new();
        for _ in 0..4 {
            let (mut send, recv) = tab.conn.open_bi().await.expect("stream");
            send.write_all(&[&head_of(20, "/upload")[..], &data(1000, 1000)].concat()).await.expect("begin");
            four.push((send, recv));
        }
        sleep(Duration::from_millis(200)).await;
        let conn = tab.conn.clone();
        let pictures = tokio::spawn(async move {
            let mut open = Vec::new();
            for _ in 0..95 {
                let (mut send, recv) = conn.open_bi().await.expect("stream");
                if timeout(Duration::from_millis(500), send.write_all(&picture())).await.is_err() { println!("no window left for picture {}", open.len()); return open; }
                let _ = send.finish();
                open.push((send, recv));
            }
            open
        }).await.expect("pictures");
        sleep(Duration::from_millis(300)).await;
        let began = Instant::now();
        let mut all = tokio::task::JoinSet::new();
        for (mut send, recv) in four {
            all.spawn(async move {
                let rest = async { send.write_all(&data(10_000, 10_000)).await.expect("rest"); send.finish().expect("end"); answer(recv).await };
                timeout(Duration::from_millis(2_500), rest).await.is_ok_and(|got| got.contains("11000"))
            });
        }
        let good = all.join_all().await.into_iter().filter(|good| *good).count();
        println!("{uploaders} others have uploaded, {} pictures wait: {good} of 4 small uploads done after {:.1?}", pictures.len(), began.elapsed());
        if good < 4 { wrong.push((uploaders, good)); }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Each connection costs 340 KiB if all its requests stay open. TCP has its own, and with every kind of attack over both, 256 MB
/// were full to the last. Browsers go on over TCP if HTTP/3 refuses them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_memory_limit_bounds_the_connections_too() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = Site::start_with(Some(256), true);
    let mut open = Vec::new();
    for n in 0..200 {
        // The first address tries it 40 times.
        let mut endpoint = quinn::Endpoint::client(format!("127.0.3.{}:0", if n < 40 { 1 } else { n / 4 }).parse().expect("addr")).expect("endpoint");
        endpoint.set_default_client_config(site.client(|_| {}));
        match endpoint.connect(site.addr, "127.0.0.1").expect("connect").await {
            Ok(conn) => open.push((endpoint, conn)),
            Err(quinn::ConnectionError::ConnectionClosed(_)) => {}
            Err(err) => panic!("connection {n}: {err}"),
        }
        if n == 39 { assert_eq!(open.len(), 12, "one address may have an eighth"); }
    }
    assert_eq!(open.len(), 102);
    // One that ends makes room for another.
    let (endpoint, conn) = open.swap_remove(0);
    conn.close(0u32.into(), b"");
    endpoint.wait_idle().await;
    let (_endpoint, conn) = site.connect("127.0.4.1", site.addr, site.client(|_| {})).await;
    assert_eq!(visit(&http3(conn).await, "/", 0).await.as_deref(), Ok("ok"));
}

/// One request in a single packet, as browsers send those without a body: the status and what the app got.
async fn framed(conn: &quinn::Connection, method: &str, length: Option<&str>, body: &[u8]) -> (u16, String) {
    let mut requests = http3(conn.clone()).await;
    let mut req = axum::http::Request::builder().method(method).uri("https://site/framing");
    if let Some(length) = length { req = req.header("content-length", length); }
    let mut stream = requests.send_request(req.body(()).expect("request")).await.expect("send");
    if !body.is_empty() { stream.send_data(Bytes::copy_from_slice(body)).await.expect("part"); }
    stream.finish().await.expect("end");
    let status = stream.recv_response().await.expect("answer").status().as_u16();
    let mut all = Vec::new();
    while let Some(mut part) = stream.recv_data().await.expect("body") { all.extend_from_slice(&part.copy_to_bytes(part.remaining())); }
    (status, String::from_utf8_lossy(&all).into_owned())
}

/// `OPTIONS` and `DELETE` with `Transfer-Encoding: chunked` get `411` or `400` from some apps.
#[tokio::test(flavor = "current_thread")]
async fn a_request_without_a_body_is_not_announced_as_chunked() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = Site::start(None);
    for (method, length) in [("OPTIONS", "none"), ("DELETE", "none"), ("POST", "0"), ("PUT", "0")] {
        let (_endpoint, conn) = site.connect("127.0.0.1", site.addr, site.client(|_| {})).await;
        assert_eq!(framed(&conn, method, None, b"").await, (200, format!("none {length} 0")), "{method}");
        let (_endpoint, conn) = site.connect("127.0.0.1", site.addr, site.client(|_| {})).await;
        assert_eq!(framed(&conn, method, Some("5"), b"hello").await, (200, "none 5 5".to_owned()), "{method}");
        // The app would take the next request for the missing body.
        let (_endpoint, conn) = site.connect("127.0.0.1", site.addr, site.client(|_| {})).await;
        let (status, got) = framed(&conn, method, Some("5"), b"").await;
        assert!(status >= 400, "{method} without the body that it announces: {status} {got}");
    }
}
