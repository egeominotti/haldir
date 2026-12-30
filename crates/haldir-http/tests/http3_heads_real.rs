//! Heads of HTTP/3 requests that wait for the rest of their stream, all of one address, in one process with its client.
#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};
use tokio::time::{sleep, timeout};

const MIB: usize = 1024 * 1024;
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

fn in_use() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:")).expect("line");
    line.trim().trim_end_matches(" kB").parse::<usize>().expect("number") * 1024
}

fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("openssl");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn certificate(dir: &Path) -> (String, String, Vec<u8>) {
    let at = |name: &str| dir.join(name).to_string_lossy().into_owned();
    openssl(&["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", &at("ca.key"), "-out", &at("ca.crt")]);
    std::fs::write(at("ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n").expect("ext");
    openssl(&["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=site", "-keyout", &at("key"), "-out", &at("csr")]);
    openssl(&["x509", "-req", "-in", &at("csr"), "-CA", &at("ca.crt"), "-CAkey", &at("ca.key"), "-CAcreateserial", "-days", "1", "-extfile", &at("ext"), "-out", &at("crt")]);
    (at("crt"), at("key"), std::fs::read(at("ca.crt")).expect("ca"))
}

struct Site { addr: SocketAddr, tls: quinn::ClientConfig, _stop: watch::Sender<bool>, _dir: tempfile::TempDir }

async fn site() -> Site {
    let app = Router::new().route("/", get(|| async { "ok" }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
    let dir = tempfile::TempDir::new().expect("dir");
    let (cert, key, ca) = certificate(dir.path());
    let mut policy = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    (policy.http.tls_cert_path, policy.http.tls_key_path) = (Some(cert), Some(key));
    policy.http.enable_http3 = true;
    policy.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    // As with the installer's MemoryMax=512M.
    let cfg = HttpServerConfig::new(policy).with_memory_limit(Some(512 << 20));
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let (addr, (stop, stopped)) = (server.http3_addr().expect("http3"), watch::channel(false));
    tokio::spawn(async move { let _ = server.serve(stopped).await; });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&ca).expect("ca")).expect("add ca");
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions().expect("versions").with_root_certificates(roots).with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic tls")));
    Site { addr, tls, _stop: stop, _dir: dir }
}

/// A length as QUIC writes it, always in four bytes.
fn length(len: usize) -> [u8; 4] { (0x8000_0000 | u32::try_from(len).expect("length")).to_be_bytes() }

/// `GET https://site/` with `more` times `age: 0`, which QPACK has in its table: one byte each.
fn head(more: usize) -> Vec<u8> {
    let mut fields = vec![0, 0, 0xC0 | 17, 0xC0 | 23, 0xC0 | 1, 0x50, 4];
    fields.extend_from_slice(b"site");
    fields.resize(fields.len() + more, 0xC0 | 2);
    let mut frame = vec![1];
    frame.extend_from_slice(&length(fields.len()));
    frame.extend_from_slice(&fields);
    frame
}

/// `GET https://site` and `path`.
fn head_of(path: &str) -> Vec<u8> {
    let mut fields = vec![0, 0, 0xC0 | 17, 0xC0 | 23, 0x50, 4];
    fields.extend_from_slice(b"site");
    fields.extend_from_slice(&[0x51, u8::try_from(path.len()).expect("short")]);
    fields.extend_from_slice(path.as_bytes());
    let mut frame = vec![1];
    frame.extend_from_slice(&length(fields.len()));
    frame.extend_from_slice(&fields);
    frame
}

/// Opens `connections`, sends `bytes` on 100 streams of each, and ends none, unless it takes only the first bytes of each
/// answer, so many, and counts those answers. Returns the most that was held within 4 s.
async fn hold(site: &Site, connections: usize, what: &str, bytes: Vec<u8>, takes: Option<(u32, &AtomicUsize)>) -> usize {
    let (before, mut client) = (in_use(), site.tls.clone());
    if let Some((takes, _)) = takes {
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(takes.into());
        client.transport_config(Arc::new(transport));
    }
    // An address may have 64 of them.
    let endpoints: Vec<_> = (0..connections.div_ceil(60)).map(|n| {
        let mut endpoint = quinn::Endpoint::client(format!("127.0.0.{}:0", 2 + n).parse().expect("addr")).expect("endpoint");
        endpoint.set_default_client_config(client.clone());
        endpoint
    }).collect();
    let mut kept = Vec::new();
    for n in 0..connections {
        let conn = endpoints[n / 60].connect(site.addr, "127.0.0.1").expect("connect").await.expect("handshake");
        let mut control = conn.open_uni().await.expect("control stream");
        control.write_all(&[0, 4, 0]).await.expect("settings");
        kept.push((conn, control));
    }
    let (idle, began, bytes, ends) = (in_use().saturating_sub(before) / MIB, Instant::now(), Arc::new(bytes), takes.is_some());
    let mut all = tokio::task::JoinSet::new();
    for (conn, _) in &kept {
        for _ in 0..100 {
            let (conn, bytes) = (conn.clone(), Arc::clone(&bytes));
            all.spawn(async move {
                let Ok((mut send, mut recv)) = conn.open_bi().await else { return None };
                send.write_all(&bytes).await.ok()?;
                if ends { send.finish().ok()?; }
                let begins = ends && matches!(timeout(Duration::from_secs(4), recv.read_exact(&mut [0; 8])).await, Ok(Ok(())));
                Some((send, recv, begins))
            });
        }
    }
    let watch = async {
        let mut most = 0;
        while began.elapsed() < Duration::from_secs(4) { most = most.max(in_use()); sleep(Duration::from_millis(50)).await; }
        most.saturating_sub(before) / MIB
    };
    let (streams, most) = tokio::join!(all.join_all(), watch);
    let sent = streams.iter().flatten().count();
    if let Some((_, answered)) = takes { answered.store(streams.iter().flatten().filter(|(.., begins)| *begins).count(), Ordering::Relaxed); }
    println!("{what}: {connections} connections (idle {idle} MiB), {sent} streams of {} bytes ({} KiB sent): {most} MiB held", bytes.len(), sent * bytes.len() / 1024);
    drop(streams);
    for (conn, _) in kept { conn.close(0u32.into(), b""); }
    sleep(Duration::from_secs(1)).await;
    most
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heads_that_wait_for_the_end_of_their_stream() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site().await;
    // What the connections, streams and this client cost by themselves.
    let small = hold(&site, 120, "small heads", head(0), None).await;
    // Once such a head is decoded, it must not wait anywhere uncounted: those of two addresses had 350 MiB.
    let allowed = hold(&site, 120, "440 headers, which are allowed", head(440), None).await;
    let refused = hold(&site, 120, "1,700 headers, which are refused later", head(1700), None).await;
    assert!(allowed.max(refused) < small + 100, "{allowed} and {refused} MiB for two addresses");
}

/// Each stream took 9 KiB from its first byte on: 90,000 of them were too much for any limit. A visitor comes in all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_of_which_one_byte_came_are_few_at_a_time() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site().await;
    hold(&site, 1, "to begin with", head(0), None).await;
    let visit = async {
        sleep(Duration::from_secs(2)).await;
        page(&site, site.addr, 100, 0).await
    };
    let (held, errors) = tokio::join!(hold(&site, 240, "one byte", vec![1], None), visit);
    assert!(errors.is_empty(), "{} of 100: {}", errors.len(), errors[0]);
    assert!(held < 160, "{held} MiB for four addresses and this client");
}

/// Where this node has the page that asks what a picture shows.
fn check_path() -> String { haldir_core::decoys::check_path(&haldir_core::Company::of(&[0x42; 32])) }

/// The request was no longer counted when its answer was made. 90,000 answers were too much for a limit of 512 MB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_of_which_nobody_takes_more_than_the_beginning() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site().await;
    let answered = AtomicUsize::new(0);
    hold(&site, 60, "answers with 64 bytes taken", head_of(&check_path()), Some((64, &answered))).await;
    // A quarter of 32 MiB for one address, 18 KiB for each, and 4 more for each connection.
    let answered = answered.into_inner();
    assert!((400..900).contains(&answered), "{answered} answers of 6,000 were begun for one address");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heads_of_a_megabyte_that_never_end() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site().await;
    let mut frame = vec![1];
    frame.extend_from_slice(&length(MIB));
    frame.resize(MIB, 0);
    let held = hold(&site, 3, "parts of a head of 1 MiB", frame, None).await;
    assert!(held < 100, "{held} MiB for one address with 3 connections");
}

/// A head with many cookies takes more than one packet, and the second can be late.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_sends_a_head_in_two_halves_is_served_while_others_never_end_theirs() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site().await;
    let connect = async |from: &str| {
        let mut endpoint = quinn::Endpoint::client(from.parse().expect("addr")).expect("endpoint");
        endpoint.set_default_client_config(site.tls.clone());
        let conn = endpoint.connect(site.addr, "127.0.0.1").expect("connect").await.expect("handshake");
        let mut control = conn.open_uni().await.expect("control stream");
        control.write_all(&[0, 4, 0]).await.expect("settings");
        (endpoint, conn, control)
    };
    let whole = head(0);
    let (first, second) = whole.split_at(whole.len() / 2);
    let greedy = connect("127.0.0.2:0").await;
    let mut unfinished = Vec::new();
    for _ in 0..100 {
        let (mut send, recv) = greedy.1.open_bi().await.expect("stream");
        send.write_all(first).await.expect("half a head");
        unfinished.push((send, recv));
    }
    sleep(Duration::from_millis(200)).await;
    let visitor = connect("127.0.0.3:0").await;
    let (mut send, mut recv) = visitor.1.open_bi().await.expect("stream");
    send.write_all(first).await.expect("first half");
    sleep(Duration::from_millis(200)).await;
    send.write_all(second).await.expect("second half");
    send.finish().expect("end");
    let answer = recv.read_to_end(4096).await.expect("answer");
    // Data frame, two bytes. The library adds a frame that means nothing.
    assert!(answer.first() == Some(&1) && answer.windows(4).any(|part| part == b"\0\x02ok"), "{answer:?}");
}

/// Passes datagrams on between one client and `server`, those to the client after `delay`.
async fn far_line(server: SocketAddr, delay: Duration) -> SocketAddr {
    let near = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("near"));
    let far = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("far"));
    far.connect(server).await.expect("connect");
    let addr = near.local_addr().expect("addr");
    let client = Arc::new(std::sync::OnceLock::new());
    let (near_in, far_out, seen) = (Arc::clone(&near), Arc::clone(&far), Arc::clone(&client));
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, from)) = near_in.recv_from(&mut buf).await { let _ = seen.set(from); let _ = far_out.send(&buf[..n]).await; }
    });
    let (queue, mut queued) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok(n) = far.recv(&mut buf).await { if queue.send((tokio::time::Instant::now() + delay, buf[..n].to_vec())).is_err() { break; } }
    });
    tokio::spawn(async move {
        while let Some((due, datagram)) = queued.recv().await {
            tokio::time::sleep_until(due).await;
            if let Some(to) = client.get() { let _ = near.send_to(&datagram, to).await; }
        }
    });
    addr
}

/// Asks for `many` parts of a page at once, and returns what went wrong.
async fn page(site: &Site, addr: SocketAddr, many: usize, cookie: usize) -> Vec<String> {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("endpoint");
    endpoint.set_default_client_config(site.tls.clone());
    let conn = endpoint.connect(addr, "127.0.0.1").expect("connect").await.expect("handshake");
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn)).await.expect("h3");
    tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..many {
        let mut send = send.clone();
        all.spawn(async move {
            let req = axum::http::Request::get("https://site/").header("cookie", "c".repeat(cookie)).body(()).expect("request");
            let mut stream = send.send_request(req).await.map_err(|err| format!("send: {err}"))?;
            stream.finish().await.map_err(|err| format!("finish: {err}"))?;
            let status = stream.recv_response().await.map_err(|err| format!("answer: {err}"))?.status();
            if status == 200 { Ok(()) } else { Err(format!("status {status}")) }
        });
    }
    all.join_all().await.into_iter().filter_map(Result::err).collect()
}

/// Such a head needs two packets, and the client shares its packets between all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_with_many_parts_and_large_cookies_is_complete() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site().await;
    for (many, cookie) in [(40, 1800), (100, 1800), (100, 6000)] {
        let line = far_line(site.addr, Duration::from_millis(60)).await;
        let errors = page(&site, line, many, cookie).await;
        assert!(errors.is_empty(), "{} of {many} with a cookie of {cookie} bytes: {}", errors.len(), errors[0]);
    }
}
