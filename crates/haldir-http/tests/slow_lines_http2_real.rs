//! Visitors on slow lines over HTTP/2, who take all they can. The end of an answer waits for them, and that is not their fault.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::routing::get;
use bytes::Bytes;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::time::sleep;

async fn site(unread: Duration, memory_limit: Option<u64>, adjust: impl FnOnce(&mut HaldirConfig)) -> (SocketAddr, watch::Sender<bool>) {
    let picture = |len: usize| get(move || async move { ([(CONTENT_TYPE, "image/jpeg")], vec![b'p'; len]) });
    let app = Router::new().route("/30k", picture(30 * 1024)).route("/45k", picture(45 * 1024)).route("/work", get(|| async { sleep(Duration::from_millis(300)).await; "done" }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
    let mut policy = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    adjust(&mut policy);
    let mut cfg = HttpServerConfig::new(policy).with_memory_limit(memory_limit);
    cfg.unread_response_timeout = unread;
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let (addr, (stop, stopped)) = (server.local_addr(), watch::channel(false));
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    (addr, stop)
}

/// A line that carries no more than `rate` bytes a second to the client.
async fn slow_line(server: SocketAddr, rate: usize) -> SocketAddr {
    let near = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = near.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((client, _)) = near.accept().await {
            let socket = TcpSocket::new_v4().expect("socket");
            socket.set_recv_buffer_size(16 * 1024).expect("buffer");
            let server = socket.connect(server).await.expect("connect");
            let ((mut from_client, mut to_client), (mut from_server, mut to_server)) = (client.into_split(), server.into_split());
            tokio::spawn(async move { let _ = tokio::io::copy(&mut from_client, &mut to_server).await; });
            tokio::spawn(async move {
                let (mut buf, began, mut carried) = (vec![0; 4096], Instant::now(), 0);
                while let Ok(n @ 1..) = from_server.read(&mut buf).await {
                    if to_client.write_all(&buf[..n]).await.is_err() { return; }
                    carried += n;
                    let due = Duration::from_secs_f64(carried as f64 / rate as f64);
                    if due > began.elapsed() { sleep(due.saturating_sub(began.elapsed())).await; }
                }
            });
        }
    });
    addr
}

/// Windows as large as those of a browser. Gives up nothing by itself.
async fn page(addr: SocketAddr, path: &str, many: usize, len: usize) -> (usize, Vec<String>, Duration) {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (send, conn) = h2::client::Builder::new().initial_window_size(6 << 20).initial_connection_window_size(15 << 20).handshake::<_, Bytes>(tcp).await.expect("h2");
    tokio::spawn(async move { let _ = conn.await; });
    let began = Instant::now();
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..many {
        let mut send = send.clone().ready().await.expect("ready");
        let req = axum::http::Request::builder().uri(format!("http://shop{path}")).body(()).expect("request");
        let (answer, _) = send.send_request(req, true).expect("request");
        all.spawn(async move {
            let answer = answer.await.map_err(|err| err.to_string())?;
            if answer.status() != 200 { return Err(format!("status {}", answer.status())); }
            let (mut body, mut got) = (answer.into_body(), 0);
            while let Some(part) = body.data().await {
                let part = part.map_err(|err| format!("after {got} bytes: {err}"))?;
                got += part.len();
                let _ = body.flow_control().release_capacity(part.len());
            }
            if got == len { Ok(()) } else { Err(format!("only {got} bytes")) }
        });
    }
    let done = all.join_all().await;
    let whole = done.iter().filter(|one| one.is_ok()).count();
    let mut errors: Vec<String> = done.into_iter().filter_map(Result::err).collect();
    errors.sort();
    errors.dedup();
    (whole, errors, began.elapsed())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_with_many_pictures_is_complete_although_its_line_is_slow() {
    // The time in which a client that takes nothing loses its answer is much shorter than what the whole page needs.
    for (permits, rate, limit) in [(1024, 600 * 1024, None), (256, 400 * 1024, Some(256 << 20)), (1024, 600 * 1024, Some(512 << 20))] {
        let (addr, _stop) = site(Duration::from_secs(2), limit, |policy| policy.http.inline_proxy_permits = permits).await;
        let line = slow_line(addr, rate).await;
        let (whole, errors, took) = page(line, "/30k", 100, 30 * 1024).await;
        assert_eq!(whole, 100, "{permits} permits, {} KiB/s, after {took:?}: {errors:?}", rate / 1024);
    }
}

/// Some clients send the end of a request without a body after its head.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_a_get_may_come_later_but_no_body() {
    let (addr, _stop) = site(Duration::from_secs(60), None, |_| {}).await;
    let (send, conn) = h2::client::handshake(TcpStream::connect(addr).await.expect("connect")).await.expect("h2");
    tokio::spawn(async move { let _ = conn.await; });
    for (method, rest, status) in [("GET", "", 200), ("HEAD", "", 200), ("GET", "body", 400)] {
        let mut send = send.clone().ready().await.expect("ready");
        let req = axum::http::Request::builder().method(method).uri("http://shop/30k").body(()).expect("request");
        let (answer, mut upload) = send.send_request(req, false).expect("request");
        sleep(Duration::from_millis(50)).await;
        upload.send_data(Bytes::from_static(rest.as_bytes()), true).expect("end");
        assert_eq!(answer.await.expect("answer").status(), status, "{method} with {rest:?}");
    }
}

/// One HTTP/2 connection of a front proxy carries a slow visitor and many others, on a site that is full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_visitor_behind_a_proxy_gets_the_end_of_a_page_on_a_full_site() {
    let (addr, _stop) = site(Duration::from_secs(60), None, |policy| {
        policy.http.inline_proxy_permits = 8;
        policy.trusted_proxies = vec!["127.0.0.1/32".parse().expect("net")];
    }).await;
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (send, conn) = h2::client::Builder::new().initial_window_size(4096).initial_connection_window_size(15 << 20).handshake::<_, Bytes>(tcp).await.expect("h2");
    tokio::spawn(async move { let _ = conn.await; });
    let request = |path: &str, from: String| axum::http::Request::builder().uri(format!("http://shop{path}")).header("x-forwarded-for", from).body(()).expect("request");
    let mut slow = Vec::new();
    // The app is done with the first one long before the visitor, and with the second it is not. 8 KiB a second are enough.
    for (n, (path, len, rate)) in [("/30k", 30 * 1024, 10_240.0), ("/45k", 45 * 1024, 16_384.0)].into_iter().enumerate() {
        let mut send = send.clone().ready().await.expect("ready");
        let (answer, _) = send.send_request(request(path, format!("198.51.100.{n}")), true).expect("request");
        let answer = answer.await.expect("head");
        assert_eq!(answer.status(), 200);
        slow.push(async move {
            let (mut body, mut got) = (answer.into_body(), 0);
            while let Some(part) = body.data().await {
                let part = part.map_err(|err| format!("{path}: {got} of {len} bytes, {err}"))?;
                got += part.len();
                sleep(Duration::from_secs_f64(part.len() as f64 / rate)).await;
                let _ = body.flow_control().release_capacity(part.len());
            }
            if got == len { Ok(()) } else { Err(format!("{path}: only {got} of {len} bytes")) }
        });
    }
    for n in 0..40 {
        let send = send.clone();
        tokio::spawn(async move {
            for k in 0.. {
                let Ok(mut send) = send.clone().ready().await else { return };
                let Ok((answer, _)) = send.send_request(request("/work", format!("203.0.{}.{}", k % 200, n + 1)), true) else { return };
                let Ok(answer) = answer.await else { continue };
                let mut body = answer.into_body();
                while let Some(Ok(part)) = body.data().await { let _ = body.flow_control().release_capacity(part.len()); }
            }
        });
    }
    assert_eq!(futures_util::future::join_all(slow).await, [Ok(()), Ok(())]);
}
