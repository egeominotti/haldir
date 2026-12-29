//! A request without a body reaches the app without one: `Transfer-Encoding: chunked` on an `OPTIONS` or a `DELETE`
//! gets `411` or `400` from some apps. The app here is a raw socket that keeps every byte it is sent.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, WafMode};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

type Received = Arc<Mutex<Vec<String>>>;

/// Answers each request once nothing more has come for a moment, and keeps the connection open like any app.
async fn raw_app() -> (SocketAddr, Received) {
    let received = Received::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let (addr, log) = (listener.local_addr().expect("addr"), Arc::clone(&received));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok(n @ 1..) = stream.read(&mut buf).await {
                    let mut all = buf[..n].to_vec();
                    while let Ok(Ok(n @ 1..)) = timeout(Duration::from_millis(100), stream.read(&mut buf)).await {
                        all.extend_from_slice(&buf[..n]);
                    }
                    log.lock().expect("lock").push(String::from_utf8_lossy(&all).into_owned());
                    if stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.is_err() { return; }
                }
            });
        }
    });
    (addr, received)
}

struct Site { addr: SocketAddr, received: Received, _stop: watch::Sender<bool> }

impl Site {
    async fn start(waf: bool) -> Self {
        let (app, received) = raw_app().await;
        let mut policy = HaldirConfig {
            mode: DeploymentMode::Inline, shadow_mode: false, allowlist_cidrs: Vec::new(), ..HaldirConfig::default()
        };
        policy.http.listen_addr = "127.0.0.1:0".to_owned();
        policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
        policy.http.upstream_url = Some(format!("http://{app}"));
        (policy.waf.enabled, policy.waf.mode) = (waf, WafMode::Block);
        let deps = HttpDeps {
            ban_table: Arc::new(BanTable::new(Vec::new())),
            canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x5B; 32], Vec::new()), Vec::new())),
            store: None, llm: None, ingest_secret: None, node_secret: [0x33; 32], metrics_renderer: None,
        };
        let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
        let addr = server.local_addr();
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(server.serve(stopped));
        Self { addr, received, _stop: stop }
    }

    /// What the app got for this, as one text of head and body.
    fn last(&self) -> String { self.received.lock().expect("lock").pop().expect("the app got a request") }

    async fn raw(&self, request: &str) -> String {
        let mut stream = TcpStream::connect(self.addr).await.expect("connect");
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut answer = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut answer)).await.expect("in time").expect("read");
        String::from_utf8_lossy(&answer).into_owned()
    }

    async fn http2(&self, request: Request<Body>) -> Result<StatusCode, hyper::Error> {
        let io = TokioIo::new(TcpStream::connect(self.addr).await.expect("connect"));
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await.expect("h2");
        tokio::spawn(conn);
        sender.send_request(request).await.map(|answer| answer.status())
    }
}

fn is_chunked(request: &str) -> bool { request.to_ascii_lowercase().contains("transfer-encoding") }
fn body(request: &str) -> &str { request.split_once("\r\n\r\n").expect("a whole head").1 }
fn has_length(request: &str, length: &str) -> bool {
    let lower = request.to_ascii_lowercase();
    lower.lines().filter_map(|line| line.strip_prefix("content-length: ")).eq([length])
}

#[tokio::test]
async fn a_request_without_a_body_is_not_announced_as_chunked() {
    for waf in [false, true] {
        let site = Site::start(waf).await;
        for method in ["OPTIONS", "DELETE", "POST", "PUT", "PATCH", "PROPFIND"] {
            let answer = site.raw(&format!("{method} /api/item/7 HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n")).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{method}: {answer}");
            let got = site.last();
            assert!(!is_chunked(&got) && body(&got).is_empty(), "WAF {waf}, HTTP/1.1: {got}");
            // Some servers want to be told, and only for those methods that normally have a body.
            assert_eq!(has_length(&got, "0"), matches!(method, "POST" | "PUT" | "PATCH"), "WAF {waf}, HTTP/1.1: {got}");

            let request = Request::builder().method(method).uri(format!("http://{}/api/item/7", site.addr)).body(Body::empty()).expect("request");
            assert_eq!(site.http2(request).await.expect("answer"), 200);
            let got = site.last();
            assert!(!is_chunked(&got) && body(&got).is_empty(), "WAF {waf}, HTTP/2: {got}");
        }
    }
}

#[tokio::test]
async fn a_body_still_arrives_as_it_was_sent() {
    for waf in [false, true] {
        let site = Site::start(waf).await;
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let head = format!("{method} /api/item/7 HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n");
            site.raw(&format!("{head}Content-Length: 5\r\n\r\nhello")).await;
            let got = site.last();
            assert!(has_length(&got, "5") && body(&got) == "hello" && !is_chunked(&got), "WAF {waf}: {got}");

            site.raw(&format!("{head}Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")).await;
            let got = site.last();
            assert!(is_chunked(&got) && body(&got).contains("hello"), "WAF {waf}: {got}");

            site.raw(&format!("{head}Content-Length: 0\r\n\r\n")).await;
            let got = site.last();
            assert!(has_length(&got, "0") && body(&got).is_empty() && !is_chunked(&got), "WAF {waf}: {got}");
        }
    }
}

/// Such a length would make the app take the next visitor's request for this body.
#[tokio::test]
async fn a_length_without_a_body_does_not_reach_the_app() {
    for waf in [false, true] {
        let site = Site::start(waf).await;
        for method in ["DELETE", "POST"] {
            let request = Request::builder().method(method).uri(format!("http://{}/api/item/7", site.addr))
                .header("content-length", "5").body(Body::empty()).expect("request");
            let answer = site.http2(request).await;
            assert!(!answer.as_ref().is_ok_and(StatusCode::is_success), "WAF {waf}, {method}: {answer:?}");
            assert_eq!(site.received.lock().expect("lock").as_slice(), [""; 0], "WAF {waf}, {method}");
        }
    }
}
