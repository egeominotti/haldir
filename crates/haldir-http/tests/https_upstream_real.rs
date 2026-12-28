//! Visitors of an `https://` upstream must not depend on how fast the others read.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

async fn spawn_haldir(upstream: SocketAddr) -> (SocketAddr, watch::Sender<bool>) {
    let mut policy = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("https://{upstream}"));
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: [0x42; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind haldir");
    let addr = server.local_addr();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    (addr, stop)
}

#[tokio::test]
async fn visitors_do_not_share_one_http2_connection_to_the_upstream() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let (proxy, _stop) = spawn_haldir(upstream.local_addr().expect("addr")).await;
    let mut visitor = TcpStream::connect(proxy).await.expect("connect");
    visitor.write_all(b"GET / HTTP/1.1\r\nHost: shop.example\r\n\r\n").await.expect("send");
    let (tcp, _) = timeout(Duration::from_secs(5), upstream.accept()).await.expect("haldir connects").expect("accept");
    let hello = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp)
        .await
        .expect("client hello");
    let offered: Vec<Vec<u8>> = hello.client_hello().alpn().into_iter().flatten().map(<[u8]>::to_vec).collect();
    assert!(
        !offered.iter().any(|protocol| protocol == b"h2"),
        "over h2 all visitors share one connection with one 5 MiB window"
    );
}

#[cfg(target_os = "linux")]
mod with_own_ca {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use axum::body::Body;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpSocket;

    use super::*;

    const CERTS: &str = "
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=test-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.pem
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=origin -keyout leaf.key -out leaf.csr
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n' > leaf.ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile leaf.ext -out leaf.pem
";

    /// Runs the ignored test `name` of this binary in a process that trusts the test CA, or does not.
    fn run_child(name: &str, trusted: bool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let made = Command::new("sh").arg("-ec").arg(CERTS).current_dir(dir.path()).output().expect("openssl");
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let mut child = Command::new(std::env::current_exe().expect("test binary"));
        child.args(["--exact", name, "--ignored", "--nocapture"]).env("HTTPS_UPSTREAM_DIR", dir.path());
        if trusted {
            // Cargo sets this variable too, to the CA certificates of the system.
            child.env("SSL_CERT_FILE", dir.path().join("ca.pem")).env("HTTPS_UPSTREAM_TRUSTED", "1");
        }
        let run = child.output().expect("run child");
        assert!(
            run.status.success(),
            "{}{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
    }

    /// Speaks h2 and HTTP/1.1. `/endless` never ends, an upgrade request gets 101, the rest gets `ok`.
    async fn spawn_upstream(dir: &Path) -> SocketAddr {
        let cert = CertificateDer::from_pem_file(dir.join("leaf.pem")).expect("leaf");
        let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).expect("key");
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server config");
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let service = service_fn(|req: Request<Incoming>| async move {
                        let resp = if req.uri().path() == "/endless" {
                            Response::new(Body::from_stream(futures_util::stream::repeat_with(|| {
                                Ok::<_, std::io::Error>(vec![b'b'; 64 * 1024])
                            })))
                        } else if req.headers().contains_key("upgrade") {
                            Response::builder()
                                .status(StatusCode::SWITCHING_PROTOCOLS)
                                .header("connection", "Upgrade")
                                .header("upgrade", "websocket")
                                .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                                .body(Body::empty())
                                .expect("101")
                        } else {
                            Response::new(Body::from("ok"))
                        };
                        Ok::<_, std::convert::Infallible>(resp)
                    });
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        addr
    }

    #[test]
    fn visitors_who_stop_reading_do_not_freeze_the_site_for_the_others() {
        run_child("with_own_ca::child_stalled_downloads", true);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "started by the test above"]
    async fn child_stalled_downloads() {
        let Some(dir) = std::env::var_os("HTTPS_UPSTREAM_DIR").map(PathBuf::from) else { return };
        let (proxy, _stop) = spawn_haldir(spawn_upstream(&dir).await).await;
        let mut stalled = Vec::new();
        for _ in 0..4 {
            let socket = TcpSocket::new_v4().expect("socket");
            socket.set_recv_buffer_size(32 * 1024).expect("small receive buffer");
            let mut stream = socket.connect(proxy).await.expect("connect");
            stream.write_all(b"GET /endless HTTP/1.1\r\nHost: shop.example\r\n\r\n").await.expect("send");
            let mut head = [0u8; 12];
            stream.read_exact(&mut head).await.expect("head");
            assert_eq!(&head, b"HTTP/1.1 200");
            stalled.push(stream);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;

        let mut visitor = TcpStream::connect(proxy).await.expect("connect");
        visitor
            .write_all(b"GET / HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n")
            .await
            .expect("send");
        let mut page = Vec::new();
        timeout(Duration::from_secs(10), visitor.read_to_end(&mut page))
            .await
            .expect("the page never came: stalled downloads hold the whole connection window")
            .expect("read");
        assert!(page.ends_with(b"ok"), "{}", String::from_utf8_lossy(&page));
    }

    #[test]
    fn a_websocket_trusts_the_same_certificates_as_a_page() {
        run_child("with_own_ca::child_websocket", true);
        run_child("with_own_ca::child_websocket", false);
    }

    #[tokio::test]
    #[ignore = "started by the test above"]
    async fn child_websocket() {
        let Some(dir) = std::env::var_os("HTTPS_UPSTREAM_DIR").map(PathBuf::from) else { return };
        let (page, tunnel) = if std::env::var_os("HTTPS_UPSTREAM_TRUSTED").is_some() { ("200", "101") } else { ("502", "502") };
        let (proxy, _stop) = spawn_haldir(spawn_upstream(&dir).await).await;
        let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
        for (extra, status) in [("", page), (upgrade, tunnel)] {
            let mut visitor = TcpStream::connect(proxy).await.expect("connect");
            let request = format!("GET / HTTP/1.1\r\nHost: shop.example\r\n{extra}\r\n");
            visitor.write_all(request.as_bytes()).await.expect("send");
            let mut head = [0u8; 12];
            visitor.read_exact(&mut head).await.expect("head");
            assert_eq!(String::from_utf8_lossy(&head), format!("HTTP/1.1 {status}"));
        }
    }
}
