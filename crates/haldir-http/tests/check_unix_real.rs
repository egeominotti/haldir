#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::sync::Arc;

use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;

fn test_config(sock_path: &std::path::Path, with_tcp_check: bool) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        nat_safe_inline_blocking: true,
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = with_tcp_check.then(|| "127.0.0.1:0".to_owned());
    cfg.http.check_unix_socket = Some(sock_path.to_string_lossy().into_owned());
    cfg.http.inject_web_canaries = true;
    cfg.http.exploit_traps = true;
    cfg.waf.enabled = true;
    cfg
}

fn test_deps(cfg: &HaldirConfig) -> HttpDeps {
    let secret = [0x42u8; 32];
    let keyring = KeyRing::new(1, secret, Vec::new());
    HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(keyring, Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: secret,
        metrics_renderer: None,
    }
}

async fn send_raw_uds(stream: &mut UnixStream, req: &str) -> String {
    stream.write_all(req.as_bytes()).await.expect("write uds req");
    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await.expect("read uds resp");
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[tokio::test]
async fn unix_check_socket_serves_keepalive_waf_and_isolates_admin() {
    let dir = tempdir().expect("tempdir");
    let sock = dir.path().join("check.sock");
    let cfg = test_config(&sock, false);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(cfg.clone()), test_deps(&cfg))
        .expect("bind with check_unix_socket");
    let admin_addr = server.admin_addr();
    assert_eq!(server.check_unix_socket(), Some(sock.as_path()));

    let mode = std::fs::symlink_metadata(&sock).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o660, "check unix socket must be mode 0660");

    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move { server.serve(rx).await });

    let mut conn = UnixStream::connect(&sock).await.expect("connect uds");

    // 1. Clean keep-alive allow with stealth headers & no-store
    let resp1 = send_raw_uds(
        &mut conn,
        "GET /_haldir/check HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 198.51.100.44\r\nX-Original-URI: /shop/items?page=1\r\nX-Forwarded-Method: GET\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
    ).await;
    assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"), "{resp1}");
    let lower1 = resp1.to_ascii_lowercase();
    assert!(lower1.contains("x-haldir-decision: allow"), "{resp1}");
    assert!(lower1.contains("cache-control: no-store"), "{resp1}");
    assert!(lower1.contains("link: </"), "{resp1}");
    assert!(lower1.contains("x-request-id:"), "{resp1}");

    // 2. Same keep-alive UDS connection: missing client IP from trusted local proxy -> 400
    let resp2 = send_raw_uds(
        &mut conn,
        "GET /_haldir/check HTTP/1.1\r\nHost: localhost\r\nX-Original-URI: /shop\r\n\r\n",
    ).await;
    assert!(resp2.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{resp2}");

    // 3. Same keep-alive UDS connection: exploit trap -> 403 tarpit
    let resp3 = send_raw_uds(
        &mut conn,
        "GET /_haldir/check HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 198.51.100.45\r\nX-Original-URI: /.env\r\nX-Forwarded-Method: GET\r\n\r\n",
    ).await;
    assert!(resp3.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp3}");
    let lower3 = resp3.to_ascii_lowercase();
    assert!(lower3.contains("x-haldir-decision: tarpit"), "{resp3}");
    assert!(lower3.contains("x-haldir-action: tarpit"), "{resp3}");

    // 4. Control-plane admin listener must NOT expose /_haldir/check when UDS check is configured
    let client = reqwest::Client::new();
    let admin_check = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Real-IP", "198.51.100.44")
        .send()
        .await
        .expect("admin req");
    assert_eq!(admin_check.status(), reqwest::StatusCode::NOT_FOUND);

    // 5. Graceful shutdown unlinks the socket cleanly
    drop(conn);
    let _ = tx.send(true);
    task.await.expect("join").expect("serve ok");
    assert!(!sock.exists(), "socket should be unlinked cleanly after shutdown");
}

#[test]
fn unix_check_socket_refuses_non_socket_and_live_socket_but_cleans_stale() {
    let dir = tempdir().expect("tempdir");

    // 1. Regular file must NEVER be overwritten
    let regular = dir.path().join("not-a-socket");
    std::fs::write(&regular, b"important").expect("write regular");
    let cfg = test_config(&regular, false);
    let err = HaldirHttpServer::bind(HttpServerConfig::new(cfg.clone()), test_deps(&cfg))
        .err()
        .expect("must refuse regular file");
    assert!(err.to_string().contains("non-socket"), "{err}");
    assert_eq!(std::fs::read(&regular).expect("read"), b"important");

    // 2. Live listener must NEVER be hijacked/unlinked
    let live_path = dir.path().join("live.sock");
    let _live = StdUnixListener::bind(&live_path).expect("bind live");
    let cfg_live = test_config(&live_path, false);
    let err_live = HaldirHttpServer::bind(HttpServerConfig::new(cfg_live.clone()), test_deps(&cfg_live))
        .err()
        .expect("must refuse live socket");
    assert!(err_live.to_string().contains("already in use"), "{err_live}");

    // 3. Stale dead socket IS cleaned up and bound cleanly
    let stale_path = dir.path().join("stale.sock");
    let dead = StdUnixListener::bind(&stale_path).expect("bind dead");
    drop(dead);
    assert!(stale_path.exists());
    let cfg_stale = test_config(&stale_path, false);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(cfg_stale.clone()), test_deps(&cfg_stale))
        .expect("must replace stale socket");
    drop(server);
    assert!(!stale_path.exists(), "dropping bound server must unlink its socket");
}
