use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{CanaryEngine, DecoyServicesConfig, HaldirConfig, KeyRing};
use haldir_decoy::{DecoyDeps, HaldirDecoyServer};
use haldir_enforce::BanTable;
use haldir_storage::SqliteStore;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRunner};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

const IO_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_READ_BYTES: usize = 8192;

fn contains_haldir_ci(bytes: &[u8]) -> bool {
    bytes.windows(6).any(|w| w.eq_ignore_ascii_case(b"haldir"))
}

fn malformed_payload_strategy() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..384),
        prop::sample::select(vec![
            b"".to_vec(),
            b"*-1\r\n".to_vec(),
            b"*999999\r\n$4\r\nPING\r\n".to_vec(),
            b"*1\r\n$999999\r\npartial".to_vec(),
            b"*2\r\n$3\r\nGET\r\n$5\r\nabcde\x00\x00".to_vec(),
            b"\xff\xfe\xfd\x00\r\n".to_vec(),
            b"\xff\xff\xff\x00\x03SELECT 1".to_vec(),
            b"\x01\x00\x00\x01".to_vec(),
            b"\x04\x00\x00\x01\x03ab".to_vec(),
            b"GET /\x00 HTTP/1.1\r\n\r\n".to_vec(),
            b"POST /_search\r\n".to_vec(),
            vec![b'A'; 4200],
        ]),
    ]
    .prop_filter("input must not echo brand string via Redis PING <arg>", |p| {
        !contains_haldir_ci(p)
    })
}

async fn send_and_collect(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let Ok(Ok(mut stream)) = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr)).await else {
        panic!("decoy listener {addr} failed to accept connection during fuzzing");
    };
    let _ = tokio::time::timeout(IO_TIMEOUT, async {
        let _ = stream.write_all(payload).await;
        let _ = stream.shutdown().await;
    })
    .await;

    let mut out = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    let _ = tokio::time::timeout(IO_TIMEOUT, async {
        while out.len() < MAX_READ_BYTES {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let take = n.min(MAX_READ_BYTES - out.len());
                    out.extend_from_slice(&chunk[..take]);
                }
            }
        }
    })
    .await;
    out
}

async fn assert_redis_healthy(addr: SocketAddr) {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .expect("redis connect timeout")
        .expect("redis connect");
    stream.write_all(b"PING\r\nQUIT\r\n").await.expect("redis write");
    stream.shutdown().await.expect("redis shutdown");
    let mut buf = Vec::new();
    tokio::time::timeout(IO_TIMEOUT, stream.read_to_end(&mut buf))
        .await
        .expect("redis read timeout")
        .expect("redis read");
    assert!(
        buf.starts_with(b"+PONG\r\n"),
        "expected Redis +PONG after fuzzing, got: {:?}",
        String::from_utf8_lossy(&buf)
    );
    assert!(!contains_haldir_ci(&buf), "Redis response leaked brand string");
}

async fn assert_mysql_healthy(addr: SocketAddr) {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .expect("mysql connect timeout")
        .expect("mysql connect");
    let mut hdr = [0u8; 4];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut hdr))
        .await
        .expect("mysql hdr timeout")
        .expect("mysql hdr");
    let len = usize::from(hdr[0]) | (usize::from(hdr[1]) << 8) | (usize::from(hdr[2]) << 16);
    let mut payload = vec![0u8; len];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut payload))
        .await
        .expect("mysql payload timeout")
        .expect("mysql payload");
    assert_eq!(hdr[3], 0, "expected MySQL handshake seq 0");
    assert_eq!(payload.first(), Some(&0x0a), "expected MySQL protocol v10");
    assert!(!contains_haldir_ci(&payload), "MySQL handshake leaked brand string");
}

async fn assert_elastic_healthy(addr: SocketAddr) {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .expect("elastic connect timeout")
        .expect("elastic connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("elastic write");
    stream.shutdown().await.expect("elastic shutdown");
    let mut buf = Vec::new();
    tokio::time::timeout(IO_TIMEOUT, stream.read_to_end(&mut buf))
        .await
        .expect("elastic read timeout")
        .expect("elastic read");
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected ES response: {text:?}");
    assert!(text.contains("You Know, for Search"), "missing ES tagline: {text:?}");
    assert!(!contains_haldir_ci(&buf), "Elasticsearch response leaked brand string");
}

#[test]
fn prop_decoy_tcp_parsers_survive_arbitrary_malformed_bytes_without_brand_leak() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("decoy_fuzz.db")).expect("sqlite open");
    let cfg = HaldirConfig {
        shadow_mode: true,
        decoy_services: DecoyServicesConfig {
            enabled: true,
            redis_listen_addr: Some("127.0.0.1:0".to_owned()),
            mysql_listen_addr: Some("127.0.0.1:0".to_owned()),
            postgres_listen_addr: Some("127.0.0.1:0".to_owned()),
            elasticsearch_listen_addr: Some("127.0.0.1:0".to_owned()),
            max_connections: 128,
            max_connections_per_ip: 64,
            idle_timeout_secs: 1,
        },
        ..HaldirConfig::default()
    };

    let ban_table = Arc::new(BanTable::new(cfg.allowlist_cidrs.clone()));
    let keyring = KeyRing::new(1, [0x42u8; 32], Vec::new());
    let server = HaldirDecoyServer::bind(
        cfg,
        DecoyDeps {
            ban_table,
            canary_engine: Arc::new(CanaryEngine::new(keyring, Vec::new())),
            store: Some(store),
            node_secret: [0x77u8; 32],
        },
    )
    .expect("bind decoy server");

    let redis_addr = server.redis_addr().expect("redis addr");
    let mysql_addr = server.mysql_addr().expect("mysql addr");
    let elastic_addr = server.elasticsearch_addr().expect("elastic addr");

    let (tx, rx) = watch::channel(false);
    let server_handle = rt.spawn(async move {
        server.serve(rx).await.expect("serve decoy");
    });

    let mut runner = TestRunner::new(ProptestConfig::with_cases(24));
    let strat = (
        malformed_payload_strategy(),
        malformed_payload_strategy(),
        malformed_payload_strategy(),
    );

    runner
        .run(&strat, |(redis_payload, mysql_payload, elastic_payload)| {
            rt.block_on(async {
                let (r_out, m_out, e_out) = tokio::join!(
                    send_and_collect(redis_addr, &redis_payload),
                    send_and_collect(mysql_addr, &mysql_payload),
                    send_and_collect(elastic_addr, &elastic_payload),
                );
                assert!(
                    !contains_haldir_ci(&r_out),
                    "Redis leaked brand string on malformed input: {:?}",
                    String::from_utf8_lossy(&r_out)
                );
                assert!(
                    !contains_haldir_ci(&m_out),
                    "MySQL leaked brand string on malformed input: {:?}",
                    String::from_utf8_lossy(&m_out)
                );
                assert!(
                    !contains_haldir_ci(&e_out),
                    "Elasticsearch leaked brand string on malformed input: {:?}",
                    String::from_utf8_lossy(&e_out)
                );
            });
            Ok(())
        })
        .expect("decoy parser proptest must pass");

    // Server must remain completely healthy and responsive after all malformed inputs.
    rt.block_on(async {
        assert_redis_healthy(redis_addr).await;
        assert_mysql_healthy(mysql_addr).await;
        assert_elastic_healthy(elastic_addr).await;
        let _ = tx.send(true);
        server_handle.await.expect("decoy server graceful shutdown");
    });
}
