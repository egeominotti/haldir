use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::read_bounded_body;
use crate::client::types::CallFailure;

#[tokio::test]
async fn read_bounded_body_maps_chunk_timeout_to_call_failure_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut req_buf = [0u8; 512];
        let _ = sock.read(&mut req_buf).await;
        let partial = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"id\"\r\n";
        let _ = sock.write_all(partial).await;
        let _ = sock.flush().await;
        // Stall mid-body well past the client timeout.
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://{addr}/v1/chat/completions"))
        .timeout(Duration::from_millis(120))
        .send()
        .await
        .expect("headers arrive immediately");

    let err = read_bounded_body(response, 4096, Some("secret-key"))
        .await
        .expect_err("mid-body stall must fail");
    assert!(
        matches!(err, CallFailure::Timeout),
        "expected CallFailure::Timeout on mid-body chunk timeout"
    );
    server.abort();
}
