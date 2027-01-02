use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_cli::{HaldirRuntime, RuntimeOptions, load_secrets_for_config};
use haldir_core::{EnforcementAction, EnforcementCommand, HaldirConfig};

#[tokio::test]
async fn blocklist_feed_token_file_loads_fails_closed_when_missing_and_serves_edl() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let node_key = dir.path().join("haldir-node.key");
    fs::write(&node_key, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")
        .expect("write node key");

    let mut cfg = HaldirConfig::default();
    cfg.storage.sqlite_path = db_path.display().to_string();
    cfg.ssh.enabled = false;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.blocklist_feed_token_env = Some("HALDIR_TEST_MISSING_EDL_TOK_9911".to_owned());

    // Fail-closed startup when configured env var / *_FILE is absent.
    let err = load_secrets_for_config(&cfg).expect_err("must fail closed when token missing");
    assert!(err.to_string().contains("HALDIR_TEST_MISSING_EDL_TOK_9911"));

    // Load directly from LoadedSecrets + start full HaldirRuntime and query live EDL feed.
    cfg.http.blocklist_feed_token_env = None;
    let secrets = load_secrets_for_config(&cfg)
        .expect("load base secrets")
        .with_blocklist_feed_token(Some(b"cli-runtime-edl-secret".to_vec()));
    let rt = HaldirRuntime::start(cfg, secrets, RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("start runtime");

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    rt.ban_table().apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp { ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)), ttl_secs: 600 },
            None,
            1,
            now_ms,
            600,
        ),
        now_ms,
    );

    let admin = rt.admin_addr().expect("admin addr");
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{admin}/_haldir/admin/blocklist.txt?family=v4&format=cidr"))
        .header("Authorization", "Bearer cli-runtime-edl-secret")
        .send()
        .await
        .expect("get feed");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.expect("body"), "198.51.100.88/32\n");

    rt.shutdown().await.expect("shutdown");
}
